// Item 40: git guardrails. Decided on the command line itself (hooks can be skipped with --no-verify), plus an opt-in
// managed hook set (core.hooksPath) for agents launched with `cortextrace run`.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { Config } from '../core/config.ts';
import { SECRET_PATTERNS } from '../core/redact.ts';
import { globMatch } from '../detection/policy.ts';
import type { GateFinding } from '../gate/gate.ts';
import { normalizeRemote, repoInfo } from './classify.ts';

/** Shell-like split: quotes and backslash escapes; stops at the first command separator. */
export function splitCommand(cmd: string): string[] {
  const out: string[] = [];
  let cur = '', q: string | null = null, any = false;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]!;
    if (q) { if (c === q) q = null; else if (c === '\\' && q === '"' && i + 1 < cmd.length) cur += cmd[++i]; else cur += c; continue; }
    if (c === '"' || c === "'") { q = c; any = true; continue; }
    if (c === '\\' && i + 1 < cmd.length) { cur += cmd[++i]; any = true; continue; }
    if (/\s/.test(c)) { if (cur || any) out.push(cur); cur = ''; any = false; continue; }
    if (c === ';' || c === '|' || c === '&' || c === '\n') { if (cur || any) out.push(cur); out.push(c); cur = ''; any = false; continue; }
    cur += c;
  }
  if (cur || any) out.push(cur);
  return out;
}

/** Every git invocation in a command line (`cd x && git push -f`), with `-C dir` resolved. */
export function gitInvocations(cmd: string): { sub: string; args: string[]; cwd: string | null }[] {
  const toks = splitCommand(cmd);
  const out: { sub: string; args: string[]; cwd: string | null }[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    if (!/(?:^|[\\/])git(?:\.exe)?$/i.test(t) || (i > 0 && !/^[;|&]$/.test(toks[i - 1]!) && !/^(?:sudo|env|command|exec|time|nohup)$/.test(toks[i - 1]!))) continue;
    let j = i + 1, cwd: string | null = null;
    while (j < toks.length && toks[j]!.startsWith('-')) {
      const o = toks[j]!;
      if (o === '-C' && toks[j + 1]) { cwd = toks[j + 1]!; j += 2; continue; }
      if (o === '-c' && toks[j + 1]) { j += 2; continue; }
      j++;
    }
    const sub = toks[j];
    if (!sub || /^[;|&]$/.test(sub)) continue;
    const args: string[] = [];
    for (let k = j + 1; k < toks.length && !/^[;|&]$/.test(toks[k]!); k++) args.push(toks[k]!);
    out.push({ sub, args, cwd });
  }
  return out;
}

export interface PushInfo { remote: string; url: string | null; branches: string[]; force: boolean; mirror: boolean; delete: boolean }

export function parsePush(args: string[], repo: ReturnType<typeof repoInfo>): PushInfo {
  const pos = args.filter((a) => !a.startsWith('-'));
  const flags = args.filter((a) => a.startsWith('-'));
  const force = flags.some((f) => /^(?:-f|--force|--force-with-lease(?:=.*)?|--force-if-includes)$/.test(f) || (/^-[a-zA-Z]+$/.test(f) && f.includes('f'))) || pos.slice(1).some((r) => r.startsWith('+'));
  const remote = pos[0] ?? 'origin';
  const isUrl = /^(?:[a-z][a-z0-9+.-]*:\/\/|[\w.-]+@[\w.-]+:)/i.test(remote);
  const url = isUrl ? remote : repo?.remotes[remote] ?? null;
  const refs = pos.slice(1).map((r) => r.replace(/^\+/, '')).map((r) => (r.includes(':') ? r.split(':')[1]! : r)).map((r) => r.replace(/^refs\/heads\//, ''));
  const branches = refs.length ? refs.filter((r) => r && r !== 'HEAD') : flags.includes('--all') || flags.includes('--mirror') ? ['*'] : repo?.branch ? [repo.branch] : [];
  if (refs.includes('HEAD') && repo?.branch) branches.push(repo.branch);
  return { remote, url, branches, force, mirror: flags.includes('--mirror'), delete: flags.includes('--delete') || flags.includes('-d') || pos.slice(1).some((r) => r.startsWith(':')) };
}

const under = (p: string, root: string) => { const a = resolve(p).toLowerCase(), b = resolve(root).toLowerCase(); return a === b || a.startsWith(b.endsWith('/') || b.endsWith('\\') ? b : `${b}${process.platform === 'win32' ? '\\' : '/'}`); };

export interface GitDeps { cfg: () => Config; knownRemote: (normalized: string) => boolean }

/** Findings for one command line. `workspace` is the session's workspace; `cwd` where the command runs. */
export function gitFindings(cmd: string, cwd: string | null, workspace: string | null, d: GitDeps): GateFinding[] {
  const c = d.cfg().git;
  const out: GateFinding[] = [];
  for (const g of gitInvocations(cmd)) {
    const dir = g.cwd ? resolve(cwd ?? workspace ?? '.', g.cwd) : cwd ?? workspace;
    const repo = dir ? repoInfo(dir) : null;
    if (g.sub === 'push') {
      const p = parsePush(g.args, repo);
      const prot = p.branches.filter((b) => b === '*' || c.protected_branches.some((pat) => globMatch(b, pat)));
      if ((p.force || p.mirror || p.delete) && prot.length) {
        out.push({ rule_id: 'git.force_push_protected', name: 'Force-push to a protected branch', severity: 'CRITICAL', decision: 'deny', reason: `${p.mirror ? 'mirror push' : p.delete ? 'branch deletion' : 'force-push'} to protected branch ${prot.join(', ')} would rewrite or destroy shared history` });
      } else if (p.force) {
        out.push({ rule_id: 'git.force_push', name: 'Force-push', severity: 'MEDIUM', decision: 'ask', reason: `force-push to ${p.branches.join(', ') || 'the current branch'}` });
      }
      const norm = p.url ? normalizeRemote(p.url) : null;
      if (c.allowed_remotes.length && (!norm || !c.allowed_remotes.some((pat) => globMatch(norm, pat) || globMatch(norm, `${pat.replace(/\/+$/, '')}/**`)))) {
        out.push({ rule_id: 'git.remote_not_allowed', name: 'Push to a remote that is not allowed', severity: 'HIGH', decision: 'deny', reason: `${norm ?? p.remote} is not on git.allowed_remotes` });
      } else if (norm && !d.knownRemote(norm) && !c.allowed_remotes.length) {
        out.push({ rule_id: 'git.new_remote', name: 'Push to a new remote', severity: 'MEDIUM', decision: 'ask', reason: `first push to ${norm} from this device` });
      }
    } else if (g.sub === 'reset' && g.args.includes('--hard') || g.sub === 'clean' && g.args.some((a) => /^-[a-zA-Z]*[fx]/.test(a) && /x/i.test(a))) {
      if (dir && workspace && !under(dir, workspace)) out.push({ rule_id: 'git.destructive_outside_workspace', name: `git ${g.sub} outside the workspace`, severity: 'HIGH', decision: 'deny', reason: `git ${g.sub} ${g.args.join(' ')} in ${dir}, outside the session workspace ${workspace}` });
    } else if (g.sub === 'filter-branch' || g.sub === 'filter-repo') {
      out.push({ rule_id: 'git.history_rewrite', name: 'History rewrite', severity: 'HIGH', decision: 'ask', reason: `git ${g.sub} rewrites every commit` });
    } else if (g.sub === 'rebase' && repo && hasUpstream(repo.root)) {
      out.push({ rule_id: 'git.history_rewrite', name: 'Rebase of a pushed branch', severity: 'MEDIUM', decision: 'ask', reason: 'rebase rewrites commits that already exist on the remote' });
    } else if (g.sub === 'commit' && c.scan_commits && repo) {
      const found = stagedSecrets(repo.root, g.args.some((a) => a === '-a' || a === '--all' || /^-[a-zA-Z]*a/.test(a)));
      const msg = g.args.flatMap((a, i) => (a === '-m' || a === '--message' ? [g.args[i + 1] ?? ''] : a.startsWith('--message=') ? [a.slice(10)] : [])).join('\n');
      found.push(...secretsIn(msg));
      if (found.length) out.push({ rule_id: 'git.commit_secret', name: 'Commit contains a secret', severity: 'HIGH', decision: 'deny', reason: `staged changes contain ${found.map((f) => `${f.label} (${f.fingerprint})`).join(', ')}; remove them before committing` });
    }
  }
  return out;
}

const git = (root: string, args: string[]) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', windowsHide: true, timeout: 5000, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });

function hasUpstream(root: string) { try { git(root, ['rev-parse', '--abbrev-ref', '@{upstream}']); return true; } catch { return false; } }

/** Secrets in added lines (fingerprints only: first 8 hex of SHA-256, never the value). */
export function secretsIn(text: string) {
  const out: { label: string; fingerprint: string }[] = [];
  for (const p of SECRET_PATTERNS) {
    if (p.label === 'assigned_secret' || p.label === 'bearer_token') continue; // too generic for a blocking decision
    p.re.lastIndex = 0;
    for (const m of text.matchAll(p.re)) {
      out.push({ label: p.label, fingerprint: createHash('sha256').update(m[0]).digest('hex').slice(0, 8) });
      if (out.length >= 20) return out;
    }
  }
  return out;
}

export function stagedSecrets(root: string, all: boolean) {
  let diff = '';
  try { diff = git(root, ['diff', all ? 'HEAD' : '--cached', '--no-color', '--unified=0']); } catch { try { if (all) diff = git(root, ['diff', '--cached', '--no-color', '--unified=0']); } catch { return []; } }
  return secretsIn(diff.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n'));
}

// ---------- managed hook set (opt-in, core.hooksPath) ----------
/**
 * Writes pre-commit, pre-push and commit-msg hooks into `<dataDir>/git-hooks`. They call the gate only inside agent
 * sessions launched by `cortextrace run` (CORTEXTRACE_SESSION_ID set), chain to the repository's own hooks, and stay
 * fail-open when Cortextrace is not running (the command-line gate is the enforcing layer).
 */
export function writeHookSet(dataDir: string, apiBase: string, ingestHeaderFile: string, attribution: boolean): string {
  const dir = join(dataDir, 'git-hooks');
  mkdirSync(dir, { recursive: true });
  const ask = (target: string) => `body=$(printf '{"kind":"command","target":"%s","agent_type":"%s","session_id":"%s","arguments":{"cwd":"%s"}}' "${target}" "\${CORTEXTRACE_AGENT:-agent}" "$CORTEXTRACE_SESSION_ID" "$(pwd)")
r=$(curl -s -m 30 -H @"${ingestHeaderFile.replace(/\\/g, '/')}" -H 'content-type: application/json' --data "$body" ${apiBase}/api/v2/gate/decide) || exit 0
case "$r" in *'"decision":"deny"'*) echo "Cortextrace blocked this: $r" >&2; exit 1;; esac`;
  const chain = (name: string) => `top=$(git rev-parse --git-dir 2>/dev/null); [ -x "$top/hooks/${name}" ] && { "$top/hooks/${name}" "$@" || exit $?; }`;
  const head = '#!/bin/sh\n# cortextrace managed hook (item 40). Remove with Settings > Git guardrails.\n';
  const files: Record<string, string> = {
    'pre-commit': `${head}${chain('pre-commit')}\n[ -n "$CORTEXTRACE_SESSION_ID" ] || exit 0\n${ask('git commit')}\nexit 0\n`,
    'pre-push': `${head}${chain('pre-push')}\n[ -n "$CORTEXTRACE_SESSION_ID" ] || exit 0\nwhile read lref lsha rref rsha; do\n  f=''; case "$rsha" in 0000000000000000000000000000000000000000) ;; *) git merge-base --is-ancestor "$rsha" "$lsha" 2>/dev/null || f=' --force';; esac\n  ${ask('git push$f $2 ${rref#refs/heads/}').replace(/\n/g, '\n  ')}\ndone\nexit 0\n`,
    'commit-msg': `${head}${chain('commit-msg')}\n${attribution ? '[ -n "$CORTEXTRACE_SESSION_ID" ] && printf \'\\nAgent: %s; Session: %s\\n\' "\${CORTEXTRACE_AGENT:-agent}" "$CORTEXTRACE_SESSION_ID" >> "$1"\n' : ''}exit 0\n`,
  };
  for (const [n, body] of Object.entries(files)) { writeFileSync(join(dir, n), body.replace(/\r/g, '')); try { chmodSync(join(dir, n), 0o755); } catch { /* windows */ } }
  return dir;
}

export const gitConfig = (args: string[]) => { try { return execFileSync('git', ['config', '--global', ...args], { encoding: 'utf8', windowsHide: true, timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return null; } };
