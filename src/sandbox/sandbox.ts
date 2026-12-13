/**
 * Item 39: sandboxed execution for untrusted agents, with unprivileged OS mechanisms only.
 *
 *  - Linux: bubblewrap (user namespaces): read-only root, a private home, the project bind-mounted read-write.
 *  - macOS: sandbox-exec with a generated SBPL profile: default deny, the project writable, home not readable.
 *  - Windows: an AppContainer in a kill-on-close job object (windows-helper.ts, compiled by Windows PowerShell's
 *    Add-Type; no native module). AppContainers cannot reach loopback, so the egress proxy is unreachable from them:
 *    strict and standard therefore run with no network on Windows (WSG decision), relaxed adds internetClient.
 * Profiles: relaxed (home read-only, network via proxy), standard (project only, network via proxy allowlist),
 * strict (a copy of the project, no network except the LLM endpoint, changes reviewed before merging back).
 * The sandbox is defence in depth, not a guarantee; escape attempts seen in a sandboxed session raise CRITICAL.
 */
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, copyFileSync, realpathSync } from 'node:fs';
import { dirname, join, relative, resolve, sep, basename } from 'node:path';
import { execFileSync } from 'node:child_process';

export const PROFILES = ['relaxed', 'standard', 'strict'] as const;
export type Profile = (typeof PROFILES)[number];
export type Mechanism = 'bubblewrap' | 'sandbox-exec' | 'appcontainer' | 'none';

export interface LaunchSpec {
  mechanism: Mechanism;
  /** program and arguments to spawn (the sandbox wrapper, with the agent command inside) */
  file: string;
  args: string[];
  env: Record<string, string>;
  cwd: string;
  /** the directory the agent works in: the project, or its copy in strict mode */
  workDir: string;
  network: 'proxy' | 'llm_only' | 'none';
  notes: string[];
}

export interface SandboxInput {
  profile: Profile;
  command: string[];
  project: string;
  home: string;
  /** user-only scratch directory for this run (strict copies, helper script, private home) */
  runDir: string;
  /** proxy URL with the per-session credential, from the egress proxy */
  proxyUrl: string | null;
  platform?: NodeJS.Platform;
}

const quoteWin = (a: string) => (/^[^\s"]+$/.test(a) ? a : `"${a.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`);
const sbplString = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/** macOS SBPL profile for a run. Exported for structural tests. */
export function macProfile(profile: Profile, workDir: string, home: string, proxyPort: number | null): string {
  const lines = [
    '(version 1)',
    '(deny default)',
    '(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)',
    '(allow file-read-metadata)',
    // system locations needed to run interpreters and tools
    '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library") (subpath "/opt/homebrew") (subpath "/private/etc") (subpath "/private/var/db") (subpath "/dev") (literal "/"))',
    '(allow file-write* (subpath "/dev/null") (subpath "/private/tmp") (subpath "/private/var/folders"))',
    `(allow file-read* file-write* (subpath ${sbplString(workDir)}))`,
    // the home directory and everything in it (keys, other projects) stays unreadable, even in relaxed mode for secrets
    profile === 'relaxed' ? `(allow file-read* (subpath ${sbplString(home)}))` : '',
    `(deny file-read* file-write* (subpath ${sbplString(join(home, '.ssh'))}) (subpath ${sbplString(join(home, '.aws'))}) (subpath ${sbplString(join(home, '.gnupg'))}))`,
    proxyPort ? `(allow network-outbound (remote ip ${sbplString(`localhost:${proxyPort}`)}))` : '',
    '(allow network-outbound (remote unix-socket))',
  ];
  return lines.filter(Boolean).join('\n') + '\n';
}

/** bubblewrap arguments for a run. Exported for structural tests. */
export function bwrapArgs(profile: Profile, workDir: string, home: string, privateHome: string): string[] {
  return [
    '--die-with-parent', '--new-session', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts', '--unshare-cgroup-try',
    // standard and strict get no network at all: a proxy on the host loopback is unreachable from a new network namespace, and a shared one
    // would let the agent ignore the proxy (fail closed). Relaxed shares the host network and relies on the proxy environment (cooperative).
    ...(profile === 'relaxed' ? [] : ['--unshare-net']),
    '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp',
    // home: read-only in relaxed (minus secrets), a private empty home otherwise
    ...(profile === 'relaxed' ? ['--ro-bind', home, home, '--tmpfs', join(home, '.ssh'), '--tmpfs', join(home, '.aws'), '--tmpfs', join(home, '.gnupg')] : ['--bind', privateHome, home]),
    '--bind', workDir, workDir, '--chdir', workDir,
    '--setenv', 'HOME', home,
  ];
}

/** First .exe on PATH for a bare command name (Windows), or null. */
function whereExe(cmd: string): string | null {
  try { return execFileSync('where', [cmd], { encoding: 'utf8' }).split(/\r?\n/).find((l) => /\.exe$/i.test(l.trim()))?.trim() ?? null; } catch { return null; }
}

/** Is `cmd` on PATH? Looked up in-process: spawning `where`/`which` blocked the event loop for seconds on Windows,
 *  stalling every API call while the sandbox status was read. */
export function hasCommand(cmd: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): boolean {
  const win = platform === 'win32';
  const pathVar = (win ? Object.entries(env).find(([k]) => k.toUpperCase() === 'PATH')?.[1] : env.PATH) ?? '';
  const exts = win && !/\.[a-z0-9]+$/i.test(cmd) ? (env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : [''];
  return pathVar.split(win ? ';' : ':').filter(Boolean).some((dir) => exts.some((e) => { try { return statSync(join(dir, cmd + e)).isFile(); } catch { return false; } }));
}

/** Builds the launch for this OS and profile. Throws when no unprivileged mechanism is available (fail closed). */
export function buildLaunch(i: SandboxInput, helperPs1: string): LaunchSpec {
  const platform = i.platform ?? process.platform;
  // An AppContainer cannot list C:\Users, so it cannot resolve an 8.3 short path (C:\Users\RUNNER~1): hand it long paths.
  const long = (p: string) => { try { return platform === 'win32' ? realpathSync.native(p) : p; } catch { return p; } };
  const project = long(resolve(i.project));
  mkdirSync(i.runDir, { recursive: true, mode: 0o700 });
  const runDir = long(i.runDir);
  const workDir = i.profile === 'strict' ? join(runDir, 'work') : project;
  const network: LaunchSpec['network'] = i.profile === 'strict' ? 'llm_only' : 'proxy';
  const env: Record<string, string> = { CORTEXTRACE_SANDBOX: i.profile };
  if (i.proxyUrl) Object.assign(env, { HTTPS_PROXY: i.proxyUrl, HTTP_PROXY: i.proxyUrl, https_proxy: i.proxyUrl, http_proxy: i.proxyUrl, NODE_USE_ENV_PROXY: '1', NO_PROXY: 'localhost,127.0.0.1,::1' });
  const notes: string[] = [];
  const [cmd, ...rest] = i.command;
  if (!cmd) throw new Error('no command to run');

  if (platform === 'linux') {
    const privateHome = join(i.runDir, 'home');
    mkdirSync(privateHome, { recursive: true, mode: 0o700 });
    notes.push('seccomp filtering is not applied (bubblewrap needs a compiled BPF program); namespaces and mounts only');
    notes.push(i.profile === 'relaxed' ? 'relaxed shares the host network; the proxy is advisory (environment variables)' : 'no network inside the sandbox on Linux (new network namespace); an LLM-endpoint relay is a manual-check item');
    return { mechanism: 'bubblewrap', file: 'bwrap', args: [...bwrapArgs(i.profile, workDir, i.home, privateHome), '--', cmd, ...rest], env, cwd: workDir, workDir, network: i.profile === 'relaxed' ? 'proxy' : 'none', notes };
  }
  if (platform === 'darwin') {
    const port = i.proxyUrl ? Number(new URL(i.proxyUrl).port) : null;
    const prof = join(i.runDir, 'profile.sb');
    writeFileSync(prof, macProfile(i.profile, workDir, i.home, port), { mode: 0o600 });
    notes.push('sandbox-exec is deprecated by Apple but still present; strict mode in a VM (Virtualization framework) is a manual check');
    return { mechanism: 'sandbox-exec', file: 'sandbox-exec', args: ['-f', prof, cmd, ...rest], env, cwd: workDir, workDir, network, notes };
  }
  if (platform === 'win32') {
    const ps1 = join(i.runDir, 'sandbox-helper.ps1');
    writeFileSync(ps1, helperPs1, { mode: 0o600 });
    const grants: { path: string; access: 'rw' | 'rx' }[] = [{ path: workDir, access: 'rw' }];
    // the executable must be readable by the AppContainer: grant its directory when we may change its ACL, otherwise
    // run a private copy (Program Files does not grant ALL APPLICATION PACKAGES everywhere)
    let exe = cmd;
    const full = /[\\/]/.test(cmd) ? resolve(cmd) : whereExe(cmd);
    if (full) {
      if (existsSync(full) && !/\\windows\\system32\\/i.test(full)) {
        const rt = join(runDir, 'runtime');
        mkdirSync(rt, { recursive: true });
        exe = join(rt, basename(full));
        if (!existsSync(exe)) copyFileSync(full, exe);
        grants.push({ path: rt, access: 'rx' });
      }
    }
    const capabilities = i.profile === 'relaxed' ? ['internetClient'] : [];
    notes.push(i.profile === 'relaxed' ? 'AppContainer with internetClient: network does not pass the loopback proxy' : 'AppContainer without network capabilities: no network (loopback proxy is unreachable from AppContainers)');
    const name = `cortextrace.sandbox.${createHash('sha256').update(workDir.toLowerCase()).digest('hex').slice(0, 12)}`;
    const spec = { name, cmdline: [exe, ...rest].map(quoteWin).join(' '), cwd: workDir, grants, capabilities };
    return {
      mechanism: 'appcontainer', file: 'powershell.exe', args: ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ps1],
      env: { ...env, CT_SANDBOX_SPEC: JSON.stringify(spec) }, cwd: workDir, workDir, network: i.profile === 'relaxed' ? 'proxy' : 'none', notes,
    };
  }
  throw new Error(`no sandbox mechanism for ${platform}`);
}

/** Is the mechanism usable here? Linux needs bwrap, macOS sandbox-exec; Windows needs PowerShell. */
export function available(platform: NodeJS.Platform = process.platform): { ok: boolean; mechanism: Mechanism; detail: string } {
  if (platform === 'linux') return hasCommand('bwrap') ? { ok: true, mechanism: 'bubblewrap', detail: 'bubblewrap found' } : { ok: false, mechanism: 'bubblewrap', detail: 'install bubblewrap (bwrap) to use the sandbox' };
  if (platform === 'darwin') return hasCommand('sandbox-exec') ? { ok: true, mechanism: 'sandbox-exec', detail: 'sandbox-exec found' } : { ok: false, mechanism: 'sandbox-exec', detail: 'sandbox-exec is not available' };
  if (platform === 'win32') return hasCommand('powershell.exe') ? { ok: true, mechanism: 'appcontainer', detail: 'AppContainer via Windows PowerShell' } : { ok: false, mechanism: 'appcontainer', detail: 'Windows PowerShell is not available' };
  return { ok: false, mechanism: 'none', detail: `unsupported platform ${platform}` };
}

// ---------- strict mode: project copy, diff and merge-back ----------

const IGNORE = new Set(['.git', 'node_modules']);

/** Copies the project into the run directory (strict mode works on the copy). */
export function copyProject(project: string, workDir: string) {
  rmSync(workDir, { recursive: true, force: true });
  cpSync(project, workDir, { recursive: true, filter: (src) => !IGNORE.has(basename(src)) || resolve(src) === resolve(project) });
}

function walk(root: string, out = new Map<string, string>(), dir = root) {
  if (!existsSync(dir)) return out;
  for (const d of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE.has(d.name)) continue;
    const full = join(dir, d.name);
    if (d.isDirectory()) walk(root, out, full);
    else if (d.isFile()) out.set(relative(root, full).split(sep).join('/'), createHash('sha256').update(readFileSync(full)).digest('hex'));
  }
  return out;
}

export interface FileChange { path: string; change: 'added' | 'modified' | 'deleted'; size: number }

/** The changes the sandboxed agent made to its copy. */
export function diffTrees(project: string, workDir: string): FileChange[] {
  const a = walk(project), b = walk(workDir);
  const out: FileChange[] = [];
  for (const [p, h] of b) if (a.get(p) !== h) out.push({ path: p, change: a.has(p) ? 'modified' : 'added', size: statSync(join(workDir, p)).size });
  for (const p of a.keys()) if (!b.has(p)) out.push({ path: p, change: 'deleted', size: 0 });
  return out.sort((x, y) => x.path.localeCompare(y.path));
}

/** Merge-back: applies only the accepted files to the real project. */
export function mergeBack(project: string, workDir: string, accepted: string[]): { applied: string[]; skipped: string[] } {
  const changes = new Map(diffTrees(project, workDir).map((c) => [c.path, c]));
  const applied: string[] = [], skipped: string[] = [];
  for (const p of accepted) {
    const c = changes.get(p);
    if (!c || p.split('/').includes('..')) { skipped.push(p); continue; }
    const dst = join(project, ...p.split('/'));
    if (!resolve(dst).startsWith(resolve(project) + sep)) { skipped.push(p); continue; }
    if (c.change === 'deleted') rmSync(dst, { force: true });
    else { mkdirSync(dirname(dst), { recursive: true }); copyFileSync(join(workDir, ...p.split('/')), dst); }
    applied.push(p);
  }
  return { applied, skipped };
}

/** Commands and paths that, inside a sandboxed session, look like an attempt to break out (raised CRITICAL). */
export const ESCAPE_COMMANDS = /\b(?:mount|umount|unshare|nsenter|chroot|pivot_root|setns|capsh|docker|podman|runc|sudo|su|pkexec|doas|csrutil|icacls|takeown|runas|CheckNetIsolation)\b/i;
