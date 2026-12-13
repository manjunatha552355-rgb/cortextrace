// Item 16: data classification of paths and repos. Engine-assigned (contract C-5): file names, repo remotes and marker
// files only, never file content (the v1 privacy promise).
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, basename, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { DATA_CLASSES, type DataClass } from '../core/schema.ts';
import { globMatch } from '../detection/policy.ts';
import type { Store } from '../storage/db.ts';

export const PATTERN_TYPES = ['path', 'repo', 'file_glob', 'marker', 'dlp_label'] as const;
export type PatternType = (typeof PATTERN_TYPES)[number];
export interface ClassificationRule { rule_id: string; pattern_type: PatternType; pattern: string; label: DataClass; priority: number; created_at: number; updated_at: number; created_by: string }

export const labelRank = (l: DataClass) => DATA_CLASSES.indexOf(l);
export const maxLabel = (a: DataClass, b: DataClass): DataClass => (labelRank(a) >= labelRank(b) ? a : b);
export const MARKER_FILE = join('.cortextrace', 'classification.yaml');

const norm = (p: string) => p.replace(/\\/g, '/');

/** `git@github.com:acme/payments.git`, `https://github.com/acme/payments` -> `github.com/acme/payments` */
export function normalizeRemote(url: string): string {
  const s = url.trim().replace(/\.git$/, '').replace(/\/+$/, '');
  const scp = /^[\w.-]+@([^:/]+):(.+)$/.exec(s);
  if (scp) return `${scp[1]}/${scp[2]}`.toLowerCase();
  try { const u = new URL(s); return `${u.hostname}${u.pathname}`.toLowerCase(); } catch { return s.toLowerCase(); }
}

/** Remotes of the repository containing `path` (walks up to the `.git` directory; reads only `.git/config`). */
export function repoInfo(path: string): { root: string; remotes: Record<string, string>; branch: string | null } | null {
  let dir = resolve(path);
  try { if (!statSync(dir).isDirectory()) dir = dirname(dir); } catch { dir = dirname(dir); }
  for (let i = 0; i < 40; i++) {
    const git = join(dir, '.git');
    if (existsSync(git)) {
      let gitDir = git;
      try {
        if (!statSync(git).isDirectory()) { const m = /gitdir:\s*(.+)/.exec(readFileSync(git, 'utf8')); if (m) gitDir = resolve(dir, m[1]!.trim()); }
        const cfg = readFileSync(join(gitDir, 'config'), 'utf8');
        const remotes: Record<string, string> = {};
        for (const m of cfg.matchAll(/\[remote\s+"([^"]+)"\]([^[]*)/g)) { const u = /^\s*url\s*=\s*(.+)$/m.exec(m[2]!)?.[1]; if (u) remotes[m[1]!] = u.trim(); }
        let branch: string | null = null;
        try { branch = /^ref: refs\/heads\/(.+)$/m.exec(readFileSync(join(gitDir, 'HEAD'), 'utf8'))?.[1]?.trim() ?? null; } catch { /* detached */ }
        return { root: dir, remotes, branch };
      } catch { return { root: dir, remotes: {}, branch: null }; }
    }
    const up = dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  return null;
}

export interface Classified { label: DataClass; source: 'rule' | 'marker' | 'default'; rule_id: string | null }

/**
 * Highest label wins across admin rules; with no matching rule the default applies. A marker file
 * (`.cortextrace/classification.yaml`, `label: restricted`) can only raise the result, never lower an admin rule or the
 * default (item 16 security).
 */
export class Classifier {
  private store: Store;
  private defaultLabel: () => DataClass;
  private cache = new Map<string, { at: number; v: Classified }>();
  private rulesCache: ClassificationRule[] | null = null;

  constructor(store: Store, defaultLabel: () => DataClass) { this.store = store; this.defaultLabel = defaultLabel; }

  rules(): ClassificationRule[] {
    return this.rulesCache ??= this.store.db.prepare('SELECT * FROM classifications ORDER BY priority DESC, created_at').all() as unknown as ClassificationRule[];
  }

  save(r: { rule_id?: string | null; pattern_type: PatternType; pattern: string; label: DataClass; priority?: number }, by: string): ClassificationRule {
    if (!r.pattern.trim() || r.pattern.length > 1024) throw new Error('pattern must be 1 to 1024 characters');
    const now = Date.now();
    const row: ClassificationRule = { rule_id: r.rule_id ?? randomUUID(), pattern_type: r.pattern_type, pattern: r.pattern_type === 'repo' ? normalizeRemote(r.pattern) : r.pattern.trim(), label: r.label, priority: r.priority ?? 0, created_at: now, updated_at: now, created_by: by };
    this.store.db.prepare(`INSERT INTO classifications (rule_id,pattern_type,pattern,label,priority,created_at,updated_at,created_by) VALUES (?,?,?,?,?,?,?,?)
      ON CONFLICT(rule_id) DO UPDATE SET pattern_type=excluded.pattern_type, pattern=excluded.pattern, label=excluded.label, priority=excluded.priority, updated_at=excluded.updated_at`)
      .run(row.rule_id, row.pattern_type, row.pattern, row.label, row.priority, row.created_at, row.updated_at, row.created_by);
    this.invalidate();
    return row;
  }

  remove(ruleId: string) { this.store.db.prepare('DELETE FROM classifications WHERE rule_id = ?').run(ruleId); this.invalidate(); }
  get(ruleId: string) { return this.rules().find((r) => r.rule_id === ruleId) ?? null; }
  invalidate() { this.rulesCache = null; this.cache.clear(); }

  /** Classifies a file or directory path (and the repo it lives in). Cached for 30 s per path. */
  classify(path: string): Classified {
    const key = norm(path);
    const hit = this.cache.get(key);
    if (hit && Date.now() - hit.at < 30_000) return hit.v;
    const v = this.compute(path);
    if (this.cache.size > 5000) this.cache.clear();
    this.cache.set(key, { at: Date.now(), v });
    return v;
  }

  private compute(path: string): Classified {
    const p = norm(path);
    const name = basename(p);
    let best: { label: DataClass; rule_id: string } | null = null;
    let repo: ReturnType<typeof repoInfo> | undefined;
    for (const r of this.rules()) {
      let hit = false;
      if (r.pattern_type === 'path') hit = globMatch(p, r.pattern) || globMatch(p, `${r.pattern.replace(/\/+$/, '')}/**`);
      else if (r.pattern_type === 'file_glob') hit = globMatch(name, r.pattern) || globMatch(p, r.pattern);
      else if (r.pattern_type === 'repo') {
        // a clone under another folder name still matches: by remote URL, not folder (item 16 edge case)
        repo ??= repoInfo(path);
        hit = !!repo && Object.values(repo.remotes).some((u) => globMatch(normalizeRemote(u), r.pattern));
      }
      if (hit && (!best || labelRank(r.label) > labelRank(best.label))) best = { label: r.label, rule_id: r.rule_id };
    }
    const base: Classified = best ? { label: best.label, source: 'rule', rule_id: best.rule_id } : { label: this.defaultLabel(), source: 'default', rule_id: null };
    const marker = markerLabel(path);
    return marker && labelRank(marker) > labelRank(base.label) ? { label: marker, source: 'marker', rule_id: null } : base;
  }
}

/** Nearest `.cortextrace/classification.yaml` above the path: `label: <public|internal|confidential|restricted>`. */
export function markerLabel(path: string): DataClass | null {
  let dir = resolve(path);
  for (let i = 0; i < 40; i++) {
    const f = join(dir, MARKER_FILE);
    if (existsSync(f)) {
      try {
        const doc = parseYaml(readFileSync(f, 'utf8').slice(0, 16_384), { maxAliasCount: 10 }) as { label?: unknown } | null;
        return (DATA_CLASSES as readonly string[]).includes(String(doc?.label)) ? (doc!.label as DataClass) : null;
      } catch { return null; }
    }
    const up = dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  return null;
}
