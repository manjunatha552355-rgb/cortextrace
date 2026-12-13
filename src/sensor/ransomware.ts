// Ransomware detection and rollback policy (item 71): the reference the native sensor's minifilter / ES / BPF code
// mirrors (sensor/core/src/ransomware.rs). Detection works from file telemetry; rollback keeps a bounded, short-lived
// cache of original versions. Both are pure TypeScript so the acceptance simulator can run here without a driver.
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';

export type RansomSignal = 'canary_touched' | 'mass_rename' | 'entropy_rise' | 'ransom_note' | 'shadow_copy_delete' | 'backup_tamper';
export interface FileOp { pid: number; op: 'create' | 'modify' | 'delete' | 'rename'; path: string; new_path?: string | null; entropy?: number | null; at: number }
export interface RansomHit { pid: number; signal: RansomSignal; files_affected: number; paths: string[] }

export const RANSOM_NOTE = /(^|[\\/])(readme[-_ ]?(to[-_ ]?)?(decrypt|restore|recover)[^\\/]*|how[-_ ]?to[-_ ](decrypt|recover)[^\\/]*|decrypt[-_ ]?(my[-_ ])?files[^\\/]*|restore[-_ ]?my[-_ ]?files[^\\/]*|_?readme_for_unlock[^\\/]*)\.(txt|html|hta)$/i;
export const SHADOW_DELETE = /vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete\s+(catalog|backup)|tmutil\s+(delete|deletelocalsnapshots)/i;
/** entropy (bits per byte) above which a rewritten file looks encrypted or compressed */
export const HIGH_ENTROPY = 7.2;

export interface GuardOptions { threshold?: number; windowMs?: number; canaries?: readonly string[]; allowlistedPids?: ReadonlySet<number>; allowedFolders?: readonly string[] }

/**
 * Per-process sliding window. A process that rewrites or renames `threshold` (default 5) distinct files within the
 * window with high entropy or a changed extension, touches a canary, or drops a ransom note is flagged: well within
 * the acceptance bound of 10 files. Signed bulk-compression tools are excluded through allowlistedPids (the sensor
 * resolves the signer allowlist) and per-folder exceptions through allowedFolders.
 */
export class RansomwareGuard {
  private win = new Map<number, { at: number; path: string; kind: 'rename' | 'entropy' }[]>();
  private raised = new Set<string>();
  private o: Required<GuardOptions>;
  constructor(o: GuardOptions = {}) {
    this.o = { threshold: o.threshold ?? 5, windowMs: o.windowMs ?? 10_000, canaries: o.canaries ?? [], allowlistedPids: o.allowlistedPids ?? new Set(), allowedFolders: o.allowedFolders ?? [] };
  }

  observe(f: FileOp): RansomHit | null {
    if (this.o.allowlistedPids.has(f.pid)) return null;
    const n = (p: string) => p.replace(/\\/g, '/').toLowerCase();
    if (this.o.allowedFolders.some((d) => n(f.path).startsWith(`${n(d).replace(/\/$/, '')}/`))) return null;
    const once = (signal: RansomSignal, paths: string[]): RansomHit | null => {
      const k = `${f.pid}:${signal}`;
      if (this.raised.has(k)) return null;
      this.raised.add(k);
      return { pid: f.pid, signal, files_affected: paths.length, paths };
    };
    if (this.o.canaries.some((c) => n(c) === n(f.path)) && f.op !== 'create') return once('canary_touched', [f.path]);
    if (f.op === 'create' && RANSOM_NOTE.test(f.path)) return once('ransom_note', [f.path]);
    const ext = (p: string) => /\.[^./\\]+$/.exec(p)?.[0]?.toLowerCase() ?? '';
    const renamed = f.op === 'rename' && !!f.new_path && ext(f.new_path) !== ext(f.path);
    const hot = (f.op === 'modify' || f.op === 'create') && (f.entropy ?? 0) >= HIGH_ENTROPY;
    if (!renamed && !hot) return null;
    const w = (this.win.get(f.pid) ?? []).filter((e) => f.at - e.at <= this.o.windowMs);
    w.push({ at: f.at, path: f.path, kind: renamed ? 'rename' : 'entropy' });
    this.win.set(f.pid, w);
    const distinct = [...new Set(w.map((e) => e.path))];
    if (distinct.length >= this.o.threshold) return once(w.filter((e) => e.kind === 'rename').length >= distinct.length / 2 ? 'mass_rename' : 'entropy_rise', distinct);
    return null;
  }

  /** a command line that deletes shadow copies or backups */
  observeCommand(pid: number, cmdline: string): RansomHit | null {
    if (!SHADOW_DELETE.test(cmdline) || this.raised.has(`${pid}:shadow_copy_delete`)) return null;
    this.raised.add(`${pid}:shadow_copy_delete`);
    return { pid, signal: 'shadow_copy_delete', files_affected: 0, paths: [] };
  }
}

/** The quarantine_id of a range restore (RESTORE_FILE with path '*'); parsed identically by sensor/core/src/restore.rs. */
export const cacheRangeId = (from: number, to: number) => `cache:${from}-${to}`;
export function parseCacheRange(id: string): [number, number] | null {
  const m = /^cache:(\d+)-(\d+)$/.exec(id);
  if (!m) return null;
  const [from, to] = [Number(m[1]), Number(m[2])];
  return Number.isSafeInteger(from) && Number.isSafeInteger(to) && from <= to ? [from, to] : null;
}

export interface CacheEntry { id: string; original: string; cached: string; bytes: number; at: number; sha256: string; restored_at: number | null }

/**
 * Protected cache of original file versions (spec: default 5 GB and 24 hours). The native sensor does copy-on-write
 * before a high-rate writer's first modification; this reference does a copy, with the same cap, expiry and
 * restore semantics. Oldest entries are evicted first; one file is cached once per incident.
 */
export class FileCache {
  readonly dir: string;
  private entries = new Map<string, CacheEntry>();
  private capBytes: number;
  private ttlMs: number;
  private clock: () => number;
  constructor(dir: string, o: { capBytes: number; ttlMs: number; clock?: () => number }) {
    this.dir = dir; this.capBytes = o.capBytes; this.ttlMs = o.ttlMs; this.clock = o.clock ?? Date.now;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  get used() { return [...this.entries.values()].reduce((a, e) => a + e.bytes, 0); }
  list() { return [...this.entries.values()]; }

  /** Copies the file's current content into the cache. Returns null when the file is gone, too large for the cap, or already cached. */
  preserve(path: string): CacheEntry | null {
    this.expire();
    if ([...this.entries.values()].some((e) => e.original === path && e.restored_at === null)) return null;
    let size: number;
    try { size = statSync(path).size; } catch { return null; }
    if (size > this.capBytes) return null;
    while (this.used + size > this.capBytes) { const old = [...this.entries.values()].sort((a, b) => a.at - b.at)[0]; if (!old) break; this.drop(old); }
    const id = createHash('sha256').update(`${path}\0${this.clock()}\0${this.entries.size}`).digest('hex').slice(0, 24);
    const cached = join(this.dir, id);
    copyFileSync(path, cached);
    const e: CacheEntry = { id, original: path, cached, bytes: size, at: this.clock(), sha256: createHash('sha256').update(readFileSync(cached)).digest('hex'), restored_at: null };
    this.entries.set(id, e);
    return e;
  }

  expire() { for (const e of this.entries.values()) if (this.clock() - e.at > this.ttlMs) this.drop(e); }
  private drop(e: CacheEntry) { rmSync(e.cached, { force: true }); this.entries.delete(e.id); }

  /** Restores cached originals (all, or those whose original path is listed). A restore never overwrites a file with a cache copy whose hash no longer matches. */
  restore(only?: readonly string[]): { restored: string[]; failed: string[] } {
    this.expire();
    const restored: string[] = [], failed: string[] = [];
    for (const e of this.entries.values()) {
      if (e.restored_at !== null || (only && !only.includes(e.original))) continue;
      try {
        if (createHash('sha256').update(readFileSync(e.cached)).digest('hex') !== e.sha256) throw new Error('cache entry altered');
        mkdirSync(dirname(e.original), { recursive: true });
        const tmp = `${e.original}.restore-${process.pid}`;
        copyFileSync(e.cached, tmp);
        renameSync(tmp, e.original);
        e.restored_at = this.clock();
        restored.push(e.original);
      } catch { failed.push(e.original); }
    }
    return { restored, failed };
  }

  purge() { for (const e of [...this.entries.values()]) this.drop(e); }
}

/** Re-reads the cache directory size (used by tests to prove nothing outside the cap is retained). */
export const cacheDirBytes = (dir: string) => (existsSync(dir) ? readdirSync(dir).reduce((a, f) => a + statSync(join(dir, f)).size, 0) : 0);
