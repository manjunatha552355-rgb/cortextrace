/**
 * Item 44: rollback of agent file changes from content-addressed, encrypted, local-only snapshots.
 *
 * Privacy boundary (WSG decision): file contents are NOT collected by default. Snapshots exist only for workspaces the
 * user opted in (rollback.workspaces) or every watched workspace when rollback.enabled is set by policy; they stay on
 * this device (user-only files, AES-256-GCM with a device key), are never sent anywhere, and expire after
 * rollback.retention_days. Ransomware rollback of arbitrary files (item 71) belongs to the privileged sensor.
 *
 * A session gets a base snapshot of its workspace when it starts; every change the engine sees afterwards is recorded
 * as a new version (deleted = no content). Restoring picks, per file, the version at the chosen point and writes it
 * back byte-identical. When the file changed since the agent's last recorded version (the user edited it), the restore
 * never overwrites: text files get conflict markers, binary files get a `.cortextrace-restored` copy next to them.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { promises as fsp, existsSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join, relative, dirname, sep, resolve } from 'node:path';
import type { Store } from '../storage/db.ts';
import { FileBlobStore } from '../storage/blobs.ts';

export interface SnapshotLimits { max_bytes_per_session: number; max_file_bytes: number; retention_days: number; ignore: string[] }
export interface SnapshotRow { snapshot_id: string; session_id: string; workspace: string; kind: string; ref_or_path: string; files_count: number; bytes: number; created_at: number; expires_at: number; status: string }
export interface PlanItem { rel_path: string; action: 'restore' | 'delete' | 'none'; target_sha256: string | null; current_sha256: string | null; agent_sha256: string | null; conflict: boolean; size: number }

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const objKey = (h: string) => `snapshots/objects/${h.slice(0, 2)}/${h}`;

export class SnapshotStore {
  private store: Store;
  private blobs: FileBlobStore;
  private key: Buffer;
  private hashCache = new Map<string, { size: number; mtime: number; sha: string }>();
  private active = new Map<string, { snapshot_id: string; workspace: string; ready: Promise<void>; bytes: number; chain: Promise<void> }>();

  constructor(store: Store, root: string, key: Buffer) {
    this.store = store;
    this.blobs = new FileBlobStore(root);
    this.key = key;
  }

  private put(data: Buffer): string {
    const h = sha(data);
    const k = objKey(h);
    if (!this.blobs.head(k)) {
      const iv = randomBytes(12);
      const c = createCipheriv('aes-256-gcm', this.key, iv);
      const enc = Buffer.concat([c.update(data), c.final()]);
      this.blobs.put(k, Buffer.concat([iv, c.getAuthTag(), enc]));
    }
    return h;
  }

  /** Decrypted content of an object, verified against its address. */
  read(h: string): Buffer {
    const got = this.blobs.get(objKey(h));
    if (!got) throw new Error(`snapshot object ${h.slice(0, 12)} is missing`);
    const d = createDecipheriv('aes-256-gcm', this.key, got.data.subarray(0, 12));
    d.setAuthTag(got.data.subarray(12, 28));
    const plain = Buffer.concat([d.update(got.data.subarray(28)), d.final()]);
    if (sha(plain) !== h) throw new Error('snapshot object failed its integrity check');
    return plain;
  }

  isActive(sessionId: string) { return this.active.has(sessionId); }
  /** The base snapshot and every capture queued so far have finished. */
  ready(sessionId: string): Promise<void> { const a = this.active.get(sessionId); return a ? a.ready.then(() => a.chain) : Promise.resolve(); }

  /** Base snapshot of the workspace at session start. Large or ignored files are skipped (and are not restorable). */
  begin(sessionId: string, workspace: string, limits: SnapshotLimits, stopped: () => boolean): SnapshotRow {
    const existing = this.store.db.prepare(`SELECT * FROM snapshots WHERE session_id = ? AND kind = 'cas' AND status != 'expired'`).get(sessionId) as SnapshotRow | undefined;
    if (existing) return existing;
    const now = Date.now();
    const row: SnapshotRow = { snapshot_id: randomUUID(), session_id: sessionId, workspace: resolve(workspace), kind: 'cas', ref_or_path: 'snapshots/objects', files_count: 0, bytes: 0, created_at: now, expires_at: now + limits.retention_days * 86400_000, status: 'capturing' };
    this.store.db.prepare('INSERT INTO snapshots (snapshot_id, session_id, workspace, kind, ref_or_path, files_count, bytes, created_at, expires_at, status) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(row.snapshot_id, row.session_id, row.workspace, row.kind, row.ref_or_path, 0, 0, row.created_at, row.expires_at, row.status);
    const state = { snapshot_id: row.snapshot_id, workspace: row.workspace, bytes: 0, ready: Promise.resolve(), chain: Promise.resolve() };
    state.ready = this.walk(row, limits, stopped, state).catch(() => {
      if (!stopped()) this.store.db.prepare(`UPDATE snapshots SET status = 'failed' WHERE snapshot_id = ?`).run(row.snapshot_id);
    });
    this.active.set(sessionId, state);
    return row;
  }

  private async walk(row: SnapshotRow, limits: SnapshotLimits, stopped: () => boolean, state: { bytes: number }) {
    const ignore = new Set(limits.ignore);
    const ins = this.store.db.prepare('INSERT OR IGNORE INTO snapshot_files (snapshot_id, rel_path, version, ts, sha256, size) VALUES (?,?,?,?,?,?)');
    let files = 0;
    const visit = async (dir: string): Promise<void> => {
      let entries;
      try { entries = await fsp.readdir(dir, { withFileTypes: true }); } catch { return; }
      for (const d of entries) {
        if (stopped()) return;
        if (ignore.has(d.name)) continue;
        const full = join(dir, d.name);
        if (d.isDirectory()) { await visit(full); continue; }
        if (!d.isFile()) continue; // symlinks and devices are never followed
        const st = await fsp.stat(full).catch(() => null);
        if (!st || st.size > limits.max_file_bytes || state.bytes + st.size > limits.max_bytes_per_session) continue;
        const cached = this.hashCache.get(full);
        let h: string;
        if (cached && cached.size === st.size && cached.mtime === st.mtimeMs && this.blobs.head(objKey(cached.sha))) h = cached.sha;
        else {
          const data = await fsp.readFile(full).catch(() => null);
          if (!data) continue;
          h = this.put(data);
          this.hashCache.set(full, { size: st.size, mtime: st.mtimeMs, sha: h });
        }
        if (stopped()) return;
        ins.run(row.snapshot_id, rel(row.workspace, full), 0, row.created_at, h, st.size);
        state.bytes += st.size;
        files++;
      }
    };
    await visit(row.workspace);
    if (stopped()) return;
    this.store.db.prepare(`UPDATE snapshots SET status = 'ready', files_count = ?, bytes = ? WHERE snapshot_id = ?`).run(files, state.bytes, row.snapshot_id);
  }

  /**
   * Records the state of a file after a change by the session. Content is read now; the first change to a file the base
   * snapshot did not hold records that the file was absent at session start.
   */
  capture(sessionId: string, absPath: string, ts: number, limits: SnapshotLimits): Promise<void> {
    const a = this.active.get(sessionId);
    if (!a) return Promise.resolve();
    // one at a time per session, in arrival order: version numbers must not race
    const run = a.chain.then(() => this.doCapture(a, absPath, ts, limits));
    a.chain = run.catch(() => {});
    return run;
  }

  private async doCapture(a: { snapshot_id: string; workspace: string; ready: Promise<void>; bytes: number }, absPath: string, ts: number, limits: SnapshotLimits) {
    await a.ready;
    const full = resolve(absPath);
    if (!full.toLowerCase().startsWith((a.workspace + sep).toLowerCase())) return;
    const r = rel(a.workspace, full);
    if (r.split('/').some((s) => limits.ignore.includes(s))) return;
    const last = this.store.db.prepare('SELECT MAX(version) v FROM snapshot_files WHERE snapshot_id = ? AND rel_path = ?').get(a.snapshot_id, r) as { v: number | null };
    let h: string | null = null, size = 0;
    const data = await fsp.readFile(full).catch(() => null);
    if (data) {
      if (data.length > limits.max_file_bytes || a.bytes + data.length > limits.max_bytes_per_session) return;
      h = this.put(data); size = data.length; a.bytes += size;
    }
    const ins = this.store.db.prepare('INSERT OR IGNORE INTO snapshot_files (snapshot_id, rel_path, version, ts, sha256, size) VALUES (?,?,?,?,?,?)');
    let v = last.v;
    if (v == null) { ins.run(a.snapshot_id, r, 0, 0, null, 0); v = 0; }
    ins.run(a.snapshot_id, r, v + 1, ts, h, size);
  }

  /**
   * Called by the gate before a write or delete is allowed: records the file as it is now as its version 0, so the base
   * snapshot walk (which may still be running) can never record the already-changed file. Synchronous by design.
   */
  preChange(sessionId: string, absPath: string, limits: SnapshotLimits) {
    const a = this.active.get(sessionId);
    if (!a) return;
    const full = resolve(absPath);
    if (!full.toLowerCase().startsWith((a.workspace + sep).toLowerCase())) return;
    const r = rel(a.workspace, full);
    if (r.split('/').some((s) => limits.ignore.includes(s))) return;
    const has = this.store.db.prepare('SELECT 1 x FROM snapshot_files WHERE snapshot_id = ? AND rel_path = ? AND version = 0').get(a.snapshot_id, r);
    if (has) return;
    let h: string | null = null, size = 0;
    if (existsSync(full)) {
      const data = readFileSync(full);
      if (data.length > limits.max_file_bytes || a.bytes + data.length > limits.max_bytes_per_session) return;
      h = this.put(data); size = data.length; a.bytes += size;
    }
    this.store.db.prepare('INSERT OR IGNORE INTO snapshot_files (snapshot_id, rel_path, version, ts, sha256, size) VALUES (?,?,?,?,?,?)').run(a.snapshot_id, r, 0, 0, h, size);
  }

  end(sessionId: string) { this.active.delete(sessionId); }

  list(sessionId: string): SnapshotRow[] {
    return this.store.db.prepare('SELECT * FROM snapshots WHERE session_id = ? ORDER BY created_at').all(sessionId) as unknown as SnapshotRow[];
  }

  /** Versions recorded for a session, for the restore wizard's file tree and the replay's diff view. */
  versions(snapshotId: string) {
    return this.store.db.prepare('SELECT rel_path, version, ts, sha256, size FROM snapshot_files WHERE snapshot_id = ? ORDER BY rel_path, version').all(snapshotId) as { rel_path: string; version: number; ts: number; sha256: string | null; size: number }[];
  }

  /** What a restore would do: per file, the target version and whether the user changed it since the agent did. */
  plan(snapshotId: string, scope: 'session' | 'point' | 'files', opts: { point?: number; files?: string[] } = {}): PlanItem[] {
    const snap = this.store.db.prepare('SELECT * FROM snapshots WHERE snapshot_id = ?').get(snapshotId) as unknown as SnapshotRow | undefined;
    if (!snap) throw new Error('snapshot not found');
    const byPath = new Map<string, { version: number; ts: number; sha256: string | null; size: number }[]>();
    for (const v of this.versions(snapshotId)) (byPath.get(v.rel_path) ?? byPath.set(v.rel_path, []).get(v.rel_path)!).push(v);
    const out: PlanItem[] = [];
    for (const [r, vs] of byPath) {
      if (vs.length < 2) continue; // never changed by the session
      if (scope === 'files' && !opts.files?.includes(r)) continue;
      const target = scope === 'point' ? [...vs].reverse().find((v) => v.version === 0 || v.ts <= (opts.point ?? 0))! : vs[0]!;
      const agent = vs.at(-1)!;
      const full = join(snap.workspace, ...r.split('/'));
      const cur = existsSync(full) ? sha(readFileSync(full)) : null;
      const action = cur === target.sha256 ? 'none' : target.sha256 ? 'restore' : 'delete';
      out.push({ rel_path: r, action, target_sha256: target.sha256, current_sha256: cur, agent_sha256: agent.sha256, conflict: action !== 'none' && cur !== agent.sha256, size: target.size });
    }
    return out.sort((a, b) => a.rel_path.localeCompare(b.rel_path));
  }

  /** Applies a plan. Returns counts for the rollback_performed event. */
  apply(snapshotId: string, plan: PlanItem[]): { files_count: number; bytes: number; conflicts: number; conflict_files: string[] } {
    const snap = this.store.db.prepare('SELECT * FROM snapshots WHERE snapshot_id = ?').get(snapshotId) as unknown as SnapshotRow;
    let files = 0, bytes = 0;
    const conflicts: string[] = [];
    for (const it of plan) {
      if (it.action === 'none') continue;
      const full = join(snap.workspace, ...it.rel_path.split('/'));
      if (!full.startsWith(snap.workspace)) continue;
      // keep the current content first, so a restore is itself reversible
      if (it.current_sha256) this.put(readFileSync(full));
      if (it.conflict && it.current_sha256) {
        const current = readFileSync(full);
        const restored = it.target_sha256 ? this.read(it.target_sha256) : Buffer.alloc(0);
        if (isText(current) && isText(restored)) writeFileSync(full, mergeMarkers(current.toString('utf8'), restored.toString('utf8'), !it.target_sha256));
        else if (it.target_sha256) writeFileSync(`${full}.cortextrace-restored`, restored);
        conflicts.push(it.rel_path);
        files++;
        continue;
      }
      if (it.action === 'delete') { rmSync(full, { force: true }); files++; continue; }
      const data = this.read(it.target_sha256!);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, data);
      files++; bytes += data.length;
    }
    return { files_count: files, bytes, conflicts: conflicts.length, conflict_files: conflicts };
  }

  /** Retention: expired snapshots and objects no snapshot references any more. */
  gc(now = Date.now()) {
    const expired = this.store.db.prepare(`SELECT snapshot_id FROM snapshots WHERE expires_at < ? AND status != 'expired'`).all(now) as { snapshot_id: string }[];
    for (const s of expired) {
      this.store.db.prepare('DELETE FROM snapshot_files WHERE snapshot_id = ?').run(s.snapshot_id);
      this.store.db.prepare(`UPDATE snapshots SET status = 'expired' WHERE snapshot_id = ?`).run(s.snapshot_id);
    }
    const live = new Set((this.store.db.prepare('SELECT DISTINCT sha256 FROM snapshot_files WHERE sha256 IS NOT NULL').all() as { sha256: string }[]).map((r) => r.sha256));
    let removed = 0;
    let cursor: string | null = null;
    do {
      const page = this.blobs.list('snapshots/objects/', cursor, 500);
      for (const m of page.items) { const h = m.key.split('/').pop()!; if (!live.has(h) && now - m.created_at > 3600_000) { this.blobs.delete(m.key); removed++; } }
      cursor = page.next_cursor;
    } while (cursor);
    return { expired: expired.length, objects_removed: removed };
  }
}

const rel = (ws: string, full: string) => relative(ws, full).split(sep).join('/');
const isText = (b: Buffer) => !b.subarray(0, 8000).includes(0);

/**
 * ponytail: whole-file conflict markers; a line-level diff3 that auto-merges non-overlapping hunks is the upgrade path.
 * Nothing is lost: both versions stay in the file for the user to resolve.
 */
export function mergeMarkers(current: string, restored: string, restoredIsAbsent: boolean) {
  const nl = (s: string) => (s.endsWith('\n') || !s ? s : `${s}\n`);
  return `<<<<<<< current (changed after the agent)\n${nl(current)}=======\n${restoredIsAbsent ? '' : nl(restored)}>>>>>>> cortextrace snapshot${restoredIsAbsent ? ' (file did not exist)' : ''}\n`;
}

/** Device key for snapshot and replay content: 32 random bytes in a user-only file. */
export function loadContentKey(file: string, write: (file: string, content: string) => void): Buffer {
  if (existsSync(file)) { const k = Buffer.from(readFileSync(file, 'utf8').trim(), 'hex'); if (k.length === 32) return k; }
  const k = randomBytes(32);
  write(file, k.toString('hex'));
  return k;
}

