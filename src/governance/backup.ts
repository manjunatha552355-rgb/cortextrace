// Item 81: encrypted backup of Cortextrace's own logs and records (events database including the audit chain and
// consent records, the audit anchor file, config.json). User business files are out of scope (v3).
// Format: [u32 header length][header JSON][AES-256-GCM ciphertext of gzip(container)]. A random data key per backup
// is wrapped with the device backup key (KeyVault) and, when configured, with the organisation's RSA recovery key.
import { constants, createCipheriv, createDecipheriv, publicEncrypt, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statfsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import type { BlobStore } from '../contracts/storage.ts';
import type { ChangeContext, Config } from '../core/config.ts';
import type { AuditInput, VerifyResult } from '../core/schema.ts';
import { AuditLog } from '../storage/audit.ts';
import { Store } from '../storage/db.ts';
import { FileBlobStore } from '../storage/blobs.ts';
import { verifySignature, type KeyVault } from './keys.ts';

type Row = Record<string, any>;
const SYSTEM = { type: 'system' as const, id: 'cortextrace', role: null, via: 'engine' };

function seal(key: Buffer, plain: Buffer) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(plain), c.final()]);
  return { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data };
}
function open(key: Buffer, iv: string, tag: string, data: Buffer) {
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([d.update(data), d.final()]);
}

/** parts -> [u32 name len][name][u32 size][bytes]... */
function pack(parts: Record<string, Buffer>): Buffer {
  const out: Buffer[] = [];
  for (const [name, data] of Object.entries(parts)) {
    const n = Buffer.from(name);
    const h = Buffer.alloc(8);
    h.writeUInt32BE(n.length, 0);
    h.writeUInt32BE(data.length, 4);
    out.push(h.subarray(0, 4), n, h.subarray(4), data);
  }
  return Buffer.concat(out);
}
function unpack(b: Buffer): Record<string, Buffer> {
  const parts: Record<string, Buffer> = {};
  let o = 0;
  while (o < b.length) {
    const nl = b.readUInt32BE(o); o += 4;
    const name = b.subarray(o, o + nl).toString(); o += nl;
    const size = b.readUInt32BE(o); o += 4;
    parts[name] = b.subarray(o, o + size); o += size;
  }
  return parts;
}

interface Header { v: 1; backup_id: string; device_id: string; created_at: number; alg: 'AES-256-GCM'; iv: string; tag: string; wrapped: { device: { iv: string; tag: string; data: string }; recovery: string | null }; parts: string[] }

export function encryptBackup(parts: Record<string, Buffer>, deviceKey: Buffer, meta: { backup_id: string; device_id: string }, recoveryPem: string | null): Buffer {
  const dek = randomBytes(32);
  const body = seal(dek, gzipSync(pack(parts)));
  const w = seal(deviceKey, dek);
  const header: Header = {
    v: 1, ...meta, created_at: Date.now(), alg: 'AES-256-GCM', iv: body.iv, tag: body.tag, parts: Object.keys(parts),
    wrapped: { device: { iv: w.iv, tag: w.tag, data: w.data.toString('base64') }, recovery: recoveryPem ? publicEncrypt({ key: recoveryPem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, dek).toString('base64') : null },
  };
  dek.fill(0);
  const h = Buffer.from(JSON.stringify(header));
  const len = Buffer.alloc(4);
  len.writeUInt32BE(h.length);
  return Buffer.concat([len, h, body.data]);
}

/** Decrypts with the device key (or a data key already unwrapped with the recovery private key). Throws on any tampering (GCM tag). */
export function decryptBackup(blob: Buffer, deviceKey: Buffer): { header: Header; parts: Record<string, Buffer> } {
  const hl = blob.readUInt32BE(0);
  const header = JSON.parse(blob.subarray(4, 4 + hl).toString()) as Header;
  const w = header.wrapped.device;
  const dek = open(deviceKey, w.iv, w.tag, Buffer.from(w.data, 'base64'));
  try { return { header, parts: unpack(gunzipSync(open(dek, header.iv, header.tag, blob.subarray(4 + hl)))) }; } finally { dek.fill(0); }
}

export interface LegalHold { hold_id: string; scope: { users?: string[]; devices?: string[]; incidents?: string[] }; reason: string; created_by: string; created_at: number; released_at: number | null }

export interface BackupDeps {
  store: Store;
  cfg: () => Config;
  keys: KeyVault;
  audit: AuditLog;
  appendAudit: (a: AuditInput) => { seq: number };
  alert: (ruleId: string, title: string, reason: string) => void;
  dataDir: string;
  deviceId: string;
  userId: string;
  /** replica target: the fleet object store when enrolled (WS-C), else a FileBlobStore at backup.replica_location */
  replica?: () => BlobStore | null;
  /** called with the result of an endpoint log backup (and again when a restore drill verifies it), to ship it to the fleet server */
  /** called with a legal hold when it is created and when it is released, to ship it to the fleet server (WSC-33) */
  shipHold?: (hold: LegalHold) => void;
  ship?: (run: { backup_id: string; type: 'endpoint_logs'; started_at: number; finished_at: number | null; size: number; location: string; status: 'running' | 'ok' | 'failed'; verified: boolean }) => void;
}

const DAY = 86400_000;
const AUDIT_ROLES = new Set(['owner', 'admin', 'auditor']);

export class Backups {
  private d: BackupDeps;
  readonly local: FileBlobStore;
  private running = false;
  constructor(d: BackupDeps) {
    this.d = d;
    this.local = new FileBlobStore(join(d.dataDir, 'backups'));
  }

  replica(): BlobStore | null {
    const r = this.d.replica?.();
    if (r) return r;
    const loc = this.d.cfg().backup.replica_location;
    return loc ? new FileBlobStore(loc) : null;
  }

  // ---------- legal holds ----------
  holds(includeReleased = false): LegalHold[] {
    return (this.d.store.db.prepare(`SELECT * FROM ws_d_legal_holds ${includeReleased ? '' : 'WHERE released_at IS NULL'} ORDER BY created_at DESC`).all() as Row[]).map((r) => ({ ...r, scope: JSON.parse(r.scope) }) as LegalHold);
  }
  /** An active hold names this device, this user, or any incident (incident data lives in the shared event store). */
  held(): boolean {
    return this.holds().some((h) => h.scope.devices?.includes(this.d.deviceId) || h.scope.users?.includes(this.d.userId) || !!h.scope.incidents?.length);
  }
  createHold(scope: LegalHold['scope'], reason: string, ctx: ChangeContext): LegalHold {
    if (!AUDIT_ROLES.has(ctx.actor.role ?? '')) throw new Error('forbidden: legal holds need the owner, admin or auditor role');
    if (!reason.trim()) throw new Error('reason_required: a reason is required to create a legal hold');
    if (!Object.values(scope).some((v) => v?.length)) throw new Error('a legal hold needs at least one user, device or incident');
    const h: LegalHold = { hold_id: randomUUID(), scope, reason: reason.trim(), created_by: ctx.actor.id, created_at: Date.now(), released_at: null };
    this.d.store.db.prepare('INSERT INTO ws_d_legal_holds (hold_id, scope, reason, created_by, created_at) VALUES (?,?,?,?,?)').run(h.hold_id, JSON.stringify(scope), h.reason, h.created_by, h.created_at);
    this.d.appendAudit({ actor: ctx.actor, action: 'legal_hold.created', category: 'data_lifecycle', target: h.hold_id, after: { scope }, reason: h.reason });
    this.d.shipHold?.(h);
    return h;
  }
  releaseHold(id: string, reason: string, ctx: ChangeContext) {
    if (!['owner', 'admin'].includes(ctx.actor.role ?? '')) throw new Error('forbidden: releasing a legal hold needs the owner or admin role');
    if (!reason.trim()) throw new Error('reason_required: a reason is required to release a legal hold');
    const n = this.d.store.db.prepare('UPDATE ws_d_legal_holds SET released_at = ? WHERE hold_id = ? AND released_at IS NULL').run(Date.now(), id).changes;
    if (!n) throw new Error('legal hold not found or already released');
    this.d.appendAudit({ actor: ctx.actor, action: 'legal_hold.released', category: 'data_lifecycle', target: id, reason: reason.trim() });
    const h = this.holds(true).find((x) => x.hold_id === id);
    if (h) this.d.shipHold?.(h);
  }

  // ---------- runs ----------
  private shipRun(backupId: string) {
    const r = this.d.store.db.prepare(`SELECT * FROM ws_d_backup_runs WHERE backup_id = ? AND type = 'endpoint_logs'`).get(backupId) as Row | undefined;
    if (r) this.d.ship?.({ backup_id: r.backup_id, type: 'endpoint_logs', started_at: r.started_at, finished_at: r.finished_at, size: r.size, location: r.location, status: r.status, verified: !!r.verified });
  }
  runs(limit = 100) {
    return (this.d.store.db.prepare('SELECT * FROM ws_d_backup_runs ORDER BY started_at DESC LIMIT ?').all(limit) as Row[]).map((r) => ({ ...r, verified: !!r.verified }));
  }

  due(now = Date.now()): { backup: boolean; drill: boolean } {
    const c = this.d.cfg();
    const sched = c.backup.schedule === 'auto' ? (c.consent.device_mode === 'personal' ? 'off' : 'daily') : c.backup.schedule;
    const last = (type: string) => Number((this.d.store.db.prepare(`SELECT MAX(started_at) t FROM ws_d_backup_runs WHERE type = ? AND status = 'ok'`).get(type) as Row).t ?? 0);
    const every = sched === 'daily' ? DAY : sched === 'weekly' ? 7 * DAY : Infinity;
    const drillEvery = c.backup.restore_drill === 'monthly' ? 30 * DAY : c.backup.restore_drill === 'weekly' ? 7 * DAY : Infinity;
    return { backup: now - last('endpoint_logs') >= every, drill: sched !== 'off' && now - last('restore_drill') >= drillEvery && last('endpoint_logs') > 0 };
  }

  /** One encrypted backup to the local store and the replica. Never deletes audit data to make room (alert instead). */
  run(ctx: ChangeContext = { actor: SYSTEM }): { backup_id: string; status: string; size: number; locations: string[] } {
    if (this.running) throw new Error('a backup is already running');
    this.running = true;
    const id = randomUUID();
    const started = Date.now();
    this.d.store.db.prepare(`INSERT INTO ws_d_backup_runs (backup_id, type, started_at, location, status) VALUES (?, 'endpoint_logs', ?, 'local', 'running')`).run(id, started);
    const tmp = mkdtempSync(join(tmpdir(), 'ct-backup-'));
    const locations: string[] = [];
    try {
      const snap = join(tmp, 'cortextrace.db');
      this.d.store.db.exec(`VACUUM INTO '${snap.replace(/'/g, "''")}'`);
      const parts: Record<string, Buffer> = { 'cortextrace.db': readFileSync(snap) };
      for (const f of ['audit-anchors.jsonl', 'config.json']) { const p = join(this.d.dataDir, f); if (existsSync(p)) parts[f] = readFileSync(p); }
      const blob = encryptBackup(parts, this.d.keys.backupKey(), { backup_id: id, device_id: this.d.deviceId }, this.d.cfg().backup.recovery_public_key);
      const free = (() => { try { const s = statfsSync(this.local.root); return s.bavail * s.bsize; } catch { return Infinity; } })();
      if (free < blob.length * 2) throw new Error(`storage quota: ${Math.round(free / 1e6)} MB free, backup needs ${Math.round(blob.length / 1e6)} MB; nothing was deleted`);
      const key = `${this.d.deviceId.toLowerCase()}/${started}-${id}.ctb`;
      this.local.put(key, blob, { content_type: 'application/vnd.cortextrace.backup' });
      locations.push(`local:${key}`);
      const rep = this.replica();
      if (rep) {
        // WORM replicas keep backups for keep_days; the same role that manages production cannot shorten that.
        const replicaFailed = (err: unknown) => this.d.alert('backup.replica_failed', 'Backup replica unreachable', `The local backup succeeded but the off-device copy failed: ${String((err as Error)?.message ?? err).slice(0, 200)}. What to do: check the replica location in Settings › Backups.`);
        try {
          const p = rep.put(key, blob, { content_type: 'application/vnd.cortextrace.backup', retain_until: rep.worm ? Date.now() + this.d.cfg().backup.keep_days * DAY : null, expires_at: Date.now() + this.d.cfg().backup.keep_days * DAY });
          if (p instanceof Promise) p.catch(replicaFailed);
          locations.push(`replica:${key}`);
        } catch (err) { replicaFailed(err); locations.push('replica:failed'); }
      }
      this.d.store.db.prepare(`UPDATE ws_d_backup_runs SET finished_at = ?, size = ?, location = ?, status = 'ok' WHERE backup_id = ?`).run(Date.now(), blob.length, locations.join(' '), id);
      this.d.appendAudit({ actor: ctx.actor, action: 'backup.completed', category: 'data_lifecycle', target: id, after: { size: blob.length, locations, parts: Object.keys(parts), replica: !!rep } });
      this.shipRun(id);
      return { backup_id: id, status: 'ok', size: blob.length, locations };
    } catch (e) {
      const msg = (e as Error).message.slice(0, 500);
      this.d.store.db.prepare(`UPDATE ws_d_backup_runs SET finished_at = ?, status = 'failed', detail = ? WHERE backup_id = ?`).run(Date.now(), msg, id);
      this.d.appendAudit({ actor: ctx.actor, action: 'backup.failed', category: 'data_lifecycle', target: id, after: { error: msg } });
      this.shipRun(id);
      this.d.alert('backup.failed', 'Log backup failed', `The encrypted backup of Cortextrace's logs did not complete: ${msg}. What to do: free disk space or check the replica location in Settings › Backups.`);
      return { backup_id: id, status: 'failed', size: 0, locations };
    } finally {
      rmSync(tmp, { recursive: true, force: true });
      this.running = false;
    }
  }

  private latestBlob(): { key: string; data: Buffer } | null {
    const items = this.local.list(`${this.d.deviceId.toLowerCase()}/`, null, 500).items;
    const k = items.map((i) => i.key).sort().at(-1);
    return k ? { key: k, data: this.local.get(k)!.data } : null;
  }

  /**
   * Restore drill: decrypts the latest backup into an isolated temporary directory, opens the database there and
   * verifies the audit chain against the backed-up anchors. Never touches the live database.
   */
  drill(ctx: ChangeContext = { actor: SYSTEM }): { ok: boolean; backup_key: string | null; verify: VerifyResult | null; detail: string } {
    const id = randomUUID();
    this.d.store.db.prepare(`INSERT INTO ws_d_backup_runs (backup_id, type, started_at, location, status) VALUES (?, 'restore_drill', ?, 'isolated', 'running')`).run(id, Date.now());
    const latest = this.latestBlob();
    let verify: VerifyResult | null = null;
    let detail = '';
    const tmp = mkdtempSync(join(tmpdir(), 'ct-restore-'));
    try {
      if (!latest) throw new Error('no backup to restore');
      const { parts } = decryptBackup(latest.data, this.d.keys.backupKey());
      for (const [n, b] of Object.entries(parts)) writeFileSync(join(tmp, n), b);
      const s = new Store(join(tmp, 'cortextrace.db'));
      try {
        const log = new AuditLog(s, join(tmp, 'audit-anchors.jsonl'));
        log.cutKeyPem = () => this.d.keys.publicKeyPem();
        log.cutKeyPems = () => this.d.keys.publicKeyPems();
        log.verifySig = verifySignature;
        verify = log.verify();
      } finally { s.close(); }
      detail = verify.ok ? `restored ${latest.key}; audit chain verified (${verify.checked} entries)` : `restored ${latest.key}; audit chain FAILED: ${verify.problems.map((p) => p.message).join('; ').slice(0, 300)}`;
    } catch (e) {
      detail = `restore failed: ${(e as Error).message.slice(0, 300)}`;
    } finally { rmSync(tmp, { recursive: true, force: true }); }
    const ok = !!verify?.ok;
    this.d.store.db.prepare(`UPDATE ws_d_backup_runs SET finished_at = ?, status = ?, verified = ?, detail = ?, location = ? WHERE backup_id = ?`).run(Date.now(), ok ? 'ok' : 'failed', ok ? 1 : 0, detail, latest?.key ?? 'none', id);
    if (ok && latest) {
      this.d.store.db.prepare(`UPDATE ws_d_backup_runs SET verified = 1 WHERE type = 'endpoint_logs' AND location LIKE ?`).run(`%${latest.key}%`);
      for (const r of this.d.store.db.prepare(`SELECT backup_id FROM ws_d_backup_runs WHERE type = 'endpoint_logs' AND location LIKE ?`).all(`%${latest.key}%`) as Row[]) this.shipRun(r.backup_id);
    }
    this.d.appendAudit({ actor: ctx.actor, action: ok ? 'backup.restore_verified' : 'backup.restore_failed', category: 'data_lifecycle', target: latest?.key ?? 'none', after: { ok, detail } });
    if (!ok) this.d.alert('backup.restore_failed', 'Backup restore drill failed', `${detail}. What to do: run Verify now in Settings › Backups; keep the device and its backups for investigation.`);
    return { ok, backup_key: latest?.key ?? null, verify, detail };
  }

  /**
   * Separation of duties (item 81): no human role deletes backups. Only the retention job removes expired copies,
   * and never while a legal hold is active.
   */
  deleteBackup(_key: string, ctx: ChangeContext): never {
    this.d.appendAudit({ actor: ctx.actor, action: 'backup.delete_refused', category: 'data_lifecycle', target: _key, reason: ctx.reason ?? null });
    throw new Error('forbidden: backups cannot be deleted by a person (separation of duties); they expire through the retention rules');
  }

  /** Retention: keep_local newest local copies; the replica keeps keep_days (or its WORM lock). Deletion jobs are audited. */
  applyRetention(now = Date.now()) {
    if (this.held()) return { deleted: 0, held: true };
    const c = this.d.cfg().backup;
    let deleted = 0;
    const keys = this.local.list('', null, 500).items.map((i) => i.key).sort();
    for (const k of keys.slice(0, Math.max(0, keys.length - c.keep_local))) { if (this.local.delete(k)) deleted++; }
    const rep = this.replica();
    if (rep instanceof FileBlobStore) {
      for (const m of rep.list('', null, 500).items) {
        if (m.created_at < now - c.keep_days * DAY && (!m.retain_until || m.retain_until < now)) { if (rep.delete(m.key)) deleted++; }
      }
    }
    if (deleted) this.d.appendAudit({ actor: SYSTEM, action: 'backup.retention_applied', category: 'data_lifecycle', target: 'backups', after: { deleted, keep_local: c.keep_local, keep_days: c.keep_days } });
    return { deleted, held: false };
  }

  /** Audit retention (Q7): delete the prefix older than audit.retention_years behind a signed cut, unless a legal hold applies. */
  auditRetention(now = Date.now()) {
    if (this.held()) return null;
    const cut = this.d.audit.retentionCut(now - this.d.cfg().audit.retention_years * 365 * DAY, this.d.keys);
    if (cut) this.d.appendAudit({ actor: SYSTEM, action: 'audit.retention_cut', category: 'data_lifecycle', target: `1..${cut.cut_seq}`, after: { cut_seq: cut.cut_seq, cut_hash: cut.cut_hash, deleted: cut.deleted, signature: cut.signature, retention_years: this.d.cfg().audit.retention_years } });
    return cut;
  }
}
