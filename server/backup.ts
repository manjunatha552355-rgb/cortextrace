// Server-side backup of the tenant's audit chain and governance records, and the restore drill that proves it (item 81).
// A backup is the tenant's audit_log, consents, escalations, legal holds and backup runs as NDJSON, gzipped and sealed with the
// tenant data key, written to the object store (the WORM target in a deployment) with a manifest of row counts and the audit head.
// The drill restores the latest backup into an isolated in-process database (PGlite: a real Postgres in WASM, with this server's
// own migrations and row-level security), verifies the audit chain and the row counts against the manifest, records the result and
// never touches the live database. Postgres WAL archiving and object-lock replication of the hosting infrastructure are not
// done here; they are deployment tooling (docs/V2_MANUAL_CHECKS.md).
import { gunzipSync, gzipSync } from 'node:zlib';
import type { BlobStore } from '../src/contracts/storage.ts';
import { randomId } from './crypto.ts';
import { Db, pgliteDriver, type Q } from './db.ts';
import { verifyChain } from './routes/audit-approvals.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import type { Tenancy } from './tenancy.ts';

/** Restore order; every table is tenant-scoped (row-level security). */
export const BACKUP_TABLES = ['audit_log', 'consents', 'escalations', 'legal_holds', 'backup_runs'] as const;
const SYS = { type: 'system' as const, id: 'backup', role: null, via: 'fleet' };
export const SERVER_BACKUP_DEVICE = 'server';

export interface Manifest { t: 'manifest'; tenant_id: string; taken_at: number; counts: Record<string, number>; head_seq: number; head_hash: string }
export interface DrillResult { backup_id: string; ok: boolean; checked_entries: number; head_seq: number; head_hash: string; restored: Record<string, number>; detail: string }

const keyOf = (location: string) => (location.startsWith('blob:') ? location.slice(5) : null);

export async function backupTenant(o: { db: Db; tenancy: Tenancy; blobs: BlobStore; tenantId: string; now: number }): Promise<{ backup_id: string; key: string; size: number }> {
  const id = randomId('bk_');
  const started = o.now;
  try {
    const { plain, manifest } = await o.db.tx(o.tenantId, async (q) => {
      const lines: string[] = [];
      const counts: Record<string, number> = {};
      for (const t of BACKUP_TABLES) {
        const order = t === 'audit_log' ? 'seq' : t === 'consents' ? 'received_at, consent_id, status' : t === 'escalations' ? 'created_at, escalation_id' : t === 'legal_holds' ? 'created_at, hold_id' : 'started_at, backup_id';
        const rows = await q(`SELECT * FROM ${t} ORDER BY ${order}`);
        counts[t] = rows.length;
        for (const r of rows) lines.push(JSON.stringify({ t, row: r }));
      }
      const chain = await verifyChain(q);
      const m: Manifest = { t: 'manifest', tenant_id: o.tenantId, taken_at: o.now, counts, head_seq: chain.head_seq, head_hash: chain.head_hash };
      return { plain: gzipSync(Buffer.from([JSON.stringify(m), ...lines].join('\n') + '\n')), manifest: m };
    });
    const sealed = await o.db.tx(o.tenantId, (q) => o.tenancy.sealBytes(q, o.tenantId, plain, 'backup'));
    const key = `backup/${o.tenantId.toLowerCase()}/audit_anchors/${o.now}-${id}.ndjson.gz.enc`;
    const meta = await o.blobs.put(key, Buffer.from(sealed), { content_type: 'application/x-ndjson+gzip+sealed' });
    await o.db.tx(o.tenantId, async (q) => {
      await q(`INSERT INTO backup_runs (backup_id, device_id, type, started_at, finished_at, size, location, status, verified, received_at) VALUES ($1,$2,'audit_anchors',$3,$4,$5,$6,'ok',false,$4)`,
        [id, SERVER_BACKUP_DEVICE, started, o.now, meta.size, `blob:${key}`]);
      await pgConfigStore(q, o.tenantId).appendAudit({ actor: SYS, action: 'backup.completed', category: 'data_lifecycle', target: id, subject: o.tenantId, tenant_id: o.tenantId,
        after: { key, size: meta.size, sha256: meta.sha256, counts: manifest.counts, head_seq: manifest.head_seq } });
    });
    return { backup_id: id, key, size: meta.size };
  } catch (e) {
    await o.db.tx(o.tenantId, async (q) => {
      await q(`INSERT INTO backup_runs (backup_id, device_id, type, started_at, finished_at, size, location, status, verified, received_at) VALUES ($1,$2,'audit_anchors',$3,$3,0,'none','failed',false,$3)`, [id, SERVER_BACKUP_DEVICE, started]);
      await pgConfigStore(q, o.tenantId).appendAudit({ actor: SYS, action: 'backup.failed', category: 'data_lifecycle', target: id, subject: o.tenantId, tenant_id: o.tenantId, reason: String((e as Error).message).slice(0, 300), after: { severity: 'HIGH' } });
    }).catch(() => {});
    throw e;
  }
}

/** Restores the latest (or the named) server backup into an isolated database and verifies it. Returns null when there is no backup to restore. */
export async function restoreDrill(o: { db: Db; tenancy: Tenancy; blobs: BlobStore; tenantId: string; backupId?: string; now: number; alert?: (title: string, detail: string) => void }): Promise<DrillResult | null> {
  const run = (await o.db.tx(o.tenantId, (q) => q<{ backup_id: string; location: string }>(
    `SELECT backup_id, location FROM backup_runs WHERE device_id = $1 AND type = 'audit_anchors' AND status = 'ok' ${o.backupId ? 'AND backup_id = $2' : ''} ORDER BY started_at DESC LIMIT 1`,
    o.backupId ? [SERVER_BACKUP_DEVICE, o.backupId] : [SERVER_BACKUP_DEVICE])))[0];
  if (!run) return null;
  let result: DrillResult = { backup_id: run.backup_id, ok: false, checked_entries: 0, head_seq: 0, head_hash: '', restored: {}, detail: '' };
  try {
    const key = keyOf(run.location);
    const blob = key ? await o.blobs.get(key) : null;
    if (!blob) throw new Error('the backup blob is missing from the object store');
    const plain = await o.db.tx(o.tenantId, (q) => o.tenancy.openBytes(q, o.tenantId, blob.data.toString('utf8'), 'backup'));
    const [head, ...rest] = gunzipSync(plain).toString('utf8').split('\n').filter(Boolean);
    const manifest = JSON.parse(head!) as Manifest;
    if (manifest.t !== 'manifest' || manifest.tenant_id !== o.tenantId) throw new Error('the backup does not belong to this tenant');
    // an isolated database: nothing it does can reach the live one
    let PGlite: any;
    try { PGlite = (await import('@electric-sql/pglite')).PGlite; } catch { throw new Error('the restore drill needs @electric-sql/pglite, which is not installed on this server'); }
    const pg = new PGlite({ parsers: { 20: Number } });
    const iso = new Db(pgliteDriver(pg));
    try {
      await iso.migrate();
      await iso.tx(o.tenantId, async (q: Q) => {
        for (const line of rest) {
          const { t, row } = JSON.parse(line) as { t: string; row: Record<string, unknown> };
          if (!(BACKUP_TABLES as readonly string[]).includes(t)) throw new Error(`unexpected table in the backup: ${t}`);
          const cols = Object.keys(row).filter((c) => c !== 'tenant_id');
          await q(`INSERT INTO ${t} (${cols.join(', ')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((c) => (row[c] !== null && typeof row[c] === 'object' ? JSON.stringify(row[c]) : row[c])));
        }
      });
      const verified = await iso.tx(o.tenantId, async (q: Q) => {
        const restored: Record<string, number> = {};
        for (const t of BACKUP_TABLES) restored[t] = Number((await q<{ n: number }>(`SELECT count(*)::int AS n FROM ${t}`))[0]!.n);
        return { chain: await verifyChain(q), restored };
      });
      const problems: string[] = [];
      if (!verified.chain.ok) problems.push(`audit chain failed: ${verified.chain.problems.map((p) => p.message).join('; ').slice(0, 200)}`);
      for (const t of BACKUP_TABLES) if (verified.restored[t] !== manifest.counts[t]) problems.push(`${t}: restored ${verified.restored[t]} rows, the backup holds ${manifest.counts[t]}`);
      if (verified.chain.head_hash !== manifest.head_hash || verified.chain.head_seq !== manifest.head_seq) problems.push('the restored audit head differs from the manifest');
      result = { backup_id: run.backup_id, ok: problems.length === 0, checked_entries: verified.chain.checked, head_seq: verified.chain.head_seq, head_hash: verified.chain.head_hash, restored: verified.restored,
        detail: problems.length ? problems.join('; ') : `restored ${key}; audit chain verified (${verified.chain.checked} entries), row counts match the manifest` };
    } finally { await pg.close().catch(() => {}); }
  } catch (e) {
    result = { ...result, ok: false, detail: `restore failed: ${String((e as Error).message).slice(0, 300)}` };
  }
  await o.db.tx(o.tenantId, async (q) => {
    // the last drill decides: a backup that restored once and no longer does is not verified any more
    await q('UPDATE backup_runs SET verified = $2 WHERE backup_id = $1', [run.backup_id, result.ok]);
    await pgConfigStore(q, o.tenantId).appendAudit({ actor: SYS, action: result.ok ? 'backup.restore_verified' : 'backup.restore_failed', category: 'data_lifecycle', target: run.backup_id, subject: o.tenantId, tenant_id: o.tenantId,
      reason: result.detail, after: { ok: result.ok, checked_entries: result.checked_entries, head_seq: result.head_seq, ...(result.ok ? {} : { severity: 'HIGH' }) } });
  });
  if (!result.ok) o.alert?.('Backup restore drill failed', `${result.detail}. The backup ${run.backup_id} is kept for investigation.`);
  return result;
}
