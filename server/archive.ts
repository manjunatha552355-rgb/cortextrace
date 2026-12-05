// Item 21 retention: expired events are archived before they are deleted.
// Order per chunk: export (NDJSON, gzip, sealed with the tenant data key) -> store in the BlobStore -> read back and
// verify (blob hash, decrypt, gunzip, event ids in order) -> only then delete exactly those rows. Any failure
// leaves the rows in place, is audited and counted, and is retried on the next maintenance pass.
// ponytail: NDJSON instead of Parquet (a Parquet writer is a dependency with no reader on this server yet); the key layout
// is per tenant and day so a Parquet converter can replace the chunk format without moving anything.
import { createHash } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';
import type { BlobStore } from '../src/contracts/storage.ts';
import type { Db } from './db.ts';
import type { Tenancy } from './tenancy.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { notHeld } from './routes/governance.ts';

const CHUNK = 5000;
const DAY = 86_400_000;
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const SYS = { type: 'system' as const, id: 'retention', role: null, via: 'fleet' };

export interface ArchiveResult { archived: number; deleted: number; failed: boolean; keys: string[] }

/** Reads an archive chunk back (restore path and the verification step). */
export async function readArchive(db: Db, tenancy: Tenancy, blobs: BlobStore, tenantId: string, key: string): Promise<Record<string, any>[]> {
  const b = await blobs.get(key);
  if (!b) throw new Error('archive blob is missing');
  const plain = await db.tx(tenantId, (q) => tenancy.openBytes(q, tenantId, b.data.toString('utf8'), 'events'));
  return gunzipSync(plain).toString('utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

export async function archiveExpiredEvents(o: { db: Db; tenancy: Tenancy; blobs: BlobStore; tenantId: string; cutoff: number; now: number; archiveDays: number; maxChunks?: number; held?: { users: string[]; devices: string[] } }): Promise<ArchiveResult> {
  const out: ArchiveResult = { archived: 0, deleted: 0, failed: false, keys: [] };
  for (let i = 0; i < (o.maxChunks ?? 20); i++) {
    const rows = await o.db.tx(o.tenantId, (q) => q<{ event_id: string; ts: number; doc: unknown }>(`SELECT event_id, ts, doc FROM events WHERE ts < $1 AND ${notHeld(3, 4)} ORDER BY ts, event_id LIMIT $2`, [o.cutoff, CHUNK, o.held?.users ?? [], o.held?.devices ?? []]));
    if (!rows.length) break;
    const first = Number(rows[0]!.ts);
    const plain = gzipSync(Buffer.from(rows.map((r) => JSON.stringify(r.doc)).join('\n') + '\n'));
    try {
      const sealed = await o.db.tx(o.tenantId, (q) => o.tenancy.sealBytes(q, o.tenantId, plain, 'events'));
      const key = `archive/${o.tenantId.toLowerCase()}/events/${new Date(first).toISOString().slice(0, 10)}/${first}-${rows.length}-${sha(sealed).slice(0, 12)}.ndjson.gz.enc`;
      const meta = await o.blobs.put(key, Buffer.from(sealed), { content_type: 'application/x-ndjson+gzip+sealed', expires_at: o.now + o.archiveDays * DAY });
      // verify by reading it back through the same path a restore would use
      const back = await o.blobs.get(key);
      const docs = await readArchive(o.db, o.tenancy, o.blobs, o.tenantId, key);
      if (!back || back.meta.sha256 !== sha(sealed) || meta.sha256 !== back.meta.sha256 || docs.length !== rows.length || docs.some((d, n) => (d as { event_id?: string }).event_id !== rows[n]!.event_id)) throw new Error('verification of the archived chunk failed');
      const ids = rows.map((r) => r.event_id);
      const deleted = await o.db.tx(o.tenantId, async (q) => {
        const n = (await q('DELETE FROM events WHERE event_id = ANY($1) RETURNING event_id', [ids])).length;
        await pgConfigStore(q, o.tenantId).appendAudit({ actor: SYS, action: 'retention.archived', category: 'data_lifecycle', target: 'events', tenant_id: o.tenantId,
          after: { count: rows.length, deleted: n, key, sha256: meta.sha256, from_ts: first, to_ts: Number(rows.at(-1)!.ts) } });
        return n;
      });
      out.archived += rows.length; out.deleted += deleted; out.keys.push(key);
    } catch (e) {
      out.failed = true;
      await o.db.tx(o.tenantId, async (q) => pgConfigStore(q, o.tenantId).appendAudit({ actor: SYS, action: 'retention.archive_failed', category: 'data_lifecycle', target: 'events', tenant_id: o.tenantId,
        reason: String((e as Error).message).slice(0, 300), after: { severity: 'HIGH', rows_kept: rows.length } })).catch(() => {});
      break; // nothing was deleted; try again next pass
    }
  }
  return out;
}

/** Removes archive chunks past their own expiry (archive_days). */
export async function sweepArchive(blobs: BlobStore, tenantId: string, now: number): Promise<number> {
  let n = 0;
  let cursor: string | null = null;
  do {
    const page = await blobs.list(`archive/${tenantId.toLowerCase()}/`, cursor, 200);
    for (const m of page.items) if (m.expires_at != null && m.expires_at <= now && await blobs.delete(m.key)) n++;
    cursor = page.next_cursor;
  } while (cursor);
  return n;
}
