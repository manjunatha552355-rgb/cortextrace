// Investigation and quarantine for the endpoint (item 62): process tree, hunt (retro-search of stored endpoint events
// for a hash, domain, IP or command pattern), and a restorable quarantine. All local to this device's database; the
// fleet-wide hunt (POST /v2/hunt) fans the same query out to devices through WS-C.
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type { AuditInput } from '../core/schema.ts';

type Row = Record<string, unknown>;

export interface ProcNode { pid: number; ppid: number | null; exe: string; cmdline: string; at: number; signer: string | null; sha256: string | null; children: ProcNode[]; network: number; files: number; dns: number }

/** Process tree from endpoint events oldest first (process_start builds nodes; network, file and DNS events count against their pid). Shared by the device and the fleet server. */
export function buildProcessTree(rows: readonly { ts: number; payload: Record<string, any> }[]): ProcNode[] {
  const nodes = new Map<number, ProcNode>();
  for (const { ts, payload: p } of rows) {
    if (p.subtype === 'process_start') nodes.set(p.pid, { pid: p.pid, ppid: p.ppid ?? null, exe: p.exe, cmdline: p.cmdline, at: ts, signer: p.signer ?? null, sha256: p.sha256 ?? null, children: [], network: 0, files: 0, dns: 0 });
    else if (typeof p.pid === 'number' && nodes.has(p.pid)) { const n = nodes.get(p.pid)!; if (p.subtype === 'network_connect') n.network++; else if (p.subtype === 'file_activity') n.files++; else n.dns++; }
  }
  const roots: ProcNode[] = [];
  for (const n of nodes.values()) { const parent = n.ppid !== null ? nodes.get(n.ppid) : undefined; if (parent && parent !== n) parent.children.push(n); else roots.push(n); }
  return roots;
}

/** Live process tree from stored process_start events (child list per pid; network, file and DNS counts per process). */
export function processTree(db: DatabaseSync, from: number, to = Date.now()): ProcNode[] {
  const rows = db.prepare(`SELECT ts, payload FROM events WHERE event_type = 'sensor_event' AND ts BETWEEN ? AND ? AND json_extract(payload,'$.subtype') IN ('process_start','network_connect','file_activity','dns_query') ORDER BY ts, id`).all(from, to) as Row[];
  return buildProcessTree(rows.map((r) => ({ ts: Number(r.ts), payload: JSON.parse(String(r.payload)) as Record<string, any> })));
}

export type Indicator = { kind: 'sha256'; value: string } | { kind: 'domain'; value: string } | { kind: 'ip'; value: string } | { kind: 'command'; value: string };
export interface HuntHit { event_id: string; ts: number; subtype: string; pid: number | null; summary: string }
/** Payload fields searched for each indicator kind (the fleet hunt uses the same ones). */
export const HUNT_FIELDS: Record<Indicator['kind'], string[]> = { sha256: ['sha256', 'content_sha256', 'file_sha256'], domain: ['name', 'host'], ip: ['remote_ip'], command: ['cmdline'] };
/** True when the payload holds the indicator: hashes, IPs and domains match exactly (a domain also matches its subdomains), a command pattern is a case-insensitive substring. */
export function matchesIndicator(ind: Indicator, payload: Record<string, any>): boolean {
  const v = ind.value.trim().toLowerCase();
  return HUNT_FIELDS[ind.kind].some((f) => { const x = typeof payload[f] === 'string' ? (payload[f] as string).toLowerCase() : null; return x !== null && (ind.kind === 'command' ? x.includes(v) : ind.kind === 'domain' ? x === v || x.endsWith(`.${v}`) : x === v); });
}
const esc = (s: string) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

/** Searches endpoint events for an indicator. Bounded (limit 500) and read-only. */
export function hunt(db: DatabaseSync, ind: Indicator, range: { from: number; to?: number }, limit = 200): HuntHit[] {
  const v = ind.value.trim();
  if (!v || v.length > 512) throw new Error('indicator must be 1 to 512 characters');
  if (ind.kind === 'sha256' && !/^[0-9a-f]{64}$/i.test(v)) throw new Error('a sha256 indicator must be 64 hex characters');
  const fields = HUNT_FIELDS;
  const likes = fields[ind.kind].map((f) => `json_extract(payload,'$.${f}') LIKE ? ESCAPE '\\'`).join(' OR ');
  const arg = ind.kind === 'command' ? `%${esc(v)}%` : ind.kind === 'domain' ? `%${esc(v)}` : esc(v);
  const rows = db.prepare(`SELECT event_id, ts, payload FROM events WHERE event_type IN ('sensor_event','removable_media') AND ts BETWEEN ? AND ? AND (${likes}) ORDER BY ts DESC LIMIT ?`)
    .all(range.from, range.to ?? Date.now(), ...fields[ind.kind].map(() => arg), Math.min(limit, 500)) as Row[];
  return rows.map((r) => { const p = JSON.parse(String(r.payload)) as Record<string, any>; return { event_id: String(r.event_id), ts: Number(r.ts), subtype: String(p.subtype ?? 'removable_media'), pid: typeof p.pid === 'number' ? p.pid : null, summary: String(p.cmdline ?? p.name ?? p.host ?? p.path ?? p.remote_ip ?? p.sha256 ?? '').slice(0, 200) }; });
}

export interface QuarantineRow { quarantine_id: string; sha256: string; original_path: string; device_id: string; reason: string; quarantined_at: number; restored_at: number | null; restored_by: string | null }
export interface Actor { id: string; role: string | null }

/** Moves a file into a protected folder with metadata; restore puts it back and is audited. Contents are never read except to hash. */
export class Quarantine {
  private db: DatabaseSync; private dir: string; private deviceId: string; private audit: (a: AuditInput) => unknown; private now: () => number;
  constructor(o: { db: DatabaseSync; dir: string; deviceId: string; audit: (a: AuditInput) => unknown; now?: () => number }) {
    this.db = o.db; this.dir = o.dir; this.deviceId = o.deviceId; this.audit = o.audit; this.now = o.now ?? Date.now;
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    try { chmodSync(this.dir, 0o700); } catch { /* Windows: the sensor sets the DACL */ }
  }
  list(): QuarantineRow[] { return this.db.prepare('SELECT * FROM sensor_quarantine ORDER BY quarantined_at DESC').all() as unknown as QuarantineRow[]; }

  quarantine(path: string, reason: string, actor: Actor | null = null): QuarantineRow {
    if (!reason.trim()) throw new Error('a reason is required');
    const sha256 = createHash('sha256').update(readFileSync(path)).digest('hex');
    const id = randomBytes(12).toString('hex');
    const dest = join(this.dir, `${id}.quarantined`);
    try { renameSync(path, dest); } catch { copyFileSync(path, dest); rmSync(path, { force: true }); }
    const row: QuarantineRow = { quarantine_id: id, sha256, original_path: path, device_id: this.deviceId, reason, quarantined_at: this.now(), restored_at: null, restored_by: null };
    this.db.prepare('INSERT INTO sensor_quarantine (quarantine_id, sha256, original_path, device_id, reason, quarantined_at) VALUES (?,?,?,?,?,?)').run(id, sha256, path, this.deviceId, reason, row.quarantined_at);
    this.audit({ actor: { type: actor ? 'user' : 'system', id: actor?.id ?? 'cortextrace', role: actor?.role ?? null, via: 'engine' }, action: 'quarantine.added', category: 'protection', target: id, subject: this.deviceId, reason, after: { sha256, path_basename: basename(path) } });
    return row;
  }

  /** Restores to the original path. Needs a reason; refuses to overwrite an existing file; refuses if the stored bytes changed. */
  restore(id: string, actor: Actor, reason: string): QuarantineRow {
    if (!reason.trim()) throw new Error('a reason is required');
    if (actor.role !== 'admin' && actor.role !== 'owner' && actor.role !== 'responder') throw new Error('only a responder or admin can restore a quarantined file');
    const row = this.db.prepare('SELECT * FROM sensor_quarantine WHERE quarantine_id = ?').get(id) as QuarantineRow | undefined;
    if (!row) throw new Error('quarantine entry not found');
    if (row.restored_at !== null) throw new Error('already restored');
    const src = join(this.dir, `${id}.quarantined`);
    if (createHash('sha256').update(readFileSync(src)).digest('hex') !== row.sha256) throw new Error('quarantined file was altered; not restoring');
    if (existsSync(row.original_path)) throw new Error('a file already exists at the original path');
    mkdirSync(dirname(row.original_path), { recursive: true });
    renameSync(src, row.original_path);
    const at = this.now();
    this.db.prepare('UPDATE sensor_quarantine SET restored_at = ?, restored_by = ? WHERE quarantine_id = ?').run(at, actor.id, id);
    this.audit({ actor: { type: 'user', id: actor.id, role: actor.role, via: 'console' }, action: 'quarantine.restored', category: 'protection', target: id, subject: this.deviceId, reason, after: { sha256: row.sha256 } });
    return { ...row, restored_at: at, restored_by: actor.id };
  }
}
