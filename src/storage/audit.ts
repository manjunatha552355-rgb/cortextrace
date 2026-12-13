import { createHash, hash, randomUUID } from 'node:crypto';
import { appendFileSync, createWriteStream, existsSync, readFileSync } from 'node:fs';
import {
  auditInputSchema, GENESIS_HASH,
  type AuditCategory, type AuditEntry, type AuditInput, type VerifyResult,
} from '../core/schema.ts';
import { redactValue } from '../core/redact.ts';
import type { Store } from './db.ts';

type Row = Record<string, any>;

/** Deterministic JSON: object keys sorted at every depth, undefined dropped. Hash input for the chain. */
export function canonical(v: unknown): string {
  if (v === undefined) return 'null';
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

/** The hashed body of an entry: every field except `hash`, with prev_hash also appended (hash = SHA-256(canonical || prev_hash)). */
export function entryHash(e: Omit<AuditEntry, 'hash'>): string {
  const { seq, ts, tenant_id, actor, action, category, target, subject, before, after, reason, request_id, links, prev_hash } = e;
  return sha256(canonical({ seq, ts, tenant_id, actor, action, category, target, subject, before, after, reason, request_id, links, prev_hash }) + prev_hash);
}

/**
 * entryHash() computed straight from a stored row. actor/before/after/links are stored as canonical JSON text, so the
 * canonical entry can be assembled without parsing. Keys in sorted order. Any non-canonical text written into a row
 * by hand hashes differently and fails verification, which is the stricter outcome.
 */
const q = JSON.stringify;
// Column order of VERIFY_SQL; rows come back as arrays (no per-row object allocation).
const VERIFY_SQL = 'SELECT seq, ts, tenant_id, actor, action, category, target, subject, before, after, reason, request_id, links, prev_hash, hash FROM audit_log ORDER BY seq';
type VRow = [number, number, string | null, string, string, string, string, string | null, string | null, string | null, string | null, string, string, string, string];
function rowHash(r: VRow): string {
  const [seq, ts, tenant, actor, action, category, target, subject, before, after, reason, requestId, links, prevHash] = r;
  return hash('sha256', `{"action":${q(action)},"actor":${actor},"after":${after ?? 'null'},"before":${before ?? 'null'},"category":${q(category)},`
    + `"links":${links},"prev_hash":${q(prevHash)},"reason":${reason == null ? 'null' : q(reason)},"request_id":${q(requestId)},`
    + `"seq":${seq},"subject":${subject == null ? 'null' : q(subject)},"target":${q(target)},"tenant_id":${tenant == null ? 'null' : q(tenant)},"ts":${ts}}${prevHash}`);
}

/** Values longer than this are stored as a digest so audit rows stay small and never carry bulk content. */
const MAX_INLINE = 512;
export function auditValue(v: unknown): unknown {
  if (v === undefined) return null;
  const red = redactValue(v, new Set());
  const text = canonical(red);
  return text.length > MAX_INLINE ? { sha256: sha256(canonical(v)), length: text.length } : red;
}

const toEntry = (r: Row): AuditEntry => ({
  seq: r.seq, ts: r.ts, tenant_id: r.tenant_id, actor: JSON.parse(r.actor), action: r.action, category: r.category,
  target: r.target, subject: r.subject, before: r.before == null ? null : JSON.parse(r.before), after: r.after == null ? null : JSON.parse(r.after),
  reason: r.reason, request_id: r.request_id, links: JSON.parse(r.links), prev_hash: r.prev_hash, hash: r.hash,
});

export interface AuditQuery { category?: AuditCategory; subject?: string; action?: string; actor?: string; cursor?: number; limit?: number }
export interface Anchor { seq: number; head_hash: string; anchored_at: number }
/** A remote anchor whose signature has already been checked by the caller. */
export interface VerifiedRemoteAnchor { seq: number; head_hash: string }
/** Audit retention cut (V2_OPEN_QUESTIONS Q7): entries 1..cut_seq were deleted; cut_hash (signed) replaces the genesis hash. */
export interface RetentionCut { cut_seq: number; cut_hash: string; cut_at: number; deleted: number; public_key: string; signature: string }
export const cutMessage = (seq: number, hash: string) => `cortextrace/audit_cut/v1
${seq}:${hash}`;

/**
 * Append-only SHA-256 hash chain over security-relevant actions (items 28 and 80).
 * The chain detects edits; anchors (here: a table plus a file outside the database, and optionally the remote
 * anchor receiver) detect truncation and wholesale re-hashing.
 */
export class AuditLog {
  private store: Store;
  readonly anchorFile: string;
  /**
   * Public key (PEM) trusted to sign retention cuts (the device governance key). A cut signed by any other key, or not
   * signed, fails verification. Same-user ceiling: the key lives on this device; remote anchors cover that attacker.
   */
  cutKeyPem: (() => string) | null = null;
  /** every key that may have signed a cut (after a key rotation the earlier ones); when set it replaces the single `cutKeyPem` check */
  cutKeyPems: (() => string[]) | null = null;
  /** signature check, injected to keep this module free of key handling */
  verifySig: ((message: string, signature: string, publicKeyPem: string) => boolean) | null = null;

  constructor(store: Store, anchorFile: string) {
    this.store = store;
    this.anchorFile = anchorFile;
  }

  head(): { seq: number; hash: string } {
    const r = this.store.db.prepare('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1').get() as Row | undefined;
    return r ? { seq: r.seq, hash: r.hash } : { seq: 0, hash: GENESIS_HASH };
  }

  append(input: AuditInput): AuditEntry {
    const i = auditInputSchema.parse(input);
    return this.store.tx(() => {
      const h = this.head();
      const body: Omit<AuditEntry, 'hash'> = {
        seq: h.seq + 1, ts: Date.now(), tenant_id: i.tenant_id, actor: i.actor, action: i.action, category: i.category,
        target: i.target, subject: i.subject, before: auditValue(i.before), after: auditValue(i.after),
        reason: i.reason == null ? null : String(redactValue(i.reason, new Set())), request_id: i.request_id ?? randomUUID(),
        links: i.links, prev_hash: h.hash,
      };
      const entry: AuditEntry = { ...body, hash: entryHash(body) };
      this.store.db.prepare(`INSERT INTO audit_log (seq,ts,tenant_id,actor,action,category,target,subject,before,after,reason,request_id,links,prev_hash,hash)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        entry.seq, entry.ts, entry.tenant_id, canonical(entry.actor), entry.action, entry.category, entry.target, entry.subject,
        canonical(entry.before), canonical(entry.after), entry.reason, entry.request_id, canonical(entry.links), entry.prev_hash, entry.hash,
      );
      return entry;
    });
  }

  /** Bulk change (item 80): one parent entry, then one child per affected subject linked by parent_seq. */
  appendBulk(parent: AuditInput, children: AuditInput[]): AuditEntry[] {
    return this.store.tx(() => {
      const p = this.append(parent);
      return [p, ...children.map((c) => this.append({ ...c, links: { ...(c.links ?? {}), parent_seq: p.seq } }))];
    });
  }

  list(q: AuditQuery = {}): { entries: AuditEntry[]; next_cursor: number | null } {
    const w: string[] = [];
    const p: (string | number)[] = [];
    if (q.category) { w.push('category = ?'); p.push(q.category); }
    if (q.subject) { w.push('subject = ?'); p.push(q.subject); }
    if (q.action) { w.push('action = ?'); p.push(q.action); }
    if (q.actor) { w.push(`json_extract(actor, '$.id') = ?`); p.push(q.actor); }
    if (q.cursor) { w.push('seq < ?'); p.push(q.cursor); }
    const limit = Math.min(Math.max(q.limit ?? 100, 1), 500);
    const rows = this.store.db.prepare(`SELECT * FROM audit_log ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY seq DESC LIMIT ?`).all(...p, limit + 1) as Row[];
    const entries = rows.slice(0, limit).map(toEntry);
    return { entries, next_cursor: rows.length > limit ? entries.at(-1)!.seq : null };
  }

  /** Entries after `seq`, oldest first (shipping to the fleet server, item 28). */
  since(seq: number, limit: number): AuditEntry[] {
    return (this.store.db.prepare('SELECT * FROM audit_log WHERE seq > ? ORDER BY seq LIMIT ?').all(seq, limit) as Row[]).map(toEntry);
  }

  get(seq: number): AuditEntry | null {
    const r = this.store.db.prepare('SELECT * FROM audit_log WHERE seq = ?').get(seq) as Row | undefined;
    return r ? toEntry(r) : null;
  }

  lastCut(): RetentionCut | null {
    return (this.store.db.prepare('SELECT * FROM ws_d_audit_cuts ORDER BY cut_seq DESC LIMIT 1').get() as RetentionCut | undefined) ?? null;
  }

  /**
   * Deletes the prefix of the chain older than `beforeTs` and records a signed retention cut. The newest entry is never
   * cut, so the chain keeps a head. The caller audits the cut (the entry links to the cut's anchor). Returns null when
   * nothing is old enough.
   */
  retentionCut(beforeTs: number, signer: { sign(m: string): string; publicKeyPem(): string }): RetentionCut | null {
    return this.store.tx(() => {
      const head = this.head();
      const row = this.store.db.prepare('SELECT seq, hash FROM audit_log WHERE ts < ? AND seq < ? ORDER BY seq DESC LIMIT 1').get(beforeTs, head.seq) as Row | undefined;
      if (!row) return null;
      const prev = this.lastCut();
      const cut: RetentionCut = {
        cut_seq: row.seq, cut_hash: row.hash, cut_at: Date.now(), deleted: row.seq - (prev?.cut_seq ?? 0),
        public_key: signer.publicKeyPem(), signature: signer.sign(cutMessage(row.seq, row.hash)),
      };
      this.store.db.prepare('INSERT INTO ws_d_audit_cuts (cut_seq, cut_hash, cut_at, deleted, public_key, signature) VALUES (?,?,?,?,?,?)')
        .run(cut.cut_seq, cut.cut_hash, cut.cut_at, cut.deleted, cut.public_key, cut.signature);
      // The append-only triggers are lifted only inside this transaction, only for the prefix, and restored before commit.
      this.store.db.exec(`DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_anchors_no_delete;
        DELETE FROM audit_log WHERE seq <= ${cut.cut_seq}; DELETE FROM audit_anchors WHERE seq <= ${cut.cut_seq};
        CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
        CREATE TRIGGER audit_anchors_no_delete BEFORE DELETE ON audit_anchors BEGIN SELECT RAISE(ABORT, 'audit_anchors is append-only'); END;`);
      return cut;
    });
  }

  /** Records the current head if it moved since the last anchor. Returns the new anchor, or null. */
  anchor(): Anchor | null {
    const h = this.head();
    if (!h.seq) return null;
    const last = this.store.db.prepare('SELECT seq FROM audit_anchors ORDER BY seq DESC LIMIT 1').get() as Row | undefined;
    if (last && last.seq >= h.seq) return null;
    const a: Anchor = { seq: h.seq, head_hash: h.hash, anchored_at: Date.now() };
    this.store.db.prepare('INSERT INTO audit_anchors (seq, head_hash, anchored_at, location) VALUES (?,?,?,?)').run(a.seq, a.head_hash, a.anchored_at, 'local');
    appendFileSync(this.anchorFile, `${JSON.stringify(a)}\n`, { mode: 0o600 });
    return a;
  }

  anchors(after = 0): Anchor[] {
    return this.store.db.prepare('SELECT seq, head_hash, anchored_at FROM audit_anchors WHERE seq > ? ORDER BY seq').all(after) as unknown as Anchor[];
  }

  private fileAnchors(): Anchor[] {
    if (!existsSync(this.anchorFile)) return [];
    const out: Anchor[] = [];
    for (const line of readFileSync(this.anchorFile, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { out.push(JSON.parse(line)); } catch { /* reported by the caller as unreadable */ out.push({ seq: -1, head_hash: '', anchored_at: 0 }); }
    }
    return out;
  }

  /**
   * Recomputes the whole chain, then checks it against the local anchors and (when given) signature-checked
   * remote anchors. seq order is authoritative; timestamps are informative only.
   */
  verify(remote: VerifiedRemoteAnchor[] | null = null): VerifyResult {
    const problems: VerifyResult['problems'] = [];
    let expected = 1;
    let prev = GENESIS_HASH;
    let firstBad: number | null = null;
    // A valid signed retention cut replaces the genesis hash; anything below it is no longer expected (Q7).
    const cut = this.lastCut();
    let floor = 0;
    if (cut) {
      const trusted = this.cutKeyPems ? this.cutKeyPems() : this.cutKeyPem ? [this.cutKeyPem()] : [];
      const keyOk = trusted.some((k) => k.trim() === cut.public_key.trim());
      if (keyOk && this.verifySig?.(cutMessage(cut.cut_seq, cut.cut_hash), cut.signature, cut.public_key)) {
        expected = cut.cut_seq + 1; prev = cut.cut_hash; floor = cut.cut_seq;
      } else {
        problems.push({ severity: 'CRITICAL', code: 'retention_cut_invalid', seq: cut.cut_seq, message: `the retention cut at entry ${cut.cut_seq} is not signed by this device's governance key: entries were deleted without a valid cut` });
      }
    }
    const hashes = new Map<number, string>();
    const anchorSeqs = new Set([...this.anchors().map((a) => a.seq), ...this.fileAnchors().map((a) => a.seq), ...(remote ?? []).map((a) => a.seq)]);
    const stmt = this.store.db.prepare(VERIFY_SQL);
    stmt.setReturnArrays(true);
    for (const r of stmt.iterate() as unknown as Iterable<VRow>) {
      const seq = r[0];
      if (firstBad === null) {
        if (seq !== expected) { firstBad = expected; problems.push({ severity: 'CRITICAL', code: 'gap', seq: expected, message: `entries ${expected}..${seq - 1} are missing` }); }
        else if (r[13] !== prev) { firstBad = seq; problems.push({ severity: 'CRITICAL', code: 'broken_link', seq, message: `entry ${seq} does not link to entry ${seq - 1}` }); }
        else if (rowHash(r) !== r[14]) { firstBad = seq; problems.push({ severity: 'CRITICAL', code: 'hash_mismatch', seq, message: `entry ${seq} was modified after it was written` }); }
        prev = r[14];
        expected = seq + 1;
      }
      // Only the hashes at anchored positions are needed for the anchor comparison.
      if (anchorSeqs.has(seq)) hashes.set(seq, r[14]);
    }
    const headSeq = expected - 1;

    const checkAnchor = (a: { seq: number; head_hash: string }, where: string, prefix: string) => {
      if (a.seq <= floor) return; // anchored before a valid retention cut
      const h = hashes.get(a.seq);
      if (h === undefined) problems.push({ severity: 'CRITICAL', code: `${prefix}truncated`, seq: a.seq, message: `${where} anchor at entry ${a.seq} but the log ends at ${headSeq}: entries were deleted or the database was restored from an older copy` });
      else if (h !== a.head_hash) problems.push({ severity: 'CRITICAL', code: `${prefix}anchor_mismatch`, seq: a.seq, message: `entry ${a.seq} does not match the ${where} anchor: the chain was rewritten` });
    };
    const table = this.anchors();
    const file = this.fileAnchors();
    if (file.some((a) => a.seq < 0)) problems.push({ severity: 'WARNING', code: 'anchor_file_unreadable', seq: null, message: `${this.anchorFile} has unreadable lines` });
    for (const a of table) checkAnchor(a, 'local', '');
    const fileSeqs = new Set(file.map((a) => a.seq));
    for (const a of file.filter((x) => x.seq > 0)) if (!table.some((t) => t.seq === a.seq)) checkAnchor(a, 'anchor-file', '');
    const missingFromFile = table.filter((a) => a.seq > floor && !fileSeqs.has(a.seq)).length;
    if (missingFromFile) problems.push({ severity: 'WARNING', code: 'anchor_file_incomplete', seq: null, message: `${missingFromFile} anchors are missing from ${this.anchorFile}` });

    let remoteInfo: VerifyResult['remote'] = null;
    if (remote) {
      for (const a of remote) checkAnchor(a, 'remote', 'remote_');
      const last = remote.reduce<number | null>((m, a) => (m === null || a.seq > m ? a.seq : m), null);
      remoteInfo = { checked: remote.length, last_seq: last, unanchored_entries: Math.max(0, headSeq - (last ?? 0)) };
    }
    return {
      ok: !problems.some((p) => p.severity === 'CRITICAL'), checked: headSeq, head_seq: headSeq,
      head_hash: headSeq > floor ? prev : (cut && floor ? cut.cut_hash : GENESIS_HASH), verified_at: Date.now(), first_bad_seq: firstBad, problems, remote: remoteInfo,
    };
  }

  /** Writes the full chain as JSONL (one entry per line, then a trailer with the head). Verifiable offline with entryHash. */
  export(file: string): Promise<{ count: number; head_seq: number; head_hash: string }> {
    return new Promise((resolve, reject) => {
      const out = createWriteStream(file, { mode: 0o600 });
      out.on('error', reject);
      let n = 0;
      const cut = this.lastCut();
      let last = cut ? { seq: cut.cut_seq, hash: cut.cut_hash } : { seq: 0, hash: GENESIS_HASH };
      for (const r of this.store.db.prepare('SELECT * FROM audit_log ORDER BY seq').iterate() as Iterable<Row>) {
        const e = toEntry(r);
        out.write(`${JSON.stringify(e)}\n`);
        last = { seq: e.seq, hash: e.hash };
        n++;
      }
      out.write(`${JSON.stringify({ type: 'trailer', count: n, head_seq: last.seq, head_hash: last.hash, exported_at: new Date().toISOString(), retention_cut: cut })}\n`);
      out.end(() => resolve({ count: n, head_seq: last.seq, head_hash: last.hash }));
    });
  }

  kvGet(key: string): string | null {
    return ((this.store.db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as Row | undefined)?.value as string) ?? null;
  }

  kvSet(key: string, value: string) {
    this.store.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  }
}
