// Item 23: SIEM exporters (Splunk HEC, Microsoft Sentinel Logs Ingestion API, Elastic bulk, syslog RFC 5424 over TLS,
// signed webhook) and the at-least-once export pipeline with filters, retries, a dead-letter store and lag metrics.
//
// Pipeline design: the events table is the disk queue. Each destination keeps a cursor (the last exported events.id),
// so delivery survives restarts and a destination down for hours resumes where it stopped (bounded by retention).
import { connect as tlsConnect } from 'node:tls';
import { connect as netConnect } from 'node:net';
import { createWriteStream } from 'node:fs';
import { randomUUID, createHash } from 'node:crypto';
import { siemConfigSchema, type OcsfRecord, type SendResult, type SiemConfig, type SiemExporter, type TestResult } from '../contracts/connectors.ts';
import { SEVERITIES, type AgentEvent, type Severity } from '../core/schema.ts';
import { ConnectorError, entraToken, hmacHex, json, probe, request, type CredentialResolver, type Fetch } from './net.ts';
import { toOcsf, validateOcsf } from './ocsf.ts';

export interface ExporterDeps { fetch: Fetch; credentials: CredentialResolver }

const ndjson = (xs: unknown[]) => xs.map((x) => JSON.stringify(x)).join('\n');

/** Splunk HTTP Event Collector: POST /services/collector/event, `Authorization: Splunk <token>`, concatenated JSON events. */
class SplunkHec implements SiemExporter {
  readonly type = 'splunk_hec' as const;
  private c: Extract<SiemConfig, { type: 'splunk_hec' }>; private d: ExporterDeps;
  constructor(c: Extract<SiemConfig, { type: 'splunk_hec' }>, d: ExporterDeps) { this.c = c; this.d = d; }
  private url() { return new URL('/services/collector/event', this.c.url).toString(); }
  private async post(batch: OcsfRecord[]) {
    const body = batch.map((event) => JSON.stringify({ time: event.time / 1000, source: 'cortextrace', sourcetype: 'ocsf', ...(this.c.index ? { index: this.c.index } : {}), event })).join('\n');
    return json(this.d.fetch, this.url(), { method: 'POST', headers: { authorization: `Splunk ${await this.d.credentials(this.c.credential_ref)}`, 'content-type': 'application/json' }, body });
  }
  test(): Promise<TestResult> {
    return probe(async () => { const r = await this.post([]); return `HEC answered ${r.text ?? 'ok'}`; });
  }
  async send(batch: OcsfRecord[]): Promise<SendResult> {
    // HEC accepts or rejects a request as a whole
    try { await this.post(batch); return { accepted: batch.length, failed: [] }; } catch (e) { return allFailed(batch, e); }
  }
}

/** Microsoft Sentinel / Azure Monitor Logs Ingestion API with a data collection rule (DCR) and an Entra app. */
class Sentinel implements SiemExporter {
  readonly type = 'sentinel' as const;
  private c: Extract<SiemConfig, { type: 'sentinel' }>; private d: ExporterDeps; private token;
  constructor(c: Extract<SiemConfig, { type: 'sentinel' }>, d: ExporterDeps) {
    this.c = c; this.d = d;
    this.token = entraToken(d.fetch, c.tenant_id, c.client_id, () => d.credentials(c.credential_ref), 'https://monitor.azure.com//.default');
  }
  private url() { return new URL(`/dataCollectionRules/${encodeURIComponent(this.c.dcr_immutable_id)}/streams/${encodeURIComponent(this.c.stream_name)}?api-version=2023-01-01`, this.c.dce_url).toString(); }
  private async post(batch: OcsfRecord[]) {
    // the DCR stream columns: TimeGenerated plus the OCSF record (transformKql maps it to the table)
    await request(this.d.fetch, this.url(), { method: 'POST', headers: { authorization: `Bearer ${await this.token.get()}`, 'content-type': 'application/json' }, body: JSON.stringify(batch.map((r) => ({ TimeGenerated: new Date(r.time).toISOString(), ...r }))) });
  }
  test() { return probe(async () => { await this.post([]); return 'DCR accepted an empty batch'; }); }
  async send(batch: OcsfRecord[]): Promise<SendResult> {
    try { await this.post(batch); return { accepted: batch.length, failed: [] }; } catch (e) { return allFailed(batch, e); }
  }
}

/** Elastic _bulk API (create actions, so a replayed record with the same _id is not indexed twice). */
class Elastic implements SiemExporter {
  readonly type = 'elastic' as const;
  private c: Extract<SiemConfig, { type: 'elastic' }>; private d: ExporterDeps;
  constructor(c: Extract<SiemConfig, { type: 'elastic' }>, d: ExporterDeps) { this.c = c; this.d = d; }
  private async auth() { return { authorization: `ApiKey ${await this.d.credentials(this.c.credential_ref)}` }; }
  test() { return probe(async () => { const r = await json(this.d.fetch, new URL('/', this.c.url).toString(), { headers: await this.auth() }); return `Elasticsearch ${r.version?.number ?? ''}`.trim(); }); }
  async send(batch: OcsfRecord[]): Promise<SendResult> {
    if (!batch.length) return { accepted: 0, failed: [] };
    const lines = batch.flatMap((r) => [{ create: { _index: this.c.index, _id: r.metadata.uid } }, { '@timestamp': new Date(r.time).toISOString(), ...r }]);
    let res: any;
    try {
      res = await json(this.d.fetch, new URL('/_bulk', this.c.url).toString(), { method: 'POST', headers: { ...(await this.auth()), 'content-type': 'application/x-ndjson' }, body: `${ndjson(lines)}\n` });
    } catch (e) { return allFailed(batch, e); }
    const failed: SendResult['failed'] = [];
    (res.items ?? []).forEach((it: any, index: number) => {
      const r = it.create ?? it.index ?? {};
      // 409: a document with this _id already exists, i.e. an at-least-once replay: treat as delivered
      if (r.status >= 300 && r.status !== 409) failed.push({ index, error: `${r.status} ${r.error?.type ?? ''}`.trim(), retryable: r.status === 429 || r.status >= 500 });
    });
    return { accepted: batch.length - failed.length, failed };
  }
}

/** Signed webhook: `X-Cortextrace-Timestamp` and `X-Cortextrace-Signature: v1=<hex HMAC-SHA256(timestamp + "." + body)>`. */
class Webhook implements SiemExporter {
  readonly type = 'webhook' as const;
  private c: Extract<SiemConfig, { type: 'webhook' }>; private d: ExporterDeps;
  constructor(c: Extract<SiemConfig, { type: 'webhook' }>, d: ExporterDeps) { this.c = c; this.d = d; }
  private async post(batch: OcsfRecord[]) {
    const body = JSON.stringify({ ocsf_version: '1.3.0', records: batch });
    const ts = String(Math.floor(Date.now() / 1000));
    await request(this.d.fetch, this.c.url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-cortextrace-timestamp': ts, 'x-cortextrace-signature': `v1=${hmacHex(await this.d.credentials(this.c.hmac_ref), `${ts}.${body}`)}` }, body });
  }
  test() { return probe(async () => { await this.post([]); return 'webhook accepted an empty batch'; }); }
  async send(batch: OcsfRecord[]): Promise<SendResult> { try { await this.post(batch); return { accepted: batch.length, failed: [] }; } catch (e) { return allFailed(batch, e); } }
}

const SYSLOG_SEV: Record<number, number> = { 5: 2, 4: 3, 3: 4, 2: 5, 1: 6, 0: 6, 6: 1, 99: 6 };
/** RFC 5424 message, facility local0, MSGID = OCSF class_uid, the record as MSG. */
export function rfc5424(r: OcsfRecord): string {
  const pri = 16 * 8 + (SYSLOG_SEV[r.severity_id] ?? 6);
  return `<${pri}>1 ${new Date(r.time).toISOString()} - cortextrace - ${r.class_uid} - ${JSON.stringify(r)}`;
}

/** Syslog over TLS (RFC 5425 octet-counting framing). `insecure_tcp` exists only for trusted on-prem networks and is flagged in the UI. */
class Syslog implements SiemExporter {
  readonly type = 'syslog' as const;
  private c: Extract<SiemConfig, { type: 'syslog' }>; private d: ExporterDeps;
  constructor(c: Extract<SiemConfig, { type: 'syslog' }>, d: ExporterDeps) { this.c = c; this.d = d; }
  private async write(frames: string[]) {
    const ca = this.c.ca_ref ? await this.d.credentials(this.c.ca_ref) : undefined;
    await new Promise<void>((resolve, reject) => {
      const onConnect = () => {
        sock.end(frames.map((m) => `${Buffer.byteLength(m)} ${m}`).join(''), () => resolve());
      };
      const sock = this.c.transport === 'tls'
        ? tlsConnect({ host: this.c.host, port: this.c.port, servername: /^[\d.]+$|:/.test(this.c.host) ? undefined : this.c.host, ca, minVersion: 'TLSv1.2', rejectUnauthorized: true }, onConnect)
        : netConnect({ host: this.c.host, port: this.c.port }, onConnect);
      sock.setTimeout(15_000, () => sock.destroy(new Error('syslog timeout')));
      sock.on('error', (e) => reject(new ConnectorError(`syslog ${this.c.host}:${this.c.port}: ${e.message}`, !/certificate|self.signed|altnames/i.test(e.message))));
    });
  }
  test() { return probe(async () => { await this.write([]); return `connected to ${this.c.host}:${this.c.port} over ${this.c.transport === 'tls' ? 'TLS' : 'plain TCP (insecure)'}`; }); }
  async send(batch: OcsfRecord[]): Promise<SendResult> { try { await this.write(batch.map(rfc5424)); return { accepted: batch.length, failed: [] }; } catch (e) { return allFailed(batch, e); } }
}

function allFailed(batch: OcsfRecord[], e: unknown): SendResult {
  const err = e as ConnectorError;
  return { accepted: 0, failed: batch.map((_, index) => ({ index, error: err.message, retryable: err.retryable ?? true })) };
}

/** Types implemented in this build; Google SecOps, Kafka and Security Lake need their own wire formats (WSE-6). */
export const SUPPORTED_SIEM_TYPES = ['splunk_hec', 'sentinel', 'elastic', 'syslog', 'webhook'] as const;

export function createExporter(config: unknown, d: ExporterDeps): SiemExporter {
  const c = siemConfigSchema.parse(config);
  switch (c.type) {
    case 'splunk_hec': return new SplunkHec(c, d);
    case 'sentinel': return new Sentinel(c, d);
    case 'elastic': return new Elastic(c, d);
    case 'syslog': return new Syslog(c, d);
    case 'webhook': return new Webhook(c, d);
    default: throw new ConnectorError(`${c.type} export is not available in this build; use webhook, syslog or a file export`, false);
  }
}

// ---------- filters ----------
const sevRank = (s: Severity) => SEVERITIES.indexOf(s);
/** Destination filters: minimum severity, event types, and sampling of INFO events (deterministic by event id). */
export function passesFilters(e: AgentEvent, f: SiemConfig['filters']): boolean {
  if (sevRank(e.severity) < sevRank(f.min_severity)) return false;
  if (f.event_types?.length && !f.event_types.includes(e.event_type)) return false;
  if (e.severity === 'INFO' && f.info_sample_rate < 1) {
    const h = createHash('sha256').update(e.event_id).digest().readUInt32BE(0) / 0xffffffff;
    if (h >= f.info_sample_rate) return false;
  }
  return true;
}

/** File export: one OCSF record per line (JSONL). Returns [written, invalid]. */
export function writeOcsfFile(events: Iterable<AgentEvent>, file: string): Promise<{ written: number; invalid: number }> {
  return new Promise((resolve, reject) => {
    const out = createWriteStream(file, { mode: 0o600 });
    out.on('error', reject);
    let written = 0, invalid = 0;
    for (const e of events) {
      const r = toOcsf(e);
      if (validateOcsf(r).length) { invalid++; continue; }
      out.write(`${JSON.stringify(r)}\n`);
      written++;
    }
    out.end(() => resolve({ written, invalid }));
  });
}

// ---------- pipeline ----------
export interface DestinationRow {
  id: string; name: string; type: string; config: SiemConfig; enabled: boolean; cursor: number; status: 'ok' | 'failing' | 'paused' | 'new';
  lag_s: number; last_error: string | null; last_sent_at: number | null; sent_total: number; dlq: number; events_per_min: number; created_at: number; updated_at: number; created_by: string;
}

export interface PipelineHost {
  db: () => import('node:sqlite').DatabaseSync;
  readEvents: (afterId: number, limit: number) => { id: number; event: AgentEvent }[];
  firstTsAfter: (afterId: number) => number | null;
  idAtOrAfter: (ts: number) => number;
  batchSize: () => number;
  maxLagAlertS: () => number;
  alert: (destName: string, lagS: number) => void;
  stopped: () => boolean;
}

const MAX_ATTEMPTS = 5;

export class ExportPipeline {
  private h: PipelineHost; private d: ExporterDeps;
  private exporters = new Map<string, SiemExporter>();
  private backoff = new Map<string, { attempts: number; until: number }>();
  private alerted = new Set<string>();
  private running: Promise<void> | null = null;
  private rate = new Map<string, number[]>(); // id -> send timestamps (events per minute)
  constructor(h: PipelineHost, d: ExporterDeps) { this.h = h; this.d = d; }

  private row(r: Record<string, any>): DestinationRow {
    const dlq = Number((this.h.db().prepare('SELECT COUNT(*) n FROM wse_export_dlq WHERE destination_id = ?').get(r.id) as any).n);
    const recent = (this.rate.get(r.id) ?? []).filter((t) => t > Date.now() - 60_000);
    return { ...r, config: JSON.parse(r.config), enabled: !!r.enabled, dlq, events_per_min: recent.length } as DestinationRow;
  }
  list(): DestinationRow[] { return (this.h.db().prepare('SELECT * FROM wse_export_destinations ORDER BY created_at').all() as any[]).map((r) => this.row(r)); }
  get(id: string): DestinationRow | null { const r = this.h.db().prepare('SELECT * FROM wse_export_destinations WHERE id = ?').get(id); return r ? this.row(r as any) : null; }

  /** Creates or replaces a destination. New destinations start at the current end of the event log (no backfill; use replay). */
  save(input: { id?: string; name: string; config: unknown; enabled?: boolean }, actor: string): DestinationRow {
    const config = siemConfigSchema.parse(input.config);
    const now = Date.now();
    const id = input.id ?? randomUUID();
    const existing = this.get(id);
    const cursor = existing?.cursor ?? (this.h.idAtOrAfter(now) - 1);
    this.h.db().prepare(`INSERT INTO wse_export_destinations (id,name,type,config,enabled,cursor,status,lag_s,last_error,last_sent_at,sent_total,created_at,updated_at,created_by)
      VALUES (?,?,?,?,?,?,'new',0,NULL,NULL,0,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, config=excluded.config, enabled=excluded.enabled, updated_at=excluded.updated_at`)
      .run(id, input.name.slice(0, 200), config.type, JSON.stringify(config), input.enabled === false ? 0 : 1, Math.max(0, cursor), existing?.created_at ?? now, now, actor);
    this.exporters.delete(id);
    return this.get(id)!;
  }
  remove(id: string) { this.h.db().prepare('DELETE FROM wse_export_destinations WHERE id = ?').run(id); this.h.db().prepare('DELETE FROM wse_export_dlq WHERE destination_id = ?').run(id); this.exporters.delete(id); }

  private exporter(d: DestinationRow) {
    let x = this.exporters.get(d.id);
    if (!x) { x = createExporter(d.config, this.d); this.exporters.set(d.id, x); }
    return x;
  }

  async test(id: string): Promise<TestResult & { sample?: OcsfRecord }> {
    const d = this.get(id);
    if (!d) return { ok: false, detail: 'destination not found' };
    let x: SiemExporter;
    try { x = this.exporter(d); } catch (e) { return { ok: false, detail: (e as Error).message }; }
    const t = await x.test();
    return t;
  }

  /** Replays a time window: moves the cursor back to the first event at or after `from`. Events after `to` keep flowing as usual. */
  replay(id: string, from: number) {
    const cursor = Math.max(0, this.h.idAtOrAfter(from) - 1);
    this.h.db().prepare('UPDATE wse_export_destinations SET cursor = ?, updated_at = ? WHERE id = ?').run(cursor, Date.now(), id);
    this.backoff.delete(id);
  }

  dlq(id: string, limit = 200) { return this.h.db().prepare('SELECT id, event_id, error, attempts, created_at FROM wse_export_dlq WHERE destination_id = ? ORDER BY id DESC LIMIT ?').all(id, limit); }

  /** Retries dead-lettered records (all, or the given ids); delivered ones leave the DLQ. */
  async retryDlq(id: string, ids?: number[]): Promise<SendResult> {
    const d = this.get(id);
    if (!d) throw new Error('destination not found');
    const rows = (this.h.db().prepare('SELECT id, record FROM wse_export_dlq WHERE destination_id = ? ORDER BY id LIMIT 500').all(id) as { id: number; record: string }[]).filter((r) => !ids || ids.includes(r.id));
    const res = await this.exporter(d).send(rows.map((r) => JSON.parse(r.record)));
    const failedIdx = new Set(res.failed.map((f) => f.index));
    for (const [i, r] of rows.entries()) {
      if (failedIdx.has(i)) this.h.db().prepare('UPDATE wse_export_dlq SET attempts = attempts + 1, error = ? WHERE id = ?').run(res.failed.find((f) => f.index === i)!.error.slice(0, 500), r.id);
      else this.h.db().prepare('DELETE FROM wse_export_dlq WHERE id = ?').run(r.id);
    }
    return res;
  }

  /** One pass over every enabled destination; concurrent callers share the running pass. */
  pump(): Promise<void> {
    this.running ??= this.pass().finally(() => { this.running = null; });
    return this.running;
  }

  private async pass() {
    for (const d of this.list()) {
      if (this.h.stopped()) return;
      if (!d.enabled) continue;
      const b = this.backoff.get(d.id);
      if (b && b.until > Date.now()) continue;
      try { await this.drain(d); } catch (e) { this.fail(d, (e as Error).message); }
    }
  }

  private async drain(d: DestinationRow) {
    let cursor = d.cursor;
    for (let round = 0; round < 20 && !this.h.stopped(); round++) {
      const rows = this.h.readEvents(cursor, this.h.batchSize());
      if (!rows.length) break;
      const picked: { id: number; event: AgentEvent; record: OcsfRecord }[] = [];
      for (const r of rows) {
        if (!passesFilters(r.event, d.config.filters)) continue;
        const record = toOcsf(r.event);
        const problems = validateOcsf(record);
        if (problems.length) { this.deadLetter(d.id, r.event.event_id, record, `OCSF validation: ${problems.slice(0, 3).join('; ')}`, 1); continue; }
        picked.push({ ...r, record });
      }
      const last = rows[rows.length - 1]!.id;
      if (picked.length) {
        const res = await this.exporter(d).send(picked.map((p) => p.record));
        const retry = res.failed.filter((f) => f.retryable);
        const b = this.backoff.get(d.id) ?? { attempts: 0, until: 0 };
        if (retry.length && b.attempts + 1 < MAX_ATTEMPTS) {
          // keep the cursor: the whole batch is resent (at-least-once; SIEMs de-duplicate on metadata.uid)
          b.attempts++;
          b.until = Date.now() + Math.min(300_000, 1000 * 2 ** b.attempts);
          this.backoff.set(d.id, b);
          this.fail(d, retry[0]!.error, cursor);
          return;
        }
        for (const f of res.failed) this.deadLetter(d.id, picked[f.index]!.event.event_id, picked[f.index]!.record, f.error, b.attempts + 1);
        this.backoff.delete(d.id);
        const sent = res.accepted;
        const times = (this.rate.get(d.id) ?? []).filter((t) => t > Date.now() - 60_000);
        for (let i = 0; i < sent; i++) times.push(Date.now());
        this.rate.set(d.id, times.slice(-10_000));
        this.h.db().prepare(`UPDATE wse_export_destinations SET sent_total = sent_total + ?, last_sent_at = ?, status = ?, last_error = ? WHERE id = ?`)
          .run(sent, Date.now(), res.failed.length ? 'failing' : 'ok', res.failed[0]?.error.slice(0, 500) ?? null, d.id);
      }
      cursor = last;
      this.h.db().prepare('UPDATE wse_export_destinations SET cursor = ? WHERE id = ?').run(cursor, d.id);
    }
    this.updateLag(d, cursor);
  }

  private updateLag(d: DestinationRow, cursor: number) {
    const ts = this.h.firstTsAfter(cursor);
    const lag = ts == null ? 0 : Math.max(0, (Date.now() - ts) / 1000);
    this.h.db().prepare('UPDATE wse_export_destinations SET lag_s = ? WHERE id = ?').run(Math.round(lag), d.id);
    if (lag > this.h.maxLagAlertS()) { if (!this.alerted.has(d.id)) { this.alerted.add(d.id); this.h.alert(d.name, Math.round(lag)); } }
    else this.alerted.delete(d.id);
  }

  private fail(d: DestinationRow, error: string, cursor = d.cursor) {
    this.h.db().prepare(`UPDATE wse_export_destinations SET status = 'failing', last_error = ? WHERE id = ?`).run(error.slice(0, 500), d.id);
    this.updateLag(d, cursor);
  }

  private deadLetter(destId: string, eventId: string, record: OcsfRecord, error: string, attempts: number) {
    this.h.db().prepare('INSERT INTO wse_export_dlq (destination_id, event_id, record, error, attempts, created_at) VALUES (?,?,?,?,?,?)')
      .run(destId, eventId, JSON.stringify(record), error.slice(0, 500), attempts, Date.now());
  }
}
