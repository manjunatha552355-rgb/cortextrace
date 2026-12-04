// Compliance status and evidence packs (item 29). Informational, not legal advice.
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import type { Engine } from '../core/engine.ts';
import { HttpError } from '../core/engine.ts';
import { checkChange, type ChangeContext } from '../core/config.ts';
import { redactText, redactValue } from '../core/redact.ts';
import { fingerprintOf, generateSigningKey, loadPrivateKey, publicRef, signDocument, verifyDocument, publicKeySchema, type PublicKeyRef } from '../core/signed-docs.ts';
import { canonical } from '../storage/audit.ts';
import { builtinMappings, DISCLAIMER, type Mapping } from './frameworks.ts';
import { CHECKS, RECORD_ROW_CAP, type EvidenceResult, type Status } from './evidence.ts';

type Row = Record<string, any>;
const DAY = 86400_000;
export const MAX_PERIOD_DAYS = 1100;
export const MAX_BUNDLE_BYTES = 64 * 1024 * 1024;
const SAFE_PATH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/;

export interface ControlStatus {
  id: string; title: string; description: string; status: Status;
  checks: { evidence: string; status: Status; detail: string; metrics: EvidenceResult['metrics']; gap_from?: number; gap_to?: number }[];
}
export interface FrameworkStatus {
  framework: string; name: string; source_version: string; disclaimer: string; source: 'builtin' | 'community';
  period: { from: number; to: number }; generated_at: number;
  summary: { controls: number; met: number; partial: number; gap: number; percent_met: number };
  controls: ControlStatus[];
}
export interface PackRow {
  pack_id: string; framework: string; period_from: number; period_to: number; mode: 'summary' | 'full'; pseudonymised: boolean;
  status: 'generating' | 'ready' | 'failed'; error: string | null; generated_at: number; generated_by: string;
  files: { path: string; sha256: string; bytes: number }[]; manifest_sha256: string | null; key_id: string | null; bytes: number;
}
export interface PackOptions { from: number; to: number; mode: 'summary' | 'full'; identify_users?: boolean }

const csvCell = (v: unknown) => {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // spreadsheet formula injection
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
export const toCsv = (rows: Row[], cols?: string[]) => {
  const c = cols ?? [...new Set(rows.flatMap((r) => Object.keys(r)))];
  return [c.map(csvCell).join(','), ...rows.map((r) => c.map((k) => csvCell(r[k])).join(','))].join('\n') + '\n';
};
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

export class ComplianceService {
  private engine: Engine;
  private dir: string;
  private extra: () => { mapping: Mapping; item_id: string }[];
  private pending = new Set<Promise<void>>();

  constructor(engine: Engine, dataDir: string, extraMappings: () => { mapping: Mapping; item_id: string }[]) {
    this.engine = engine;
    this.dir = join(dataDir, 'compliance');
    this.extra = extraMappings;
    // a pack left "generating" by a stop or crash will never finish
    this.db.prepare("UPDATE ws_i_evidence_packs SET status='failed', error='interrupted by shutdown' WHERE status='generating'").run();
  }
  private get db() { return this.engine.store.db; }
  /** resolves when background pack generation is idle (tests, shutdown) */
  async idle() { while (this.pending.size) await Promise.allSettled([...this.pending]); }

  mappings(): { mapping: Mapping; source: 'builtin' | 'community'; item_id: string | null }[] {
    const built = builtinMappings();
    const ids = new Set(built.map((m) => m.framework));
    return [
      ...built.map((mapping) => ({ mapping, source: 'builtin' as const, item_id: null })),
      // a community mapping can add a framework, never replace a built-in one
      ...this.extra().filter((x) => !ids.has(x.mapping.framework)).map((x) => ({ mapping: x.mapping, source: 'community' as const, item_id: x.item_id })),
    ];
  }
  private mappingFor(framework: string) {
    const m = this.mappings().find((x) => x.mapping.framework === framework);
    if (!m) throw new HttpError(404, 'unknown framework');
    return m;
  }

  frameworks() {
    const enabled = new Set(this.engine.cfg().compliance.frameworks);
    return this.mappings().map(({ mapping, source }) => {
      const last = this.db.prepare('SELECT day, status FROM ws_i_compliance_status WHERE framework = ? AND day = (SELECT MAX(day) FROM ws_i_compliance_status WHERE framework = ?)').all(mapping.framework, mapping.framework) as Row[];
      const met = last.filter((r) => r.status === 'met').length;
      return {
        framework: mapping.framework, name: mapping.name, source_version: mapping.source_version, source, enabled: enabled.has(mapping.framework), controls: mapping.controls.length,
        last_snapshot: last.length ? { day: String(last[0]!.day), met, partial: last.filter((r) => r.status === 'partial').length, gap: last.filter((r) => r.status === 'gap').length, percent_met: Math.round((met / last.length) * 100) } : null,
        disclaimer: DISCLAIMER,
      };
    });
  }

  private ctx(from: number, to: number, identify = false, min?: number) {
    return { engine: this.engine, from, to, min, pseudo: (id: string | null) => (id == null ? null : identify ? id : this.pseudonym(id)) };
  }
  private pseudonym(id: string) {
    let salt = this.engine.audit.kvGet('ws_i.pseudo_salt');
    if (!salt) { salt = randomBytes(32).toString('hex'); this.engine.audit.kvSet('ws_i.pseudo_salt', salt); }
    return `u-${createHmac('sha256', salt).update(id).digest('hex').slice(0, 12)}`;
  }

  /** Evaluates every control of a framework over a period. Records are returned separately (they only go into packs). */
  async evaluate(framework: string, from: number, to: number, identify = false): Promise<{ status: FrameworkStatus; records: Record<string, Record<string, Row[]>> }> {
    const { mapping, source } = this.mappingFor(framework);
    const cache = new Map<string, EvidenceResult>();
    const records: Record<string, Record<string, Row[]>> = {};
    const controls: ControlStatus[] = [];
    for (const c of mapping.controls) {
      const checks: ControlStatus['checks'] = [];
      for (const ch of c.checks) {
        const key = `${ch.evidence}:${ch.min ?? ''}`;
        let r = cache.get(key);
        if (!r) {
          try { r = await CHECKS[ch.evidence](this.ctx(from, to, identify, ch.min)); } catch (e) { r = { status: 'gap', detail: `check failed: ${(e as Error).message.slice(0, 200)}`, metrics: {}, records: {} }; }
          if (this.engine.stopped) throw new Error('engine stopped');
          cache.set(key, r);
          if (Object.keys(r.records).length) records[ch.evidence] = r.records;
        }
        checks.push({ evidence: ch.evidence, status: r.status, detail: r.detail, metrics: r.metrics, gap_from: r.gap_from, gap_to: r.gap_to });
      }
      const st: Status = checks.every((k) => k.status === 'met') ? 'met' : checks.every((k) => k.status === 'gap') ? 'gap' : 'partial';
      controls.push({ id: c.id, title: c.title, description: c.description, status: st, checks });
    }
    const n = (s: Status) => controls.filter((c) => c.status === s).length;
    return {
      records,
      status: {
        framework, name: mapping.name, source_version: mapping.source_version, disclaimer: DISCLAIMER, source, period: { from, to }, generated_at: Date.now(),
        summary: { controls: controls.length, met: n('met'), partial: n('partial'), gap: n('gap'), percent_met: Math.round((n('met') / controls.length) * 100) }, controls,
      },
    };
  }

  /** Current status (default: last 30 days); also stores today's snapshot for the continuous view. */
  async status(framework: string, from?: number, to?: number): Promise<FrameworkStatus> {
    const end = to ?? Date.now();
    const { status } = await this.evaluate(framework, from ?? end - 30 * DAY, end);
    this.saveSnapshot(status);
    return status;
  }

  private saveSnapshot(s: FrameworkStatus) {
    if (s.period.to < Date.now() - 60_000) return; // only "now" views are snapshots
    const day = new Date().toISOString().slice(0, 10);
    const ins = this.db.prepare('INSERT OR REPLACE INTO ws_i_compliance_status (framework, day, control_id, status, detail, recorded_at) VALUES (?,?,?,?,?,?)');
    this.engine.store.tx(() => { for (const c of s.controls) ins.run(s.framework, day, c.id, c.status, c.checks.find((k) => k.status !== 'met')?.detail ?? '', Date.now()); });
  }

  /** Daily job: snapshot every enabled framework. */
  async snapshotAll() {
    for (const f of this.engine.cfg().compliance.frameworks) {
      if (this.engine.stopped) return;
      if (this.mappings().some((m) => m.mapping.framework === f)) await this.status(f);
    }
  }

  trend(framework: string, days = 30) {
    this.mappingFor(framework);
    return this.db.prepare(`SELECT day, SUM(status='met') met, SUM(status='partial') partial, SUM(status='gap') gap FROM ws_i_compliance_status WHERE framework = ? AND day >= ? GROUP BY day ORDER BY day`)
      .all(framework, new Date(Date.now() - days * DAY).toISOString().slice(0, 10)) as Row[];
  }

  /** Gaps as tasks (spec: "gaps listed as tasks"): from the latest snapshot of each enabled framework. */
  tasks() {
    const enabled = new Set(this.engine.cfg().compliance.frameworks);
    const out: { framework: string; control_id: string; title: string; detail: string; since: string }[] = [];
    for (const m of this.mappings()) {
      if (!enabled.has(m.mapping.framework)) continue;
      const day = (this.db.prepare('SELECT MAX(day) d FROM ws_i_compliance_status WHERE framework = ?').get(m.mapping.framework) as Row).d as string | null;
      if (!day) continue;
      for (const r of this.db.prepare("SELECT control_id, detail, (SELECT MIN(day) FROM ws_i_compliance_status x WHERE x.framework = s.framework AND x.control_id = s.control_id AND x.status = 'gap') since FROM ws_i_compliance_status s WHERE framework = ? AND day = ? AND status = 'gap'").all(m.mapping.framework, day) as Row[]) {
        out.push({ framework: m.mapping.framework, control_id: r.control_id, title: m.mapping.controls.find((c) => c.id === r.control_id)?.title ?? r.control_id, detail: r.detail, since: r.since ?? day });
      }
    }
    return out;
  }

  // ---------- evidence packs ----------
  packs(framework?: string): PackRow[] {
    return (this.db.prepare(`SELECT * FROM ws_i_evidence_packs ${framework ? 'WHERE framework = ?' : ''} ORDER BY generated_at DESC LIMIT 200`).all(...(framework ? [framework] : [])) as Row[]).map(toPack);
  }
  pack(id: string): PackRow {
    const r = this.db.prepare('SELECT * FROM ws_i_evidence_packs WHERE pack_id = ?').get(id) as Row | undefined;
    if (!r) throw new HttpError(404, 'pack not found');
    return toPack(r);
  }

  /**
   * Starts a pack in the background and returns its row (status "generating"). Real names instead of pseudonyms need the
   * admin role and a reason (it is a privacy-widening change) and are audited.
   */
  generate(framework: string, opts: PackOptions, ctx: ChangeContext): PackRow {
    this.mappingFor(framework);
    if (!(opts.from < opts.to) || opts.to - opts.from > MAX_PERIOD_DAYS * DAY || opts.to > Date.now() + DAY) throw new HttpError(422, `period must be a valid range of at most ${MAX_PERIOD_DAYS} days`);
    if (opts.identify_users) checkChange(ctx, ['include real user names in an evidence pack']);
    const id = `ep-${randomUUID()}`;
    const row: PackRow = { pack_id: id, framework, period_from: opts.from, period_to: opts.to, mode: opts.mode, pseudonymised: !opts.identify_users, status: 'generating', error: null, generated_at: Date.now(), generated_by: ctx.actor.id, files: [], manifest_sha256: null, key_id: null, bytes: 0 };
    this.db.prepare('INSERT INTO ws_i_evidence_packs (pack_id, framework, period_from, period_to, mode, pseudonymised, status, error, generated_at, generated_by, files_manifest, manifest_sha256, key_id, bytes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(id, framework, opts.from, opts.to, opts.mode, row.pseudonymised ? 1 : 0, 'generating', null, row.generated_at, row.generated_by, '[]', null, null, 0);
    this.engine.audit.append({ actor: ctx.actor, action: 'compliance.pack_requested', category: opts.identify_users ? 'privilege' : 'data_lifecycle', target: id, subject: framework, after: { mode: opts.mode, period_from: opts.from, period_to: opts.to, pseudonymised: row.pseudonymised }, reason: ctx.reason ?? null });
    const p: Promise<void> = this.build(id, framework, opts, ctx).catch((e: Error) => {
      if (this.engine.stopped) return;
      try { this.db.prepare("UPDATE ws_i_evidence_packs SET status='failed', error=? WHERE pack_id=?").run(redactText(e.message).text.slice(0, 500), id); } catch { /* store closed */ }
      this.engine.emit('compliance.pack', { pack_id: id, status: 'failed' });
    }).finally(() => { this.pending.delete(p); });
    this.pending.add(p);
    return row;
  }

  private async build(id: string, framework: string, opts: PackOptions, ctx: ChangeContext) {
    await new Promise((r) => setImmediate(r)); // background: never inside the caller's turn
    const { status, records } = await this.evaluate(framework, opts.from, opts.to, !!opts.identify_users);
    const files = new Map<string, string>();
    const clean = (v: unknown) => redactValue(v, new Set());
    const ident = !!opts.identify_users;
    const pseudo = (x: string | null) => (x == null ? null : ident ? x : this.pseudonym(x));
    const full = opts.mode === 'full';

    files.set('controls.json', JSON.stringify(clean(status), null, 2));
    files.set('controls.csv', toCsv(status.controls.map((c) => ({
      control_id: c.id, title: c.title, status: c.status, evidence: c.checks.map((k) => k.evidence).join(' '), explanation: c.checks.filter((k) => k.status !== 'met').map((k) => k.detail).join(' | ') || c.checks[0]?.detail || '',
      gap_from: c.checks.find((k) => k.gap_from)?.gap_from ? new Date(c.checks.find((k) => k.gap_from)!.gap_from!).toISOString() : '', gap_to: c.checks.find((k) => k.gap_to)?.gap_to ? new Date(c.checks.find((k) => k.gap_to)!.gap_to!).toISOString() : '',
    })), ['control_id', 'title', 'status', 'evidence', 'explanation', 'gap_from', 'gap_to']));
    if (full) {
      for (const [ev, sets] of Object.entries(records)) {
        for (const [name, rows] of Object.entries(sets)) {
          const safe = clean(rows.slice(0, RECORD_ROW_CAP)) as Row[];
          files.set(`records/${ev}.${name}.json`, JSON.stringify(safe, null, 2));
          files.set(`records/${ev}.${name}.csv`, toCsv(safe));
        }
      }
    }
    // policy snapshots: every current policy version with its SHA-256 (verified on load) and any stored signature
    const polIndex: Row[] = [];
    for (const p of this.engine.policies.list().filter((x) => !x.deleted)) {
      const v = this.engine.policies.version(p.policy_id);
      if (!v) continue;
      const path = `policies/${p.policy_id.replace(/[^a-z0-9._-]/gi, '_')}.v${v.version}.yaml`;
      files.set(path, redactText(v.yaml).text);
      polIndex.push({ policy_id: p.policy_id, version: v.version, mode: v.mode, sha256: v.sha256, signature: (this.db.prepare('SELECT signature FROM gate_policy_versions WHERE policy_id=? AND version=?').get(p.policy_id, v.version) as Row).signature ?? null, file: path, integrity_ok: sha(v.yaml) === v.sha256 });
    }
    files.set('policies/index.json', JSON.stringify({ note: 'sha256 is of the policy YAML as stored; this file is covered by the signed manifest', policies: polIndex }, null, 2));
    // audit log extract and its verification report
    const v = await this.engine.verifyAudit();
    files.set('audit/verification.json', JSON.stringify(clean({ verified_at: v.verified_at, ok: v.ok, entries_checked: v.checked, head_seq: v.head_seq, head_hash: v.head_hash, first_bad_seq: v.first_bad_seq, problems: v.problems, remote: v.remote })));
    const lines: string[] = [];
    if (full) {
      let cursor: number | undefined;
      for (let guard = 0; guard < 200; guard++) {
        const page = this.engine.audit.list({ cursor, limit: 500 });
        for (const e of page.entries) {
          if (e.ts < opts.from || e.ts > opts.to) continue;
          lines.push(canonical({ ...e, actor: { ...e.actor, id: pseudo(e.actor.id) } }));
        }
        if (page.next_cursor == null || page.entries.every((e) => e.ts < opts.from)) break;
        cursor = page.next_cursor;
      }
    }
    files.set('audit/extract.jsonl', lines.join('\n') + (lines.length ? '\n' : ''));
    files.set('README.md', cover(status, opts, v.ok, ident, full));
    if (this.engine.stopped) throw new Error('engine stopped');

    // write, hash, sign
    const root = join(this.dir, 'packs', id);
    mkdirSync(root, { recursive: true });
    const list: PackRow['files'] = [];
    let total = 0;
    for (const [path, text] of [...files].sort((a, b) => a[0].localeCompare(b[0]))) {
      const buf = Buffer.from(text, 'utf8');
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), buf, { mode: 0o600 });
      list.push({ path, sha256: sha(buf), bytes: buf.length });
      total += buf.length;
      if (list.length % 25 === 0) await new Promise((r) => setImmediate(r));
    }
    const { key } = this.signingKey();
    const { envelope, publisher_key } = signDocument('evidence_pack', { pack_id: id, framework, framework_name: status.name, source_version: status.source_version, period_from: opts.from, period_to: opts.to, mode: opts.mode, pseudonymised: !ident, generated_at: Date.now(), generated_by: pseudo(ctx.actor.id), disclaimer: DISCLAIMER, files: list }, key);
    const manifest = JSON.stringify({ format: 'cortextrace-evidence-manifest/1', publisher_key, envelope }, null, 2);
    writeFileSync(join(root, 'manifest.json'), manifest, { mode: 0o600 });
    if (this.engine.stopped) return;
    this.db.prepare("UPDATE ws_i_evidence_packs SET status='ready', files_manifest=?, manifest_sha256=?, key_id=?, bytes=? WHERE pack_id=?").run(JSON.stringify(list), envelope.sha256, publisher_key.key_id, total + manifest.length, id);
    this.engine.audit.append({ actor: { type: 'system', id: 'cortextrace', role: null, via: 'engine' }, action: 'compliance.pack_generated', category: 'data_lifecycle', target: id, subject: framework, after: { files: list.length, manifest_sha256: envelope.sha256, key_id: publisher_key.key_id }, reason: null });
    this.engine.emit('compliance.pack', { pack_id: id, status: 'ready' });
  }

  /** The install's evidence signing key (created on first use, mode 0600). Its public half is in every manifest. */
  signingKey() {
    const path = join(this.dir, 'evidence-signing.pem');
    if (!existsSync(path)) {
      mkdirSync(this.dir, { recursive: true });
      writeFileSync(path, generateSigningKey().privatePem, { mode: 0o600 });
    }
    const key = loadPrivateKey(readFileSync(path, 'utf8'));
    const pub = publicRef(key);
    return { key, public: pub, fingerprint: fingerprintOf(pub.public_key) };
  }

  /** Files of a ready pack, for download and verification. Reads only inside the pack directory. */
  packFiles(id: string): Map<string, Buffer> {
    const p = this.pack(id);
    if (p.status !== 'ready') throw new HttpError(409, `pack is ${p.status}`);
    const root = resolve(this.dir, 'packs', id);
    const out = new Map<string, Buffer>();
    const walk = (d: string, rel: string) => {
      for (const n of readdirSync(d)) {
        const full = join(d, n);
        const r = rel ? `${rel}/${n}` : n;
        if (statSync(full).isDirectory()) walk(full, r); else out.set(r, readFileSync(full));
      }
    };
    if (!existsSync(root)) throw new HttpError(410, 'pack files were removed from disk');
    walk(root, '');
    return out;
  }

  verify(id: string, trusted?: PublicKeyRef) { return verifyPackFiles(this.packFiles(id), trusted); }

  /** One JSON document with every file (base64), so a download is a single verifiable file. */
  bundle(id: string) {
    const files = this.packFiles(id);
    const bytes = [...files.values()].reduce((a, b) => a + b.length, 0);
    if (bytes > MAX_BUNDLE_BYTES) throw new HttpError(413, 'pack is too large for one download; copy the pack directory instead');
    return { format: 'cortextrace-evidence-bundle/1', pack_id: id, files: [...files].map(([path, buf]) => ({ path, content_b64: buf.toString('base64') })) };
  }

  removePack(id: string, ctx: ChangeContext) {
    const p = this.pack(id);
    this.db.prepare('DELETE FROM ws_i_evidence_packs WHERE pack_id = ?').run(id);
    rmSync(join(this.dir, 'packs', id), { recursive: true, force: true });
    this.engine.audit.append({ actor: ctx.actor, action: 'compliance.pack_removed', category: 'data_lifecycle', target: id, subject: p.framework, reason: ctx.reason ?? null });
  }
}

const toPack = (r: Row): PackRow => ({
  pack_id: r.pack_id, framework: r.framework, period_from: r.period_from, period_to: r.period_to, mode: r.mode, pseudonymised: !!r.pseudonymised, status: r.status, error: r.error,
  generated_at: r.generated_at, generated_by: r.generated_by, files: JSON.parse(r.files_manifest), manifest_sha256: r.manifest_sha256, key_id: r.key_id, bytes: r.bytes,
});

function cover(s: FrameworkStatus, o: PackOptions, auditOk: boolean, identified: boolean, full: boolean) {
  const d = (ms: number) => new Date(ms).toISOString().slice(0, 10);
  const rows = s.controls.map((c) => `| ${c.id} | ${c.title.replace(/\|/g, '/')} | ${c.status.toUpperCase()} | ${c.checks.map((k) => k.evidence).join(', ')} |`).join('\n');
  return `# Evidence pack: ${s.name}

Period: ${d(o.from)} to ${d(o.to)}. Generated ${new Date(s.generated_at).toISOString()} by CorteXtrace.
Source text: ${s.source_version}.

> ${DISCLAIMER}

## Summary

${s.summary.controls} controls: ${s.summary.met} met, ${s.summary.partial} partial, ${s.summary.gap} gap (${s.summary.percent_met}% met).
Audit log chain verification: ${auditOk ? 'passed' : 'FAILED (see audit/verification.json)'}.
Content: ${full ? 'summary and underlying records (records/)' : 'summary only (no raw records)'}. User identifiers: ${identified ? 'real identifiers (included on request, with a recorded reason)' : 'pseudonymised'}.
No secret values are included; records contain metadata only.

## Controls

| Control | Title | Status | Evidence |
|---|---|---|---|
${rows}

## Files

- controls.json, controls.csv: the control table with explanations and gap date ranges
- records/: underlying records as JSON and CSV (full packs only)
- policies/: policy versions with SHA-256 and any stored signature
- audit/: audit log extract and the chain verification report
- manifest.json: SHA-256 of every file, signed (Ed25519). Verify with \`cortextrace compliance verify <pack directory>\` and compare the key fingerprint with the one shown in the app.
`;
}

export interface PackVerification { ok: boolean; problems: string[]; key_id: string | null; key_fingerprint: string | null; key_trusted: boolean; files_checked: number; pack_id: string | null }

/** Verifies a pack (directory contents or a bundle): signature, every file hash, no unlisted files. A supplied trusted key must be the signing key. */
export function verifyPackFiles(files: Map<string, Buffer>, trusted?: PublicKeyRef): PackVerification {
  const bad = (problems: string[], extra: Partial<PackVerification> = {}): PackVerification => ({ ok: false, problems, key_id: null, key_fingerprint: null, key_trusted: false, files_checked: 0, pack_id: null, ...extra });
  const mf = files.get('manifest.json');
  if (!mf) return bad(['manifest.json is missing']);
  let parsed: any;
  try { parsed = JSON.parse(mf.toString('utf8')); } catch { return bad(['manifest.json is not JSON']); }
  const pk = publicKeySchema.safeParse(parsed?.publisher_key);
  if (!pk.success || parsed?.format !== 'cortextrace-evidence-manifest/1') return bad(['manifest.json is not an evidence manifest']);
  if (trusted && trusted.key_id !== pk.data.key_id) return bad([`signed by ${pk.data.key_id}, not by the trusted key ${trusted.key_id}`], { key_id: pk.data.key_id });
  const v = verifyDocument(parsed.envelope, 'evidence_pack', trusted ?? pk.data);
  if (!v.ok) return bad([`manifest signature: ${v.reason}`], { key_id: pk.data.key_id });
  const inner = v.inner as { pack_id?: string; files?: { path: string; sha256: string; bytes: number }[] };
  const problems: string[] = [];
  const listed = new Set<string>();
  for (const f of inner.files ?? []) {
    if (!SAFE_PATH.test(f.path) || f.path.includes('..')) { problems.push(`unsafe path in manifest: ${f.path.slice(0, 60)}`); continue; }
    listed.add(f.path);
    const b = files.get(f.path);
    if (!b) problems.push(`missing file ${f.path}`);
    else if (sha(b) !== f.sha256 || b.length !== f.bytes) problems.push(`file ${f.path} was modified`);
  }
  for (const p of files.keys()) if (p !== 'manifest.json' && !listed.has(p)) problems.push(`unlisted file ${p}`);
  return { ok: !problems.length, problems, key_id: pk.data.key_id, key_fingerprint: fingerprintOf(pk.data.public_key), key_trusted: !!trusted, files_checked: listed.size, pack_id: inner.pack_id ?? null };
}

/** Same check on a bundle document or a directory path, for the CLI and for auditors. */
export function readPackSource(path: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  if (statSync(path).isDirectory()) {
    const root = resolve(path);
    const walk = (d: string) => { for (const n of readdirSync(d)) { const f = join(d, n); if (statSync(f).isDirectory()) walk(f); else out.set(f.slice(root.length + 1).split(sep).join('/'), readFileSync(f)); } };
    walk(root);
  } else {
    const b = JSON.parse(readFileSync(path, 'utf8'));
    if (b?.format !== 'cortextrace-evidence-bundle/1' || !Array.isArray(b.files)) throw new Error('not an evidence bundle');
    for (const f of b.files) out.set(String(f.path), Buffer.from(String(f.content_b64), 'base64'));
  }
  return out;
}
