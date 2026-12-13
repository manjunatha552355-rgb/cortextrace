// Evidence checks behind compliance mappings (item 29). Each check reads existing records for a period and answers
// met / partial / gap with a plain explanation. Checks return metadata only: never prompts, commands, file contents
// or secret values (record rows are built from allow-listed columns and pass through the redactor as a second line).
import type { Engine } from '../core/engine.ts';
import type { EvidenceId } from './frameworks.ts';

export type Status = 'met' | 'partial' | 'gap';
type Row = Record<string, string | number | null>;

export interface EvidenceResult {
  status: Status;
  /** one line a person can read in the control table */
  detail: string;
  metrics: Record<string, string | number | boolean | null>;
  /** period part with no evidence, set when the feature was off or silent (spec edge case) */
  gap_from?: number;
  gap_to?: number;
  /** record sets that back the result; written to the pack only when raw data is included */
  records: Record<string, Row[]>;
}
export interface EvidenceCtx { engine: Engine; from: number; to: number; min?: number; pseudo: (id: string | null) => string | null }

const DAY = 86400_000;
const RECORD_CAP = 5000;
const SEV = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
type Db = Engine['store']['db'];
const all = (db: Db, sql: string, ...p: (string | number)[]) => db.prepare(sql).all(...p) as Row[];
const one = (db: Db, sql: string, ...p: (string | number)[]) => (db.prepare(sql).get(...p) as Row | undefined) ?? {};
const num = (v: unknown) => Number(v ?? 0);
const hasTable = (db: Db, name: string) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
const iso = (ms: number) => new Date(ms).toISOString().slice(0, 10);
const res = (status: Status, detail: string, metrics: EvidenceResult['metrics'] = {}, records: EvidenceResult['records'] = {}, extra: Partial<EvidenceResult> = {}): EvidenceResult => ({ status, detail, metrics, records, ...extra });

/** First and last day without any event inside [from, to], as a gap range (days are UTC). */
function silentRange(db: Db, from: number, to: number, table = 'events', col = 'ts'): { days: number; silent: number; first?: number; last?: number } {
  const have = new Set((all(db, `SELECT DISTINCT CAST(${col}/${DAY} AS INTEGER) d FROM ${table} WHERE ${col} BETWEEN ? AND ?`, from, to)).map((r) => num(r.d)));
  const d0 = Math.floor(from / DAY), d1 = Math.floor(to / DAY);
  let silent = 0, first: number | undefined, last: number | undefined;
  for (let d = d0; d <= d1; d++) if (!have.has(d)) { silent++; first ??= d * DAY; last = (d + 1) * DAY - 1; }
  return { days: d1 - d0 + 1, silent, first: first == null ? undefined : Math.max(first, from), last: last == null ? undefined : Math.min(last, to) };
}

const notEnabled = (why: string, from: number, to: number) => res('gap', why, {}, {}, { gap_from: from, gap_to: to });

type Check = (c: EvidenceCtx) => Promise<EvidenceResult> | EvidenceResult;
export const CHECKS: Record<EvidenceId, Check> = {
  'monitoring.coverage': ({ engine, from, to }) => {
    const m = engine.cfg().monitoring;
    const on = (['process', 'network', 'filesystem', 'otlp'] as const).filter((k) => m[k].enabled);
    const cov = silentRange(engine.store.db, from, to);
    const metrics = { paused: m.paused, collectors_on: on.join(',') || 'none', days_in_period: cov.days, days_without_events: cov.silent };
    if (m.paused || !on.length) return notEnabled('Monitoring is paused or every collector is off.', from, to);
    const gap = cov.first != null ? { gap_from: cov.first, gap_to: cov.last } : {};
    if (cov.silent === cov.days) return res('gap', 'No events were recorded in the period.', metrics, {}, { gap_from: from, gap_to: to });
    if (on.length < 4 || cov.silent > cov.days * 0.1) return res('partial', `${on.length} of 4 collectors on; ${cov.silent} of ${cov.days} days without events.`, metrics, {}, gap);
    return res('met', `All collectors on; events recorded on ${cov.days - cov.silent} of ${cov.days} days.`, metrics);
  },

  'detection.rules': ({ engine, from, to }) => {
    const disabled = engine.cfg().detection.disabled_rules.length;
    const rows = all(engine.store.db, 'SELECT rule_id, rule_name, dimension, MAX(severity) severity, COUNT(*) n FROM detections WHERE ts BETWEEN ? AND ? GROUP BY rule_id ORDER BY n DESC LIMIT ?', from, to, RECORD_CAP);
    const total = rows.reduce((a, r) => a + num(r.n), 0);
    const metrics = { rules_disabled: disabled, detections: total, distinct_rules_fired: rows.length };
    if (engine.cfg().monitoring.paused) return notEnabled('Monitoring is paused, so detection is not running.', from, to);
    return disabled ? res('partial', `${disabled} built-in rule(s) are disabled.`, metrics, { detections_by_rule: rows }) : res('met', 'All built-in detection rules are enabled.', metrics, { detections_by_rule: rows });
  },

  'alerts.handling': ({ engine, from, to }) => {
    const rows = all(engine.store.db, 'SELECT alert_id, first_ts, last_ts, count, rule_id, severity, agent_type, status, acked_at FROM alerts WHERE last_ts BETWEEN ? AND ? ORDER BY first_ts DESC LIMIT ?', from, to, RECORD_CAP)
      .map((r): Row => ({ ...r, severity: SEV[num(r.severity)] ?? String(r.severity) }));
    const open = rows.filter((r) => r.status === 'open').length;
    const times = rows.filter((r) => r.acked_at != null).map((r) => num(r.acked_at) - num(r.first_ts)).sort((a, b) => a - b);
    const median = times.length ? times[Math.floor(times.length / 2)]! : null;
    const metrics = { alerts: rows.length, open, handled: rows.length - open, median_time_to_acknowledge_s: median == null ? null : Math.round(median / 1000) };
    if (engine.cfg().monitoring.paused && !rows.length) return notEnabled('Monitoring is paused, so no alerts can be raised.', from, to);
    if (!rows.length) return res('met', 'No alerts in the period; alerting is active.', metrics, { alerts: rows });
    return open === 0 ? res('met', `${rows.length} alert(s), all acknowledged or suppressed.`, metrics, { alerts: rows })
      : res(open === rows.length ? 'gap' : 'partial', `${open} of ${rows.length} alert(s) are still open.`, metrics, { alerts: rows });
  },

  'incidents.records': ({ engine, from, to }) => {
    const n = num(one(engine.store.db, 'SELECT COUNT(*) n FROM alerts WHERE last_ts BETWEEN ? AND ?', from, to).n);
    const ev = num(one(engine.store.db, 'SELECT COUNT(*) n FROM events WHERE ts BETWEEN ? AND ?', from, to).n);
    const metrics = { incident_records: n, events: ev };
    if (!ev) return notEnabled('No events recorded in the period, so incident records cannot exist.', from, to);
    return res('met', `${n} incident record(s) with timestamps, severity and status are retained.`, metrics);
  },

  'audit.integrity': async ({ engine, from, to }) => {
    const v = await engine.verifyAudit();
    const inPeriod = num(one(engine.store.db, 'SELECT COUNT(*) n FROM audit_log WHERE ts BETWEEN ? AND ?', from, to).n);
    const metrics = { chain_ok: v.ok, entries_checked: v.checked, entries_in_period: inPeriod, head_seq: v.head_seq, remote_anchored: !!v.remote && v.remote.checked > 0 };
    if (!v.ok) return res('gap', `Audit log verification FAILED: ${v.problems[0]?.message ?? 'unknown problem'}`, metrics);
    const anchored = (v.remote && v.remote.checked > 0) || engine.audit.anchors(0).length > 0;
    return anchored ? res('met', `Audit chain verified (${v.checked} entries) and anchored outside the table${v.remote?.checked ? ' and at a remote receiver' : ''}.`, metrics)
      : res('partial', `Audit chain verified (${v.checked} entries) but no anchor exists yet, so truncation is not independently detectable.`, metrics);
  },

  'sessions.logs': ({ engine, from, to }) => {
    const cov = silentRange(engine.store.db, from, to, 'sessions', 'started_at');
    const n = num(one(engine.store.db, 'SELECT COUNT(*) n FROM sessions WHERE started_at BETWEEN ? AND ?', from, to).n);
    const rows = all(engine.store.db, 'SELECT session_id, agent_type, started_at, last_activity, ended_at, event_count, risk_score FROM sessions WHERE started_at BETWEEN ? AND ? ORDER BY started_at DESC LIMIT ?', from, to, RECORD_CAP);
    const metrics = { sessions: n, days_in_period: cov.days, days_without_sessions: cov.silent };
    if (!n) return notEnabled('No agent sessions were recorded in the period.', from, to);
    return res('met', `${n} session log(s) over ${cov.days - cov.silent} active day(s).`, metrics, { sessions: rows });
  },

  'inventory.agents': ({ engine }) => {
    const rows = all(engine.store.db, 'SELECT agent_id, agent_type, display_name, version, runtime, first_seen, last_seen, trust, installed FROM agents ORDER BY last_seen DESC LIMIT ?', RECORD_CAP);
    const unknown = rows.filter((r) => r.trust === 'unknown').length;
    const metrics = { agents: rows.length, trust_unknown: unknown };
    if (!rows.length) return res('gap', 'No agents are inventoried yet.', metrics);
    return unknown ? res('partial', `${rows.length} agent(s) inventoried; ${unknown} not yet classified as trusted or untrusted.`, metrics, { agents: rows }) : res('met', `${rows.length} agent(s) inventoried and classified.`, metrics, { agents: rows });
  },

  'risk.scores': ({ engine, from, to }) => {
    const r = one(engine.store.db, 'SELECT COUNT(*) n, MAX(risk_score) mx FROM sessions WHERE started_at BETWEEN ? AND ?', from, to);
    const metrics = { scored_sessions: num(r.n), max_session_risk: Math.round(num(r.mx)) };
    return num(r.n) ? res('met', `${num(r.n)} session(s) risk-scored.`, metrics) : notEnabled('No scored sessions in the period.', from, to);
  },

  'gate.enforcement': ({ engine, from, to }) => {
    const c = engine.cfg();
    const rows = all(engine.store.db, 'SELECT decision, mode, COUNT(*) n FROM gate_decisions WHERE ts BETWEEN ? AND ? GROUP BY decision, mode', from, to);
    const metrics = { gate_enabled: c.features.gate, gate_mode: c.gate.mode, decisions: rows.reduce((a, r) => a + num(r.n), 0) };
    if (!c.features.gate) return notEnabled('The policy gate is turned off.', from, to);
    if (c.gate.mode === 'observe') return res('partial', 'The gate runs in observe mode: actions are decided and logged but never held or blocked.', metrics, { gate_decisions_by_mode: rows });
    return res('met', `The gate is in ${c.gate.mode} mode.`, metrics, { gate_decisions_by_mode: rows });
  },

  'gate.policies': ({ engine }) => {
    const list = engine.policies.list().filter((p) => !p.deleted);
    const enforced = list.filter((p) => p.mode === 'enforce').length;
    const rows = list.map((p) => ({ policy_id: p.policy_id, name: p.name, version: p.version, mode: p.mode, decision: p.decision, updated_at: p.updated_at, integrity_ok: p.integrity_ok ? 1 : 0 }));
    const metrics = { policies: list.length, enforced, dry_run: list.filter((p) => p.mode === 'dry_run').length };
    if (!list.length) return res('gap', 'No gate policies are defined.', metrics, { policies: rows });
    return enforced ? res('met', `${enforced} of ${list.length} gate policy(ies) enforced.`, metrics, { policies: rows }) : res('partial', 'Gate policies exist but none is enforced yet (dry-run only).', metrics, { policies: rows });
  },

  'policies.signed': ({ engine }) => {
    const c = engine.cfg();
    const v = one(engine.store.db, 'SELECT COUNT(*) n, SUM(v.signature IS NOT NULL) s FROM gate_policies h JOIN gate_policy_versions v ON v.policy_id = h.policy_id AND v.version = h.current_version WHERE h.deleted = 0');
    const verified = engine.policies.integrityProblems.length === 0;
    const metrics = { versions: num(v.n), signed_versions: num(v.s), integrity_checked: true, integrity_ok: verified, require_signature: c.policy.require_signature };
    if (!verified) return res('gap', 'A stored policy version failed its SHA-256 integrity check.', metrics);
    if (!num(v.n)) return res('gap', 'No policy versions exist.', metrics);
    return c.policy.require_signature && num(v.s) === num(v.n) ? res('met', 'Every policy version is signed and verified.', metrics)
      : res('partial', 'Every policy version is versioned with a SHA-256 integrity check and attributed in the audit log; cryptographic policy signatures are not required.', metrics);
  },

  'approvals.records': ({ engine, from, to, pseudo }) => {
    const c = engine.cfg();
    const rows = all(engine.store.db, 'SELECT approval_id, created_at, decided_at, status, kind, severity, agent_type, requester, approver, channel, verdict FROM approvals WHERE created_at BETWEEN ? AND ? ORDER BY created_at DESC LIMIT ?', from, to, RECORD_CAP)
      .map((r): Row => ({ ...r, requester: pseudo(r.requester as string | null), approver: pseudo(r.approver as string | null) }));
    const decided = rows.filter((r) => r.verdict != null).length;
    const metrics = { approvals: rows.length, decided, reasons_required: c.approvals.require_reason, self_approval: c.approvals.self_approval };
    if (!c.features.gate || c.gate.mode === 'observe') return notEnabled('Human approval of agent actions is not active (gate off or in observe mode).', from, to);
    return decided ? res('met', `${decided} approval decision(s) recorded with approver and verdict.`, metrics, { approvals: rows })
      : res('partial', 'Human oversight is active but no approval was requested in the period.', metrics, { approvals: rows });
  },

  'egress.control': ({ engine, from, to }) => {
    const c = engine.cfg();
    const rules = num(one(engine.store.db, 'SELECT COUNT(*) n FROM egress_rules').n);
    const metrics = { egress_enabled: c.features.egress, egress_mode: c.egress.mode, rules, block_doh: c.egress.block_doh };
    if (!c.features.egress) return notEnabled('The egress proxy is turned off.', from, to);
    return c.egress.mode === 'enforce' ? res('met', `Egress allowlists are enforced (${rules} rule(s)).`, metrics) : res('partial', 'Egress runs in learn mode: destinations are recorded but not blocked.', metrics);
  },

  'privacy.redaction': ({ engine }) => {
    const p = engine.cfg().privacy;
    const metrics = { prompts: p.prompts, tool_output: p.tool_output, custom_patterns: p.custom_patterns.length };
    if (p.prompts === 'full') return res('gap', 'Full prompt text is stored, so data minimisation cannot be shown (secrets are still redacted by the built-in patterns).', metrics);
    return p.prompts === 'redacted' ? res('partial', 'Redacted prompt text is stored; content is kept, secrets are masked.', metrics) : res('met', 'Prompts are stored as metadata only; secrets are redacted before storage.', metrics);
  },

  'retention.policy': ({ engine, min }) => {
    const r = engine.cfg().retention;
    const metrics = { retention_days: r.days, max_events: r.max_events, required_days: min ?? null };
    if (min != null && r.days < min) return res(r.days < min / 2 ? 'gap' : 'partial', `Records are kept ${r.days} days; this control expects at least ${min}.`, metrics);
    return res('met', `Records are kept ${r.days} days (maximum ${r.max_events} events).`, metrics);
  },

  'access.roles': ({ engine, from, to }) => {
    const db = engine.store.db;
    if (!hasTable(db, 'fleet_role_bindings')) return notEnabled('Role bindings and single sign-on need managed mode (fleet console); this device runs in personal mode.', from, to);
    const n = num(one(db, 'SELECT COUNT(*) n FROM fleet_role_bindings').n);
    return n ? res('met', `${n} role binding(s) recorded.`, { role_bindings: n }) : notEnabled('Managed mode is present but no role bindings exist.', from, to);
  },

  'consent.records': ({ engine, from, to, pseudo }) => {
    const db = engine.store.db;
    if (!hasTable(db, 'consent_records')) return notEnabled('Consent notices and records (item 76) are not enabled on this device.', from, to);
    const rows = all(db, 'SELECT * FROM consent_records WHERE created_at BETWEEN ? AND ? LIMIT ?', from, to, RECORD_CAP).map((r): Row => ({ ...r, user_id: pseudo((r.user_id as string | null) ?? null) }));
    return rows.length ? res('met', `${rows.length} consent record(s) in the period.`, { consent_records: rows.length }, { consent_records: rows }) : notEnabled('The consent feature is on but no consent record exists in the period.', from, to);
  },

  'breach.logs': ({ engine, from, to }) => {
    if (engine.cfg().monitoring.paused) return notEnabled('Monitoring is paused, so breach-related events are not being recorded.', from, to);
    const db = engine.store.db;
    const crit = all(db, 'SELECT alert_id, first_ts, rule_id, severity, agent_type, status FROM alerts WHERE severity >= 3 AND last_ts BETWEEN ? AND ? LIMIT ?', from, to, RECORD_CAP)
      .map((r): Row => ({ ...r, severity: SEV[num(r.severity)] ?? String(r.severity) }));
    const audit = num(one(db, "SELECT COUNT(*) n FROM audit_log WHERE category IN ('data_lifecycle','protection') AND ts BETWEEN ? AND ?", from, to).n);
    const metrics = { high_or_critical_alerts: crit.length, protection_and_data_lifecycle_audit_entries: audit };
    if (!engine.cfg().alerts.desktop_notifications && !engine.cfg().alerts.webhook_url) return res('partial', 'High-severity events are logged but no notification channel is on.', metrics, { high_severity_alerts: crit });
    return res('met', 'High-severity events are logged, alerted and audited.', metrics, { high_severity_alerts: crit });
  },
};

export const RECORD_ROW_CAP = RECORD_CAP;
export { iso };
