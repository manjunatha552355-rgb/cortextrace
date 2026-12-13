// Item 23: OCSF 1.3 mapping and validation.
//
// The class per event type is the frozen table OCSF_CLASS_FOR_EVENT (C-22). The validator below is reproduced from the
// OCSF 1.3.0 schema (schema.ocsf.io/1.3.0) for exactly the classes and objects this mapper emits: it checks required
// attributes, attribute types, enum values, type_uid = class_uid * 100 + activity_id, the category of each class, and
// refuses any attribute that is not part of the class or object (so the mapper cannot invent fields). Attributes the
// mapper never sets are left out of the tables on purpose. tests/wse-ocsf-siem.test.ts checks these tables and every mapped
// record against the published schema (tests/fixtures/ocsf-1.3.0.json, compiled by scripts/gen-ocsf-fixture.mjs).
// Cortextrace-only fields go in `unmapped` with the `cortextrace.` prefix.
import { OCSF_CLASSES, OCSF_CLASS_FOR_EVENT, OCSF_SEVERITY, OCSF_VERSION, ocsfRecordSchema, type OcsfMapper, type OcsfRecord } from '../contracts/connectors.ts';
import type { AgentEvent } from '../core/schema.ts';
import { redactValue } from '../core/redact.ts';
import { VERSION } from '../core/engine.ts';

type AttrType = 'string' | 'integer' | 'long' | 'boolean' | 'json' | 'string[]' | { object: string } | { array: string };
interface Attr { type: AttrType; required?: boolean; enum?: readonly number[] }
type Attrs = Record<string, Attr>;

const S: Attr = { type: 'string' }, I: Attr = { type: 'integer' }, L: Attr = { type: 'long' };
const obj = (name: string, required = false): Attr => ({ type: { object: name }, required });
const req = (a: Attr): Attr => ({ ...a, required: true });

/** OCSF 1.3 objects (subset of attributes this mapper uses). */
export const OCSF_OBJECTS: Record<string, Attrs> = {
  metadata: { version: req(S), product: obj('product', true), uid: S, correlation_uid: S, log_name: S, logged_time: L, profiles: { type: 'string[]' } },
  product: { name: S, vendor_name: req(S), version: S },
  user: { name: S, uid: S, email_addr: S, domain: S },
  session: { uid: S },
  process: { pid: I, name: S, cmd_line: S, uid: S, parent_process: obj('process'), user: obj('user') },
  actor: { user: obj('user'), process: obj('process'), app_name: S, session: obj('session') },
  // device.type_id: 0 Unknown, 1 Server, 2 Desktop, 3 Laptop, 4 Tablet, 5 Mobile, 6 Virtual, 7 IOT, 8 Browser, 9 Firewall, 10 Switch, 11 Hub, 12 Router, 13 IDS, 14 IPS, 15 Load Balancer, 99 Other
  device: { type_id: { type: 'integer', required: true, enum: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99] }, hostname: S, uid: S, name: S, ip: S },
  // file.type_id: 0 Unknown, 1 Regular File, 2 Folder, 3 Character Device, 4 Block Device, 5 Local Socket, 6 Named Pipe, 7 Symbolic Link, 99 Other
  file: { name: req(S), type_id: { type: 'integer', required: true, enum: [0, 1, 2, 3, 4, 5, 6, 7, 99] }, path: S, size: L },
  network_endpoint: { hostname: S, ip: S, port: I, uid: S, name: S },
  // connection_info.direction_id: 0 Unknown, 1 Inbound, 2 Outbound, 3 Lateral, 99 Other
  network_connection_info: { direction_id: { type: 'integer', required: true, enum: [0, 1, 2, 3, 99] }, protocol_name: S },
  service: { name: S, uid: S, version: S },
  api: { operation: req(S), service: obj('service'), version: S },
  url: { url_string: S, hostname: S, path: S, port: I, scheme: S },
  http_request: { url: obj('url'), http_method: S },
  http_response: { code: req(I), message: S },
  // analytic.type_id: 0 Unknown, 1 Rule, 2 Behavioral, 3 Statistical, 4 Learning, 5 Fingerprinting, 6 Tagging, 7 Keyword Match, 8 Regular Expressions, 9 Exact Data Match, 10 Partial Data Match, 11 Indexed Data Match, 99 Other
  analytic: { type_id: { type: 'integer', required: true, enum: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 99] }, uid: S, name: S },
  technique: { uid: S, name: S },
  attack: { technique: obj('technique'), version: S },
  finding_info: { uid: req(S), title: req(S), desc: S, types: { type: 'string[]' }, analytic: obj('analytic'), attacks: { type: { array: 'attack' } }, created_time: L },
  managed_entity: { name: S, uid: S, type: S, version: S, data: { type: 'json' } },
};

/** "At least one of" constraints of the same objects, and of the classes by uid. */
export const OCSF_AT_LEAST_ONE: Record<string, readonly string[]> = {
  product: ['name'], user: ['name', 'uid'], process: ['pid', 'uid'], actor: ['process', 'user', 'session', 'app_name'],
  device: ['ip', 'uid', 'name', 'hostname'], network_endpoint: ['ip', 'uid', 'name', 'hostname'], service: ['name', 'uid'], url: ['url_string', 'path'],
  analytic: ['name', 'uid'], technique: ['name', 'uid'], attack: ['technique'], managed_entity: ['name', 'uid'],
  3002: ['service', 'dst_endpoint'],
};

/** Base event attributes (OCSF 1.3 base_event), the subset used. */
const BASE: Attrs = {
  activity_id: req(I), activity_name: S, category_uid: req(I), category_name: S, class_uid: req(I), class_name: S,
  type_uid: req(L), type_name: S, time: req(L), severity_id: { type: 'integer', required: true, enum: [0, 1, 2, 3, 4, 5, 6, 99] }, severity: S,
  // base status_id: 0 Unknown, 1 Success, 2 Failure, 99 Other (Detection Finding overrides status with its own enum; the mapper does not set it there)
  status_id: { type: 'integer', enum: [0, 1, 2, 99] }, status: S, status_detail: S, message: S, metadata: obj('metadata', true), unmapped: { type: 'json' },
};

interface ClassDef { name: string; category_uid: number; category_name: string; activities: Record<number, string>; attrs: Attrs }
const CRUD = { 0: 'Unknown', 1: 'Create', 2: 'Read', 3: 'Update', 4: 'Delete', 99: 'Other' };

/** OCSF 1.3 classes Cortextrace emits (OCSF_CLASSES). DNS Activity (4003) is in the frozen class list but no event maps to it. */
export const OCSF_CLASS_DEFS: Record<number, ClassDef> = {
  1001: { name: 'File System Activity', category_uid: 1, category_name: 'System Activity',
    activities: { 0: 'Unknown', 1: 'Create', 2: 'Read', 3: 'Update', 4: 'Delete', 5: 'Rename', 6: 'Set Attributes', 7: 'Set Security', 8: 'Get Attributes', 9: 'Get Security', 10: 'Encrypt', 11: 'Decrypt', 12: 'Mount', 13: 'Unmount', 14: 'Open', 99: 'Other' },
    attrs: { actor: obj('actor', true), device: obj('device', true), file: obj('file', true) } },
  1007: { name: 'Process Activity', category_uid: 1, category_name: 'System Activity',
    activities: { 0: 'Unknown', 1: 'Launch', 2: 'Terminate', 3: 'Open', 4: 'Inject', 5: 'Set User ID', 99: 'Other' },
    attrs: { actor: obj('actor', true), device: obj('device', true), process: obj('process', true), exit_code: I } },
  2004: { name: 'Detection Finding', category_uid: 2, category_name: 'Findings',
    activities: { 0: 'Unknown', 1: 'Create', 2: 'Update', 3: 'Close', 99: 'Other' },
    attrs: { finding_info: obj('finding_info', true), device: obj('device') } },
  3001: { name: 'Account Change', category_uid: 3, category_name: 'Identity & Access Management',
    activities: { 0: 'Unknown', 1: 'Create', 2: 'Enable', 3: 'Password Change', 4: 'Password Reset', 5: 'Disable', 6: 'Delete', 7: 'Attach Policy', 8: 'Detach Policy', 9: 'Lock', 10: 'MFA Factor Enable', 11: 'MFA Factor Disable', 99: 'Other' },
    attrs: { user: obj('user', true), actor: obj('actor') } },
  3002: { name: 'Authentication', category_uid: 3, category_name: 'Identity & Access Management',
    activities: { 0: 'Unknown', 1: 'Logon', 2: 'Logoff', 3: 'Authentication Ticket', 4: 'Service Ticket Request', 5: 'Service Ticket Renew', 6: 'Preauth', 99: 'Other' },
    attrs: { user: obj('user', true), actor: obj('actor'), src_endpoint: obj('network_endpoint'), dst_endpoint: obj('network_endpoint'), service: obj('service'), is_mfa: { type: 'boolean' } } },
  3004: { name: 'Entity Management', category_uid: 3, category_name: 'Identity & Access Management',
    activities: { 0: 'Unknown', 1: 'Create', 2: 'Read', 3: 'Update', 4: 'Delete', 5: 'Move', 6: 'Enroll', 7: 'Unenroll', 8: 'Enable', 9: 'Disable', 10: 'Activate', 11: 'Deactivate', 12: 'Suspend', 13: 'Resume', 99: 'Other' },
    attrs: { entity: obj('managed_entity', true), actor: obj('actor'), comment: S } },
  4001: { name: 'Network Activity', category_uid: 4, category_name: 'Network Activity',
    activities: { 0: 'Unknown', 1: 'Open', 2: 'Close', 3: 'Reset', 4: 'Fail', 5: 'Refuse', 6: 'Traffic', 7: 'Listen', 99: 'Other' },
    // device and actor come from the host profile (metadata.profiles: ['host'])
    attrs: { dst_endpoint: obj('network_endpoint', true), src_endpoint: obj('network_endpoint'), connection_info: obj('network_connection_info'), device: obj('device'), actor: obj('actor') } },
  4002: { name: 'HTTP Activity', category_uid: 4, category_name: 'Network Activity',
    activities: { 0: 'Unknown', 1: 'Connect', 2: 'Delete', 3: 'Get', 4: 'Head', 5: 'Options', 6: 'Post', 7: 'Put', 8: 'Trace', 99: 'Other' },
    attrs: { http_request: obj('http_request', true), http_response: obj('http_response', true), dst_endpoint: obj('network_endpoint', true), src_endpoint: obj('network_endpoint'), device: obj('device'), actor: obj('actor') } },
  4003: { name: 'DNS Activity', category_uid: 4, category_name: 'Network Activity',
    activities: { 0: 'Unknown', 1: 'Query', 2: 'Response', 6: 'Traffic', 99: 'Other' },
    attrs: { src_endpoint: obj('network_endpoint'), dst_endpoint: obj('network_endpoint') } },
  6003: { name: 'API Activity', category_uid: 6, category_name: 'Application Activity',
    activities: CRUD, attrs: { actor: obj('actor', true), api: obj('api', true), src_endpoint: obj('network_endpoint', true), http_request: obj('http_request') } },
};

// ---------- validator ----------
function checkType(v: unknown, t: AttrType, path: string, out: string[]) {
  if (typeof t === 'object') {
    if ('object' in t) { checkObject(v, t.object, path, out); return; }
    if (!Array.isArray(v)) { out.push(`${path}: expected array of ${t.array}`); return; }
    v.forEach((x, i) => checkObject(x, t.array, `${path}[${i}]`, out));
    return;
  }
  const ok = t === 'string' ? typeof v === 'string'
    : t === 'integer' ? Number.isInteger(v) && Math.abs(v as number) <= 2 ** 31
    : t === 'long' ? Number.isSafeInteger(v)
    : t === 'boolean' ? typeof v === 'boolean'
    : t === 'string[]' ? Array.isArray(v) && v.every((x) => typeof x === 'string')
    : v !== undefined; // json
  if (!ok) out.push(`${path}: expected ${t}`);
}

function checkAttrs(v: Record<string, unknown>, attrs: Attrs, path: string, out: string[]) {
  for (const [k, a] of Object.entries(attrs)) {
    if (v[k] === undefined || v[k] === null) { if (a.required) out.push(`${path}${k}: required`); continue; }
    checkType(v[k], a.type, `${path}${k}`, out);
    if (a.enum && !a.enum.includes(v[k] as number)) out.push(`${path}${k}: ${v[k]} is not in the OCSF enum`);
  }
  for (const k of Object.keys(v)) if (!(k in attrs)) out.push(`${path}${k}: not an OCSF 1.3 attribute here`);
}

function checkAtLeastOne(v: Record<string, unknown>, of: string | number, path: string, out: string[]) {
  const any = OCSF_AT_LEAST_ONE[of];
  if (any && !any.some((k) => v[k] !== undefined && v[k] !== null)) out.push(`${path || 'record'}: needs at least one of ${any.join(', ')}`);
}

function checkObject(v: unknown, object: string, path: string, out: string[]) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) { out.push(`${path}: expected object`); return; }
  checkAttrs(v as Record<string, unknown>, OCSF_OBJECTS[object]!, `${path}.`, out);
  checkAtLeastOne(v as Record<string, unknown>, object, path, out);
}

/** Validates one record against the OCSF 1.3 definitions above and the frozen base contract. Returns problems (empty = valid). */
export function validateOcsf(r: unknown): string[] {
  const out: string[] = [];
  const base = ocsfRecordSchema.safeParse(r);
  if (!base.success) out.push(...base.error.issues.map((i) => `contract: ${i.path.join('.')}: ${i.message}`));
  if (!r || typeof r !== 'object') return out.length ? out : ['not an object'];
  const rec = r as Record<string, any>;
  const cls = OCSF_CLASS_DEFS[rec.class_uid];
  if (!cls) return [...out, `class_uid ${rec.class_uid} is not a class Cortextrace emits`];
  checkAttrs(rec, { ...BASE, ...cls.attrs }, '', out);
  checkAtLeastOne(rec, rec.class_uid, '', out);
  if (rec.category_uid !== cls.category_uid) out.push(`category_uid ${rec.category_uid} does not match ${cls.name} (${cls.category_uid})`);
  if (!(rec.activity_id in cls.activities)) out.push(`activity_id ${rec.activity_id} is not defined for ${cls.name}`);
  if (rec.type_uid !== rec.class_uid * 100 + rec.activity_id) out.push(`type_uid must be class_uid * 100 + activity_id`);
  if (rec.unmapped) for (const k of Object.keys(rec.unmapped)) if (!k.startsWith('cortextrace.')) out.push(`unmapped.${k}: must start with cortextrace.`);
  if ((rec.device || rec.actor) && rec.category_uid === 4 && !rec.metadata?.profiles?.includes('host')) out.push('device/actor on a network class need metadata.profiles ["host"]');
  return out;
}

// ---------- mapper ----------
const ACTIVITY: Partial<Record<AgentEvent['event_type'], number>> = {
  agent_started: 1, agent_stopped: 2, command_execution: 1, process_started: 1, process_exited: 2, package_installed: 1, sensor_event: 99,
  file_created: 1, file_read: 2, file_modified: 3, file_deleted: 4, directory_access: 2, rollback_performed: 3, removable_media: 99,
  session_started: 1, session_completed: 4, approval_requested: 1, approval_granted: 3, approval_denied: 3, secret_requested: 2, secret_issued: 1, secret_revoked: 4,
  gate_decision: 1, security_detection: 1, policy_violation: 1, canary_triggered: 1, integrity_failed: 1,
  network_connection_metadata: 1, egress_blocked: 5, authentication_event: 1,
  mcp_server_discovered: 1, mcp_manifest_changed: 3, consent_given: 1, consent_withdrawn: 9, protection_disabled: 9, device_action: 99,
};
// PATCH has no id in 1.3: it goes out as Other (99) with http_request.http_method set
const HTTP_METHODS: Record<string, number> = { CONNECT: 1, DELETE: 2, GET: 3, HEAD: 4, OPTIONS: 5, POST: 6, PUT: 7, TRACE: 8 };

const str = (v: unknown, max = 4096) => (typeof v === 'string' && v ? v.slice(0, max) : undefined);
const num = (v: unknown) => (typeof v === 'number' && Number.isInteger(v) ? v : undefined);
const clean = <T extends Record<string, unknown>>(o: T): T => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null)) as T;
const baseName = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p;
const hostOf = (u: string) => { try { return new URL(u).hostname; } catch { return undefined; } };

export const ocsfMapper: OcsfMapper = { toOcsf };

/** Maps a stored (already redacted) v2 event to OCSF 1.3. The payload is redacted again before it leaves (defence in depth). */
export function toOcsf(e: AgentEvent): OcsfRecord {
  const className = OCSF_CLASS_FOR_EVENT[e.event_type];
  const class_uid = OCSF_CLASSES[className];
  const def = OCSF_CLASS_DEFS[class_uid]!;
  const p = redactValue(e.payload, new Set()) as Record<string, any>;
  let activity_id = ACTIVITY[e.event_type] ?? 99;
  const device = clean({ type_id: 0, uid: e.device_id ?? e.host_id });
  const actor = clean({
    app_name: e.agent_type, session: e.session_id ? { uid: e.session_id } : undefined, user: e.user_id ? { uid: e.user_id } : undefined,
    process: e.process_id != null ? clean({ pid: num(e.process_id), name: e.agent_type }) : undefined,
  });
  const rec: Record<string, any> = {};
  let profiles: string[] | undefined;
  switch (class_uid) {
    case 1001: {
      const path = str(p.path) ?? '';
      rec.actor = actor; rec.device = device;
      rec.file = clean({ name: baseName(path) || '(unknown)', path: path || undefined, type_id: e.event_type === 'directory_access' ? 2 : 1, size: num(p.size) });
      break;
    }
    case 1007: {
      rec.actor = actor; rec.device = device;
      const pid = num(e.process_id ?? p.pid);
      // OCSF needs a pid or a uid; a hook-reported command has no pid, so its event id identifies the process
      rec.process = clean({ pid, uid: pid === undefined ? e.event_id : undefined, name: str(p.name ?? p.executable, 255) ?? e.agent_type, cmd_line: str(p.command ?? p.cmd) });
      if (num(p.exit_code) !== undefined) rec.exit_code = p.exit_code;
      break;
    }
    case 2004: {
      rec.device = device;
      const ruleId = str(p.rule_id, 128) ?? e.event_type;
      rec.finding_info = clean({
        uid: str(p.detection_id, 128) ?? e.event_id, title: str(p.rule_name, 500) ?? ruleId, desc: str(p.reason, 2000), created_time: e.timestamp,
        types: [str(p.detection_type, 64) ?? (e.event_type === 'policy_violation' ? 'policy_violation' : 'rule')],
        analytic: { type_id: p.detection_type === 'anomaly' ? 3 : p.detection_type && p.detection_type !== 'rule' ? 2 : 1, uid: ruleId, name: str(p.rule_name, 500) ?? ruleId },
        attacks: e.attack.filter((t) => t.startsWith('T')).map((t) => ({ technique: { uid: t }, version: 'v16' })),
      });
      if (!rec.finding_info.attacks.length) delete rec.finding_info.attacks;
      break;
    }
    case 3002: {
      rec.user = clean({ uid: e.user_id ?? undefined, name: str(p.user, 200) ?? e.user_id ?? 'unknown' });
      rec.actor = actor;
      rec.service = { name: str(p.provider, 200) ?? 'unknown' };
      break;
    }
    case 3004: {
      rec.actor = actor;
      const name = str(p.name ?? p.server_id ?? p.consent_id ?? p.action, 200) ?? e.event_type;
      rec.entity = clean({ name, uid: str(p.server_id ?? p.consent_id ?? p.command_id, 200), type: e.event_type.replace(/_(given|withdrawn|discovered|changed|disabled|action)$/, '') });
      break;
    }
    case 4001: {
      rec.dst_endpoint = clean({ hostname: str(p.host, 255), ip: str(p.remote_ip, 64), port: num(p.remote_port) });
      if (!Object.keys(rec.dst_endpoint).length) rec.dst_endpoint = { hostname: 'unknown' };
      rec.connection_info = { direction_id: p.direction === 'inbound' ? 1 : p.direction === 'outbound' || e.event_type === 'egress_blocked' ? 2 : 0 };
      rec.device = device; rec.actor = actor; profiles = ['host'];
      break;
    }
    case 4002: {
      const url = str(p.url) ?? (p.host ? `https://${p.host}` : undefined);
      const method = String(p.method ?? '').toUpperCase();
      activity_id = HTTP_METHODS[method] ?? 99;
      rec.dst_endpoint = { hostname: str(p.host, 255) ?? (url && hostOf(url)) ?? 'unknown' };
      // required by 1.3; 0 when the event only saw the request
      const code = num(p.status_code);
      rec.http_response = code === undefined ? { code: 0, message: 'response not recorded' } : { code };
      rec.http_request = clean({ url: url ? clean({ url_string: url, hostname: hostOf(url) }) : undefined, http_method: method || undefined });
      rec.device = device; rec.actor = actor; profiles = ['host'];
      break;
    }
    case 6003: {
      rec.actor = actor;
      rec.src_endpoint = { uid: e.device_id ?? e.host_id }; // API Activity has no device attribute in 1.3
      rec.api = clean({ operation: str(p.tool_name ?? p.mcp_tool ?? p.action_kind, 200) ?? e.event_type, service: { name: str(p.mcp_server, 200) ?? e.agent_type } });
      break;
    }
  }
  const status_id = e.decision === 'deny' ? 2 : e.decision === 'allow' ? 1 : undefined;
  const out = clean({
    class_uid, class_name: def.name, category_uid: def.category_uid, category_name: def.category_name, activity_id, activity_name: def.activities[activity_id] ?? 'Other',
    type_uid: class_uid * 100 + activity_id, time: e.timestamp, severity_id: OCSF_SEVERITY[e.severity], severity: e.severity === 'INFO' ? 'Informational' : e.severity[0] + e.severity.slice(1).toLowerCase(),
    status_id: class_uid === 2004 ? undefined : status_id, message: (e as AgentEvent & { summary?: string | null }).summary?.slice(0, 500) ?? undefined,
    metadata: clean({ version: OCSF_VERSION, uid: e.event_id, correlation_uid: e.correlation_id ?? e.session_id ?? undefined, product: { name: 'Cortextrace', vendor_name: 'Cortextrace', version: VERSION }, profiles }),
    ...rec,
    unmapped: clean({
      'cortextrace.event_type': e.event_type, 'cortextrace.event_version': e.event_version, 'cortextrace.agent_type': e.agent_type, 'cortextrace.agent_id': e.agent_id,
      'cortextrace.session_id': e.session_id, 'cortextrace.source': e.source, 'cortextrace.fidelity': e.fidelity, 'cortextrace.risk_score': e.risk_score,
      'cortextrace.decision': e.decision, 'cortextrace.classification': e.classification, 'cortextrace.tenant_id': e.tenant_id, 'cortextrace.device_id': e.device_id,
      'cortextrace.attack': e.attack.length ? e.attack : undefined, 'cortextrace.labels': e.security_labels.length ? e.security_labels : undefined,
      'cortextrace.workspace': e.workspace, 'cortextrace.payload': p,
    }),
  });
  return out as unknown as OcsfRecord;
}
