// Compliance control mappings (item 29). A mapping is DATA: it links controls of a framework to named evidence checks
// that CorteXtrace implements (src/compliance/evidence.ts). A mapping can never run code or query anything by itself,
// so community mappings (item 36) are safe to load once their signature has been verified.
// Informational only, not legal advice: every mapping must say so (`not_legal_advice: true`) and name its source text.
import { z } from 'zod';
import { parseAllDocuments } from 'yaml';

/** Evidence check ids the engine implements. A mapping naming anything else fails validation. */
export const EVIDENCE_IDS = [
  'monitoring.coverage', 'detection.rules', 'alerts.handling', 'incidents.records', 'audit.integrity', 'sessions.logs',
  'inventory.agents', 'risk.scores', 'gate.enforcement', 'gate.policies', 'policies.signed', 'approvals.records',
  'egress.control', 'privacy.redaction', 'retention.policy', 'access.roles', 'consent.records', 'breach.logs',
] as const;
export type EvidenceId = (typeof EVIDENCE_IDS)[number];

const check = z.strictObject({
  evidence: z.enum(EVIDENCE_IDS),
  /** optional numeric threshold, meaning depends on the check (documented in docs/COMPLIANCE.md) */
  min: z.number().min(0).max(100_000).optional(),
});

export const mappingSchema = z.strictObject({
  apiVersion: z.literal('cortextrace.io/v2'),
  kind: z.literal('ComplianceMapping'),
  framework: z.string().regex(/^[a-z0-9_]{2,32}$/),
  name: z.string().min(1).max(200),
  /** the version of the source text the controls were read from, so a reader knows what it was checked against */
  source_version: z.string().min(1).max(200),
  not_legal_advice: z.literal(true),
  notes: z.string().max(2000).default(''),
  controls: z.array(z.strictObject({
    id: z.string().min(1).max(40),
    title: z.string().min(1).max(200),
    description: z.string().max(1000).default(''),
    checks: z.array(check).min(1).max(10),
  })).min(1).max(500),
});
export type Mapping = z.infer<typeof mappingSchema>;

export const DISCLAIMER = 'Informational mapping of CorteXtrace evidence to framework controls. It is not legal advice and not an audit opinion; confirm applicability and sufficiency with your auditor or counsel.';

/** Parses and validates a mapping document (YAML or JSON). Used on install of community packs and for the built-ins. */
export function validateMappingText(text: string): { mapping: Mapping | null; errors: string[] } {
  if (text.length > 64 * 1024) return { mapping: null, errors: ['mapping larger than 64 KB'] };
  const docs = parseAllDocuments(text);
  if (docs.length !== 1) return { mapping: null, errors: ['expected exactly one YAML document'] };
  const d = docs[0]!;
  if (d.errors.length) return { mapping: null, errors: d.errors.map((e) => e.message) };
  let raw: unknown;
  try { raw = d.toJS({ maxAliasCount: 50 }); } catch (e) { return { mapping: null, errors: [(e as Error).message] }; }
  const m = mappingSchema.safeParse(raw);
  if (!m.success) return { mapping: null, errors: m.error.issues.slice(0, 8).map((i) => `${i.path.join('.')}: ${i.message}`) };
  const seen = new Set<string>();
  const errors: string[] = [];
  for (const c of m.data.controls) { if (seen.has(c.id)) errors.push(`duplicate control id ${c.id}`); seen.add(c.id); }
  return errors.length ? { mapping: null, errors } : { mapping: m.data, errors: [] };
}

const head = (framework: string, name: string, source: string, notes = '') => `apiVersion: cortextrace.io/v2
kind: ComplianceMapping
framework: ${framework}
name: ${JSON.stringify(name)}
source_version: ${JSON.stringify(source)}
not_legal_advice: true
notes: ${JSON.stringify(notes)}
controls:
`;
const ctl = (id: string, title: string, description: string, checks: string[]) =>
  `  - id: ${JSON.stringify(id)}\n    title: ${JSON.stringify(title)}\n    description: ${JSON.stringify(description)}\n    checks: [${checks.map((c) => `{ evidence: ${c.split(':')[0]}${c.includes(':') ? `, min: ${c.split(':')[1]}` : ''} }`).join(', ')}]\n`;

/** Built-in mappings, in the same text format a community mapping uses (they pass the same validator). */
export const BUILTIN_MAPPING_TEXT: string[] = [
  head('iso27001', 'ISO/IEC 27001:2022 Annex A (selected controls)', 'ISO/IEC 27001:2022 Annex A', 'Covers the controls where AI coding agent activity produces evidence. Not a certification.')
  + ctl('A.5.9', 'Inventory of information and other associated assets', 'AI agents in use are discovered and their trust level recorded.', ['inventory.agents'])
  + ctl('A.5.24', 'Information security incident management planning and preparation', 'Alerts are raised, tracked and handled.', ['alerts.handling', 'incidents.records'])
  + ctl('A.5.34', 'Privacy and protection of PII', 'Prompt and tool output content is redacted or not stored by default.', ['privacy.redaction'])
  + ctl('A.8.3', 'Information access restriction', 'Agent actions are gated by policy before they run.', ['gate.enforcement', 'gate.policies'])
  + ctl('A.8.5', 'Secure authentication', 'Role bindings and single sign-on for operators (managed mode).', ['access.roles'])
  + ctl('A.8.10', 'Information deletion', 'Retention is configured and applied.', ['retention.policy:90'])
  + ctl('A.8.15', 'Logging', 'Activity logs and a tamper-evident audit log are kept.', ['sessions.logs', 'audit.integrity'])
  + ctl('A.8.16', 'Monitoring activities', 'Monitoring covers agents; detections and alerts are handled.', ['monitoring.coverage', 'detection.rules', 'alerts.handling'])
  + ctl('A.8.20', 'Networks security', 'Agent network access is limited by an egress allowlist.', ['egress.control']),
  head('soc2', 'SOC 2 Trust Services Criteria (Security, selected)', 'AICPA TSC 2017 (2022 revised points of focus)', 'Common criteria CC3 to CC8 where agent activity produces evidence.')
  + ctl('CC3.2', 'Risk identification and analysis', 'Agent risk is scored and tracked.', ['risk.scores', 'inventory.agents'])
  + ctl('CC6.1', 'Logical access security', 'Access to agent actions is restricted by policy; role bindings and SSO for operators.', ['gate.policies', 'access.roles'])
  + ctl('CC6.6', 'Boundary protection', 'Outbound network access is restricted.', ['egress.control'])
  + ctl('CC7.1', 'Detection and monitoring of changes and new vulnerabilities', 'Continuous monitoring and detection rules.', ['monitoring.coverage', 'detection.rules'])
  + ctl('CC7.2', 'Monitoring for anomalies and security events', 'Security events are recorded, alerted and handled.', ['incidents.records', 'alerts.handling'])
  + ctl('CC7.3', 'Evaluation of security events', 'Alerts are triaged with recorded status.', ['alerts.handling'])
  + ctl('CC8.1', 'Change management', 'Policy changes are versioned, attributable and audited.', ['policies.signed', 'audit.integrity']),
  head('eu_ai_act', 'EU AI Act (Regulation (EU) 2024/1689): deployer record-keeping and oversight', 'Regulation (EU) 2024/1689, OJ L, 12.7.2024', 'Article 12 and 14 are provider duties for high-risk systems; Article 26 asks deployers to keep logs and assign oversight. Use as supporting evidence only.')
  + ctl('Art.12', 'Record-keeping', 'Automatic recording of events over the lifetime of the system.', ['sessions.logs', 'audit.integrity'])
  + ctl('Art.14', 'Human oversight', 'People can see, approve and stop agent actions.', ['approvals.records', 'gate.enforcement'])
  + ctl('Art.15', 'Accuracy, robustness and cybersecurity', 'Detection and containment of misuse and exfiltration.', ['detection.rules', 'egress.control'])
  + ctl('Art.26(5)', 'Deployer monitoring obligation', 'Operation is monitored on the basis of the instructions for use.', ['monitoring.coverage', 'incidents.records'])
  + ctl('Art.26(6)', 'Deployer log retention (at least six months)', 'Automatically generated logs are kept for an appropriate period of at least six months.', ['retention.policy:180']),
  head('nist_ai_rmf', 'NIST AI Risk Management Framework 1.0 (functions)', 'NIST AI 100-1 (January 2023)', 'Mapped at function level: Govern, Map, Measure, Manage.')
  + ctl('GOVERN', 'Govern: policies, accountability and culture', 'Policies exist, are versioned and changes are audited.', ['gate.policies', 'policies.signed', 'audit.integrity'])
  + ctl('MAP', 'Map: context and AI systems inventory', 'AI agents in use are inventoried.', ['inventory.agents'])
  + ctl('MEASURE', 'Measure: risk assessed and tracked', 'Risk scores and detections are produced and tracked.', ['risk.scores', 'detection.rules'])
  + ctl('MANAGE', 'Manage: risks prioritised and responded to', 'Alerts are handled and risky actions are held or blocked.', ['alerts.handling', 'gate.enforcement']),
  head('dpdp', 'India Digital Personal Data Protection Act, 2023', 'Digital Personal Data Protection Act, 2023 (Act 22 of 2023)', 'Evidence for notices, consent and withdrawal needs the consent features (item 76); until they are enabled those controls show as gaps.')
  + ctl('S.5', 'Notice to the Data Principal', 'Consent notices were shown before monitoring.', ['consent.records'])
  + ctl('S.6', 'Consent and withdrawal', 'Consent records exist and withdrawals are handled.', ['consent.records'])
  + ctl('S.8(5)', 'Reasonable security safeguards', 'Content is redacted; egress is limited; the audit log is tamper-evident.', ['privacy.redaction', 'egress.control', 'audit.integrity'])
  + ctl('S.8(6)', 'Intimation of a personal data breach', 'Breach-related events are logged and alerted.', ['breach.logs'])
  + ctl('S.8(7)', 'Erasure when the purpose is served', 'Retention is configured and applied.', ['retention.policy:30']),
];

export function builtinMappings(): Mapping[] {
  return BUILTIN_MAPPING_TEXT.map((t) => {
    const r = validateMappingText(t);
    if (!r.mapping) throw new Error(`built-in mapping is invalid: ${r.errors.join('; ')}`);
    return r.mapping;
  });
}
