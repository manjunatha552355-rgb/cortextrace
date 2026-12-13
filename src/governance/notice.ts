// Item 76: the consent and notice text, generated from the active configuration so it is always accurate.
// This default English text is a TEMPLATE (decision LEGAL-1, docs/legal/): the deployer adapts it to local law, or replaces it
// with its own text through the signed fleet bundle (policyBundleSchema.notice), which cannot be altered locally.
// docs/legal/monitoring-consent-notice.md is the long form of the same text. Nothing here is legal advice.
import { createHash } from 'node:crypto';
import type { Config } from '../core/config.ts';
import { canonical } from '../storage/audit.ts';

export type Tier = 'baseline' | 'optional' | 'personal_device';
export type DeviceMode = Config['consent']['device_mode'];

/**
 * Consent items. `baseline` and `work_profile` are the per-mode base items; optional capabilities appear only while
 * they are switched on in the configuration, so the notice changes when a capability is enabled. Later workstreams add
 * capabilities here (DLP content inspection, item 68) with the config predicate that turns them on.
 */
export const OPTIONAL_CAPABILITIES: { id: string; active: (c: Config) => boolean }[] = [
  { id: 'content_capture', active: (c) => c.privacy.prompts !== 'metadata' || c.privacy.tool_output !== 'metadata' },
];

export interface NoticeItem { id: string; tier: Tier; required: boolean }
export interface NoticeCategory { id: string; collected: string; purpose: string; retention: string }
export interface Notice {
  version: string;
  sha256: string;
  language: string;
  languages: string[];
  source: 'local' | 'fleet';
  legal_review: 'pending' | 'organisation_text';
  device_mode: DeviceMode;
  organisation: string | null;
  grievance_contact: string | null;
  storage_region: string;
  viewers: string;
  categories: NoticeCategory[];
  items: NoticeItem[];
  /** layered: a short summary, then the full text */
  summary: string;
  text: string;
  config_sha256: string;
}

/** Notice text supplied by the fleet bundle after signature verification (WS-C applies the bundle, then calls setFleetNotice). */
export interface FleetNotice { version: string; sha256: string; texts: Record<string, string> }

export const LOCAL_TEMPLATE_VERSION = 'local-1';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export function noticeItems(c: Config): NoticeItem[] {
  const base: NoticeItem = c.consent.device_mode === 'work_profile'
    ? { id: 'work_profile', tier: 'personal_device', required: true }
    : { id: 'baseline', tier: 'baseline', required: true };
  return [base, ...OPTIONAL_CAPABILITIES.filter((o) => o.active(c)).map((o) => ({ id: o.id, tier: 'optional' as const, required: false }))];
}

/** What is collected, why and for how long, from the live configuration (item 76 behaviour 2). */
export function noticeCategories(c: Config): NoticeCategory[] {
  const ev = `${c.retention.days} days on this device`;
  const m = c.monitoring;
  const out: NoticeCategory[] = [];
  if (m.process.enabled) out.push({ id: 'processes', collected: 'Names and command lines of AI agent processes and the processes they start (secrets redacted).', purpose: 'Know which agents run and what they execute, to detect risky actions.', retention: ev });
  out.push({ id: 'commands', collected: 'Commands, tool calls and MCP calls that connected agents report (secrets redacted).', purpose: 'Decide whether risky actions may run, and explain alerts.', retention: ev });
  if (m.filesystem.enabled) out.push({ id: 'file_names', collected: 'Paths and sizes of files changed in active agent workspaces. Never file contents.', purpose: 'Detect mass changes and access to sensitive files.', retention: ev });
  if (m.network.enabled) out.push({ id: 'network', collected: 'Remote address and port of connections opened by agent processes. Never traffic contents.', purpose: 'Detect data sent to unexpected destinations.', retention: ev });
  if (OPTIONAL_CAPABILITIES[0]!.active(c)) out.push({ id: 'content', collected: 'Prompt text and tool output (redacted), only if you agree to content capture.', purpose: 'Investigate incidents and replay sessions.', retention: ev });
  out.push({ id: 'inventory', collected: 'Installed AI agents, their versions and MCP server names (never configuration secrets).', purpose: 'Keep an inventory of AI tools on this device.', retention: ev });
  out.push({ id: 'audit', collected: 'Changes to settings, consent and protection, with who made them and why.', purpose: 'A tamper-evident record for you and for auditors.', retention: `${c.audit.retention_years} years` });
  out.push({ id: 'consent_records', collected: 'What you were shown and what you chose, signed by this device.', purpose: 'Prove what you agreed to.', retention: `${c.consent.record_retention_years} years after the relationship ends` });
  return out;
}

function localText(c: Config, items: NoticeItem[], viewers: string): string {
  const org = c.consent.organisation ?? 'the owner of this device';
  const lines = [
    `This notice explains what Cortextrace records on this device, why, for how long, who can see it, and how to withdraw or complain.`,
    `Controller: ${org}. Records are stored in: ${c.consent.storage_region}. Who can view them: ${viewers}.`,
    `Questions and complaints: ${c.consent.grievance_contact ?? 'the grievance contact has not been set by your organisation'}.`,
    `You can read this notice again at any time from the tray menu and from Settings, Privacy.`,
    `You can withdraw consent at any time in Settings, Privacy. Withdrawing is as easy as agreeing.`,
  ];
  if (items.some((i) => i.id === 'baseline') && c.consent.device_mode !== 'personal') lines.push('If baseline monitoring is withdrawn on a company-owned device, the device moves to restricted mode and your manager and IT security are told that protection was turned off, not why.');
  if (items.some((i) => i.id === 'work_profile')) lines.push(`If you withdraw on a personal device, the work profile is turned off and company data in it is removed after ${c.consent.byod_wipe_grace_h} hours unless you agree again.`);
  lines.push('You can ask to see, correct or delete records about you, and to be told how they were used. Records are kept only as long as stated above. Contact the grievance contact first; you also have the right to complain to a data protection authority, for example the Data Protection Board of India.');
  lines.push('This is the standard template notice. Your organisation should adapt it to local law.');
  return lines.join('\n\n');
}

export function buildNotice(c: Config, fleet: FleetNotice | null, language = 'en'): Notice {
  const items = noticeItems(c);
  const categories = noticeCategories(c);
  const managed = c.consent.device_mode !== 'personal';
  const viewers = managed ? 'your organisation\'s IT security team (roles: owner, admin, responder, analyst, auditor), and you' : 'you, on this device only';
  const languages = fleet ? Object.keys(fleet.texts) : ['en'];
  const lang = languages.includes(language) ? language : languages.includes('en') ? 'en' : languages[0]!;
  const text = fleet ? fleet.texts[lang]! : localText(c, items, viewers);
  const config_sha256 = sha(canonical({ items, categories, mode: c.consent.device_mode, org: c.consent.organisation, contact: c.consent.grievance_contact, region: c.consent.storage_region }));
  const summary = `Cortextrace records what AI agents do on this device (${categories.map((x) => x.id.replace('_', ' ')).join(', ')}) to detect and stop risky actions. ${managed ? 'Your organisation can see these records.' : 'Nothing leaves this device unless you set up an export.'}`;
  const body = { text, summary, categories, items, organisation: c.consent.organisation, grievance_contact: c.consent.grievance_contact, storage_region: c.consent.storage_region, viewers };
  const digest = sha(canonical({ ...body, fleet_sha256: fleet?.sha256 ?? null }));
  return {
    version: `${fleet ? fleet.version : LOCAL_TEMPLATE_VERSION}+${digest.slice(0, 12)}`, sha256: digest, language: lang, languages,
    source: fleet ? 'fleet' : 'local', legal_review: fleet ? 'organisation_text' : 'pending', device_mode: c.consent.device_mode, config_sha256, ...body,
  };
}

/** Line diff between two notice texts for the admin preview (removed lines start with "-", added with "+"). */
export function noticeDiff(a: string, b: string): string[] {
  const A = a.split('\n'), B = b.split('\n');
  return [...A.filter((l) => !B.includes(l)).map((l) => `- ${l}`), ...B.filter((l) => !A.includes(l)).map((l) => `+ ${l}`)];
}
