// i18n-ready string externalisation for @cortextrace/ui (global UI rules: English first, Hindi and Kannada planned).
// Shared components take every user-visible string from a catalogue; apps add their own keys the same way.
// Pure TypeScript.

export const LOCALES = ['en', 'hi', 'kn'] as const;
export type Locale = (typeof LOCALES)[number];

/** English catalogue: the key set every other locale must provide (missing keys fall back to English). */
export const STRINGS_EN = {
  'state.loading': 'Loading…',
  'state.empty.title': 'Nothing here yet',
  'state.error.title': 'Something went wrong',
  'state.error.retry': 'Retry',
  'state.error.support_id': 'Support log ID: {id}',
  'state.offline.title': 'Offline',
  'state.offline.last_sync': 'Showing data from the last sync, {time}',
  'state.denied.title': 'You do not have access',
  'state.denied.role': 'This needs the {role} role. Ask an admin to grant it.',
  'list.search': 'Search',
  'list.filters': 'Filters',
  'list.saved_views': 'Saved views',
  'list.export_csv': 'Export CSV',
  'list.export_json': 'Export JSON',
  'list.selected': '{count} selected',
  'list.live': 'Live',
  'list.paused': 'Paused',
  'alert.what': 'What happened',
  'alert.why': 'Why it is risky',
  'alert.next': 'What to do next',
  'confirm.impact': 'What this will do',
  'confirm.reason': 'Reason (required)',
  'confirm.type_to_confirm': 'Type {phrase} to confirm',
  'confirm.audited': 'This is recorded in the tamper-evident audit log together with your reason.',
  'confirm.cancel': 'Cancel',
  'tabs.overview': 'Overview', 'tabs.activity': 'Activity', 'tabs.risk': 'Risk', 'tabs.policies': 'Policies', 'tabs.history': 'History', 'tabs.audit': 'Audit log',
  'severity.CRITICAL': 'Critical', 'severity.HIGH': 'High', 'severity.MEDIUM': 'Medium', 'severity.LOW': 'Low', 'severity.INFO': 'Info',
  'managed.locked': 'Managed by your organisation',
  // WS-I: compliance evidence (item 29) and rule marketplace (item 36)
  'compliance.disclaimer': 'Informational mapping of CorteXtrace evidence to framework controls. It is not legal advice and not an audit opinion; confirm applicability and sufficiency with your auditor or counsel.',
  'compliance.title': 'Compliance evidence',
  'compliance.empty.title': 'No frameworks are enabled',
  'compliance.empty.cta': 'Enable a framework',
  'compliance.met': 'Met', 'compliance.partial': 'Partial', 'compliance.gap': 'Gap',
  'compliance.percent_met': '{pct}% of controls met',
  'compliance.controls': 'Controls',
  'compliance.gaps': 'Open gaps',
  'compliance.gaps.none': 'No open gaps in the latest snapshot.',
  'compliance.generate': 'Generate evidence pack',
  'compliance.generate.mode.summary': 'Summary only (no raw records)',
  'compliance.generate.mode.full': 'Include underlying records and audit extract',
  'compliance.generate.identify': 'Show real user names instead of pseudonyms (needs the admin role and a reason)',
  'compliance.generate.start': 'Start generating',
  'compliance.generate.note': 'Packs are built in the background and you are notified when one is ready. They never contain secret values.',
  'compliance.packs': 'Evidence packs',
  'compliance.packs.none': 'No packs yet. Generate one to give an auditor control-by-control evidence with a signed manifest.',
  'compliance.pack.export': 'Export bundle',
  'compliance.pack.remove': 'Delete',
  'compliance.pack.generating': 'Generating…',
  'compliance.gap_range': 'No evidence {from} to {to}',
  'marketplace.title': 'Community rule marketplace',
  'marketplace.safety': 'Packs are data only (never code), must be signed by a publisher key you trust, and install in dry-run first. A pack can add detection and policy content but never weakens existing protection without an admin and a reason.',
  'marketplace.empty.title': 'No marketplace source is set',
  'marketplace.empty.cta': 'Set a source below, or install a signed pack file',
  'marketplace.no_keys': 'No publisher key is trusted yet, so no pack can be installed. Pin the key of a publisher you trust first.',
  'marketplace.install_dry': 'Install to dry-run',
  'marketplace.update': 'Update',
  'marketplace.promote': 'Promote to live',
  'marketplace.remove': 'Remove pack',
  'marketplace.installed': 'Installed',
  'marketplace.revoked': 'Revoked',
  'marketplace.revoked.banner': 'The publisher withdrew {pack}. Its rules were disabled on this device.',
  'marketplace.listed_trusted': 'Listed by a trusted index',
  'marketplace.keys': 'Trusted publisher keys',
  'marketplace.keys.add': 'Trust this key',
} as const;
export type StringKey = keyof typeof STRINGS_EN;
export type Catalogue = Partial<Record<StringKey, string>>;

/** `{name}` placeholders; values are inserted as text (React escapes them), never as HTML. */
export function t(key: StringKey, vars: Record<string, string | number> = {}, catalogue: Catalogue = {}): string {
  return (catalogue[key] ?? STRINGS_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
