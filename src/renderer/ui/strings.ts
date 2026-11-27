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
  // ----- WS-B: MCP and tools, packages, classification, AI providers, threat intel, prompt injection -----
  'supply.retry': 'Retry',
  'supply.loading': 'Loading…',
  'supply.error': 'Could not load this screen: {message}',
  'supply.denied': 'You need the admin role for this. Ask an admin to grant it.',
  'supply.stale': 'Based on cached data (offline or older than a day)',
  'mcp.title': 'MCP servers',
  'mcp.empty': 'No MCP servers found yet. They are discovered from agent configs, running processes and the MCP shim.',
  'mcp.pending.title': 'Waiting for approval',
  'mcp.pending.body': 'This MCP server is waiting for approval',
  'mcp.pending.request': 'Request approval',
  'mcp.status.allowed': 'Allowed', 'mcp.status.blocked': 'Blocked', 'mcp.status.pending_review': 'Pending review', 'mcp.status.allowed_on_selected': 'Allowed on selected devices',
  'mcp.action.allow': 'Allow', 'mcp.action.block': 'Block', 'mcp.action.selected': 'Allow on this device only',
  'mcp.pinned': 'Pinned', 'mcp.unpinned': 'Version not pinned',
  'mcp.diff.title': 'Tool manifest changed',
  'mcp.diff.old': 'Approved', 'mcp.diff.new': 'Now', 'mcp.diff.reapprove': 'Re-approve', 'mcp.diff.block': 'Block change',
  'mcp.diff.gained': 'Capabilities gained', 'mcp.diff.lost': 'Capabilities lost',
  'mcp.shim.title': 'Route through the Cortextrace shim',
  'mcp.shim.consent': 'Cortextrace will back up this config file and change the listed servers to start through its MCP shim. You can restore the original at any time.',
  'pkg.title': 'Packages',
  'pkg.empty': 'No packages checked yet. Installs by agents are checked through the gate; you can also check a name here.',
  'pkg.verdict.ok': 'OK', 'pkg.verdict.warn': 'Warning', 'pkg.verdict.hold': 'Held', 'pkg.verdict.block': 'Blocked',
  'pkg.suggestion': 'Safer alternative: {name}',
  'cls.title': 'Data classification',
  'cls.empty': 'No classification rules yet. Everything is {label} until you add a rule.',
  'cls.label.public': 'Public', 'cls.label.internal': 'Internal', 'cls.label.confidential': 'Confidential', 'cls.label.restricted': 'Restricted',
  'ai.title': 'AI providers',
  'ai.empty': 'No provider traffic seen yet.',
  'ai.shadow.title': 'Shadow AI',
  'ai.shadow.empty': 'No unknown LLM endpoints seen.',
  'ai.status.approved': 'Approved', 'ai.status.blocked': 'Blocked', 'ai.status.under_review': 'Under review',
  'intel.title': 'Threat intelligence',
  'intel.empty': 'No feeds configured. Add a STIX or TAXII feed, or import a STIX bundle.',
  'intel.stale': 'Stale: no sync in 24 hours',
  'inj.untrusted': 'Untrusted input',
  'inj.block_source': 'Block source domain',
  'inj.false_positive': 'Mark false positive',
} as const;
export type StringKey = keyof typeof STRINGS_EN;
export type Catalogue = Partial<Record<StringKey, string>>;

/** `{name}` placeholders; values are inserted as text (React escapes them), never as HTML. */
export function t(key: StringKey, vars: Record<string, string | number> = {}, catalogue: Catalogue = {}): string {
  return (catalogue[key] ?? STRINGS_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
