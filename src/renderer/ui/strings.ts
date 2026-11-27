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
  // ---- integrations (WS-E) ----
  'wse.rules.title': 'Rules', 'wse.rules.empty': 'No rules match.', 'wse.rules.import': 'Import Sigma rule', 'wse.rules.import_hint': 'Paste a Sigma rule (YAML). Unsupported modifiers are reported; rules with fields Cortextrace does not know are imported disabled.',
  'wse.rules.hits': 'Hits (7 days)', 'wse.rules.tags': 'ATT&CK / ATLAS', 'wse.rules.export': 'Sigma export',
  'wse.coverage.title': 'Coverage', 'wse.coverage.summary': '{covered} of {total} tracked techniques have an active rule', 'wse.coverage.none': 'No active rule',
  'wse.posture.title': 'Posture', 'wse.posture.hidden': 'No agents have been seen yet, so there is no score. Finish onboarding first.', 'wse.posture.lost': 'Points lost', 'wse.posture.fix': 'Fix', 'wse.posture.trend': 'Trend', 'wse.posture.groups': 'Groups',
  'wse.identity.title': 'Identity', 'wse.identity.empty': 'No identity provider is connected. Add Okta, Entra ID or Google Workspace under Integrations.', 'wse.identity.risk': 'Identity risk', 'wse.identity.signals': 'Recent sign-ins and signals',
  'wse.identity.revoke': 'Revoke identity provider sessions', 'wse.identity.revoke_hint': 'Needs write scopes on the connector, the responder role and a reason. Recorded in the audit log.',
  'wse.notify.title': 'Notifications', 'wse.notify.channels': 'Channels', 'wse.notify.routes': 'Routing rules', 'wse.notify.deliveries': 'Delivery log', 'wse.notify.empty': 'No channels yet. Alerts stay in the app until you add one.',
  'wse.notify.test': 'Send test alert', 'wse.notify.retry': 'Retry', 'wse.notify.approvers_hint': 'Only people listed in notify.chat_approvers can press chat buttons. Nobody can until you add them (Settings).',
  'wse.siem.title': 'SIEM export', 'wse.siem.empty': 'No export destination. Events stay on this device.', 'wse.siem.lag': 'Lag', 'wse.siem.dlq': 'Dead-lettered', 'wse.siem.replay': 'Replay last 24 h', 'wse.siem.test': 'Test connection',
  'wse.ai.title': 'AI inventory', 'wse.ai.empty': 'No AI tools found yet. Scan this device.', 'wse.ai.scan': 'Scan now', 'wse.ai.shadow': 'Shadow AI', 'wse.ai.approve': 'Approve', 'wse.ai.block': 'Block', 'wse.ai.block_note': 'Blocking is recorded; enforcing it needs privileged enforcement or MDM.',
  'wse.conn.title': 'Connectors', 'wse.conn.add': 'Add connector', 'wse.conn.config': 'Configuration (credentials are references such as env:NAME or keychain:NAME, never values)', 'wse.conn.save': 'Save', 'wse.conn.test': 'Test', 'wse.conn.sync': 'Sync now', 'wse.conn.remove': 'Remove',
  'wse.conn.managed': 'Mail and MDM connectors use read-only scopes unless you enable write scopes.', 'wse.labels.title': 'Label mapping', 'wse.deploy.title': 'Deploy', 'wse.deploy.hint': 'Templates are prefilled with the server URL. Mint a token for each deployment wave on the fleet server.', 'wse.workloads.title': 'Workloads',
  'wse.state.offline': 'You are offline. Showing the last data received.', 'wse.state.denied': 'You do not have permission for this. Ask an admin for the role it needs.',
} as const;
export type StringKey = keyof typeof STRINGS_EN;
export type Catalogue = Partial<Record<StringKey, string>>;

/** `{name}` placeholders; values are inserted as text (React escapes them), never as HTML. */
export function t(key: StringKey, vars: Record<string, string | number> = {}, catalogue: Catalogue = {}): string {
  return (catalogue[key] ?? STRINGS_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
