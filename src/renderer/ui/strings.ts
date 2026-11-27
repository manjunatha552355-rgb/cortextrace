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
  // WS-G: canaries, usage, sandbox, rollback, replay, behaviour, offline updates, browser
  'canaries.title': 'Canaries and decoys',
  'canaries.empty': 'No canaries deployed. Canaries are fake secrets and decoy files that no real work touches, so any access is a high-confidence alarm.',
  'canaries.deploy': 'Deploy',
  'canaries.redeploy': 'Redeploy',
  'canaries.remove': 'Remove all',
  'canaries.triggered': 'Triggered',
  'canaries.never': 'Never triggered',
  'canaries.zero_perms': 'Canary keys have zero real permissions and decoy files contain no real data. Key values are never stored; only fingerprints are.',
  'usage.title': 'Usage and cost',
  'usage.empty': 'No usage recorded yet. Token counts arrive from agent telemetry (OTLP, hooks); prompt content is never stored for costing.',
  'usage.estimate': 'Estimated from size (no usage block)',
  'usage.budgets': 'Budgets',
  'usage.budget_empty': 'No budgets. Add one to get alerts at 80 and 100 percent, and optionally stop new LLM calls.',
  'usage.paused': 'Paused sessions',
  'usage.resume': 'Resume',
  'sandbox.title': 'Sandbox',
  'sandbox.unavailable': 'The sandbox is not available on this machine, so nothing will be started unsandboxed.',
  'sandbox.run': 'Run sandboxed',
  'sandbox.empty': 'No sandboxed runs yet.',
  'sandbox.badge': 'Sandboxed',
  'sandbox.review': 'Review changes',
  'sandbox.defence': 'The sandbox is a defence-in-depth layer, not a guarantee. Docker inside the sandbox is not supported in v2.0.',
  'rollback.title': 'Restore files',
  'rollback.restore': 'Restore',
  'rollback.none': 'No snapshot for this session. Rollback is opt-in (rollback.enabled) and snapshots stay on this device.',
  'rollback.conflict': 'Changed after the agent: restoring will keep both versions with conflict markers, never overwrite silently.',
  'replay.title': 'Session replay',
  'replay.empty': 'No events recorded for this session.',
  'replay.gap': 'No events recorded here: nothing is interpolated.',
  'behaviour.title': 'Normal behaviour',
  'behaviour.empty': 'No baselines yet. Baselines build from 30 days of activity and alert only after 7 days and 50 sessions.',
  'behaviour.expected': 'Mark expected',
  'updates.title': 'Updates and offline bundles',
  'updates.stale': 'Older than 30 days',
  'updates.import': 'Import bundle',
  'updates.air_gapped': 'Air-gapped',
  'browser.title': 'Sensitive sites',
  'browser.empty': 'No sensitive domains yet. Automation on these sites is held for approval.',
  'ui.permission_denied': 'This needs the admin role.',
  'managed.locked': 'Managed by your organisation',
} as const;
export type StringKey = keyof typeof STRINGS_EN;
export type Catalogue = Partial<Record<StringKey, string>>;

/** `{name}` placeholders; values are inserted as text (React escapes them), never as HTML. */
export function t(key: StringKey, vars: Record<string, string | number> = {}, catalogue: Catalogue = {}): string {
  return (catalogue[key] ?? STRINGS_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
