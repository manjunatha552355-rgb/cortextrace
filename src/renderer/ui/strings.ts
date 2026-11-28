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
  // ---- WS-F: global UI rule components ----
  'state.empty.clear_filters': 'Clear filters',
  'state.empty.no_match': 'No rows match these filters',
  'state.denied.ask': 'Ask an admin for access',
  'state.offline.never': 'never',
  'list.sort_asc': 'sorted ascending', 'list.sort_desc': 'sorted descending',
  'list.filter.agent': 'Agent', 'list.filter.user': 'User', 'list.filter.device': 'Device', 'list.filter.severity': 'Severity',
  'list.filter.from': 'From', 'list.filter.to': 'To', 'list.filter.any': 'Any',
  'list.view.none': 'Current view', 'list.view.save': 'Save view', 'list.view.name': 'View name', 'list.view.delete': 'Delete view',
  'list.select_all': 'Select all loaded rows', 'list.select_row': 'Select row', 'list.rows': '{count} rows', 'list.more': 'Loading more…',
  'list.pause': 'Pause feed', 'list.resume': 'Resume feed', 'list.new_events': '{count} new events', 'list.disconnected': 'Connection lost, reconnecting…',
  'list.bulk_blocked': 'Not available for this selection',
  'confirm.reason_placeholder': 'For example: false positive, ticket SEC-123',
  'confirm.typed_mismatch': 'The text does not match yet',
  'time.utc_hint': 'UTC {utc}',
  'live.connected': 'Live', 'live.offline': 'Offline',
  'a11y.skip': 'Skip to main content',
  'palette.title': 'Command palette', 'palette.placeholder': 'Go to a page or run an action', 'palette.empty': 'Nothing matches',
  'shortcuts.title': 'Keyboard shortcuts', 'shortcuts.close': 'Close',
  'theme.label': 'Theme', 'theme.system': 'System', 'theme.light': 'Light', 'theme.dark': 'Dark', 'theme.high-contrast': 'High contrast',
  'density.label': 'Density', 'density.comfortable': 'Comfortable', 'density.compact': 'Compact',
  'language.label': 'Language', 'language.en': 'English', 'language.hi': 'हिन्दी (translation pending)', 'language.kn': 'ಕನ್ನಡ (translation pending)',
  'view.label': 'View', 'view.switch': 'Switch view',
  // ---- item 52 home ----
  'home.posture': 'Posture score', 'home.since_yesterday': '{delta} since yesterday', 'home.since_week': '{delta} in 7 days', 'home.no_history': 'no history yet',
  'home.top_actions': 'Top actions', 'home.no_actions': 'Nothing is costing points right now.',
  'home.tiles.incidents': 'Open incidents', 'home.tiles.approvals': 'Pending approvals', 'home.tiles.sessions': 'Active sessions', 'home.tiles.devices': 'Devices online and protected', 'home.tiles.blocked': 'Blocked in 24 hours',
  'home.oldest_wait': 'oldest waiting {wait}', 'home.none_waiting': 'none waiting',
  'home.chart.detections': 'Detections per day', 'home.chart.trend': 'Posture trend', 'home.latest_alerts': 'Latest critical and high alerts', 'home.new_agents': 'Newly discovered agents and MCP servers',
  'home.customise': 'Customise', 'home.tile_hidden': 'Hidden', 'home.move_up': 'Move up', 'home.move_down': 'Move down', 'home.tile_error': 'This tile could not load.',
  // ---- items 54, 57 ----
  'chain.title': 'Attack chain', 'chain.critical': 'Critical path', 'chain.slider': 'Build the chain step by step', 'chain.export_svg': 'Export SVG', 'chain.export_png': 'Export PNG',
  'chain.expand': 'Expand groups', 'chain.collapsed': 'This graph has more than 500 nodes and starts collapsed by type.', 'chain.empty': 'No related actions to link yet.', 'chain.path_from': 'Highlight from', 'chain.path_to': 'to',
  'replay.title': 'Session replay', 'replay.play': 'Play', 'replay.pause': 'Pause', 'replay.speed': 'Speed', 'replay.next_tool': 'Next tool call', 'replay.next_detection': 'Jump to detection',
  'replay.gap': 'Gap of {time} with no recorded events', 'replay.content_stub': 'Content capture is off (metadata only). Commands, paths and hosts are shown; file diffs and prompt text need content capture.',
  'incident.status': 'Status', 'incident.owner': 'Owner', 'incident.ticket': 'Ticket', 'incident.summary': 'Summary', 'incident.timeline': 'Timeline', 'incident.entities': 'Affected entities', 'incident.response': 'Response', 'incident.notes': 'Notes',
  'incident.resolution_note': 'A resolution note is required to change the status', 'incident.add_note': 'Add note', 'incident.export_md': 'Export Markdown', 'incident.export_pdf': 'Export PDF', 'incident.sla': 'SLA', 'incident.sla_breached': 'SLA breached',
  // ---- item 56 ----
  'inbox.empty': 'No approvals waiting', 'inbox.empty_hint': 'You are all caught up.', 'inbox.filter.mine': 'Mine', 'inbox.filter.groups': 'My groups', 'inbox.filter.all': 'All',
  'inbox.approve': 'Approve', 'inbox.deny': 'Deny', 'inbox.ask': 'Ask for info', 'inbox.expired': 'Expired: {outcome} on timeout', 'inbox.decided_elsewhere': 'Decided by {who} in {channel}', 'inbox.continued': 'Approved: the agent continued',
  'inbox.similar': 'Similar past decisions', 'inbox.recent': 'Recent session activity', 'inbox.policy': 'Policy that asked', 'inbox.risk': 'Risk',
  'inbox.bulk.region': 'Bulk decision', 'inbox.bulk.select': 'Select for bulk decision: {target}', 'inbox.bulk.reason': 'Reason (required to deny)',
  'inbox.bulk.approve': 'Approve selected', 'inbox.bulk.deny': 'Deny selected', 'inbox.bulk.clear': 'Clear selection', 'inbox.bulk.done': 'Decided {count} identical requests',
  'inbox.bulk.reason_deny': 'A reason is required to deny.',
  'inbox.bulk.blocked_risk': 'Bulk decisions are only for low-risk requests. A medium, high or critical request is selected: decide those one by one.',
  'inbox.bulk.blocked_mixed': 'Bulk decisions are only for identical requests. The selected requests differ.',
  'inbox.bulk.blocked_pending': 'Only requests that are still waiting can be decided.',
  'inbox.bulk.blocked_few': 'Select at least two identical requests, or use the buttons on the card for one.',
  // ---- item 55 ----
  'builder.title': 'Policy builder', 'builder.code': 'YAML', 'builder.edited_in_code': 'Edited in code', 'builder.add_condition': 'Add condition', 'builder.add_group': 'Add group',
  'builder.templates': 'Templates', 'builder.sample': 'Last matching events', 'builder.dry_run_reminder': 'Saved as dry run. Review the dry-run report, then promote it to enforce.',
  // ---- item 60 ----
  'health.title': 'Health check', 'health.fix': 'Fix', 'health.ok': 'OK', 'health.warn': 'Needs attention', 'health.fail': 'Failing', 'health.info': 'Not used',
  'onboarding.selftest': 'Run the safe self-test', 'onboarding.selftest_done': 'Self-test passed: a demo detection and a demo approval were created from synthetic events.',
  // ---- item 61 ----
  'report.title': 'Reports', 'report.preview': 'Preview', 'report.pdf': 'Export PDF', 'report.csv': 'CSV data appendix', 'report.md': 'Markdown', 'report.no_activity': 'No activity in this period.', 'report.schedule': 'Schedule',
} as const;
export type StringKey = keyof typeof STRINGS_EN;
/** A locale catalogue; null or empty means "translation pending" and falls back to English. */
export type Catalogue = Partial<Record<StringKey, string | null>>;

let active: Catalogue = {};
/** Sets the catalogue every later t() call uses (the app calls this when the language setting changes). */
export const setCatalogue = (c: Catalogue) => { active = c; };

/** `{name}` placeholders; values are inserted as text (React escapes them), never as HTML. */
export function t(key: StringKey, vars: Record<string, string | number> = {}, catalogue: Catalogue = active): string {
  return (catalogue[key] || STRINGS_EN[key]).replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
