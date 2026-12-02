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
  // ---- WS-F pages: help, health, reports ----
  'help.title': 'What is monitored on this device', 'help.need': 'Need help?',
  'help.item.process': 'Process list', 'help.item.process_d': 'Names and command lines of agent processes and what they start. Secrets in command lines are redacted.',
  'help.item.network': 'Network metadata', 'help.item.network_d': 'The remote address and port of connections opened by agent processes. Never the contents of traffic.',
  'help.item.files': 'Workspace file changes', 'help.item.files_d': 'Paths and sizes of files changed in active agent workspaces. Never file contents.',
  'help.item.hooks': 'Agent hooks and telemetry (opt-in)', 'help.item.hooks_d': 'Tool calls, commands and prompts reported by agents you connected. Prompts are stored as metadata only by default.',
  'help.local': 'Everything stays on this device. You can pause monitoring at any time from the sidebar or the tray. Alerts that need your action appear under Incidents.',
  'help.need_body': 'Open the Health check to see whether everything works, or export diagnostics from Settings and send them to whoever manages your setup. Keyboard shortcuts: press ? anywhere.',
  'health.demo_approval': 'Answer the demo approval when it appears.', 'health.demo_observe': 'The gate only observes, so no demo approval is held.',
  'health.progress': '{done} of {total} checks fine', 'health.passing': 'Health checks passing',
  'report.scope_device': 'This device', 'report.type': 'Report type', 'report.html': 'Print layout (HTML)', 'report.needs_fleet': 'needs the fleet server',
  'report.schedule_body': 'Scheduled delivery by email or shared drive, PowerPoint (PPTX) export, tenant branding and the history of sent reports are part of the fleet server (items 61 and 14). On this device you can export the report now.',
  'report.never': 'What the report never contains', 'report.never_body': 'Raw commands, file contents, secrets or personal data. Only counts, rule names and plain-language lines.',
  // ---- WS-F pages: home ----
  'home.trend_short': 'Not enough history yet: the trend appears after a few hours of use.', 'home.trend_label': 'Posture trend, {count} points, from {from} to {to}',
  'home.trend_caption': '{from} to {to}, dashed lines at 50, 70 and 90.', 'home.active_agents': '{count} active agents', 'home.denied_by_gate': 'denied by the gate',
  'home.empty_title': 'No agent activity yet.', 'home.empty_body': 'Connect your agents and run the safe self-test to see CorteXtrace work.', 'home.open_health': 'Open the health check',
  'home.local_estimate': 'Local estimate for this device · weights {version}', 'home.last_30': 'last 30 days', 'home.up_to_90': 'up to 90 days',
  'home.no_alerts': 'No critical or high alerts', 'home.nothing_new': 'Nothing new in the last 7 days',
  'home.col.severity': 'Severity', 'home.col.alert': 'Alert', 'home.col.when': 'When', 'home.col.agent': 'Agent', 'home.col.first_seen': 'First seen', 'home.col.trust': 'Trust',
  // ---- WS-F pages: incident ----
  'incident.not_found': 'This incident was not found. It may have been removed by the retention policy.', 'incident.back': 'Back to incidents', 'incident.all': 'All incidents',
  'incident.action_status': 'status: {status}', 'incident.kill_title': 'Kill this session', 'incident.kill_impact1': 'The agent process tree of session {id} is stopped.',
  'incident.kill_impact2': 'Unsaved work in that session is lost.', 'incident.kill': 'Kill session', 'incident.killed': 'Session killed. Recorded in the audit log.',
  'incident.see_timeline': 'See the timeline.', 'incident.review_decide': 'Review the activity and decide.', 'incident.kind': 'incident', 'incident.related': '+ {count} related',
  'incident.owner_you': 'You (this device)', 'incident.sla_none': 'No acknowledge target', 'incident.sla_met': 'Acknowledged in time', 'incident.sla_running': 'Acknowledge within {wait}', 'incident.sla_over': ': {wait} over',
  'incident.no_ticket': 'No ticket connector', 'incident.dets_in_timeline': 'Detections for this incident are listed in the timeline.', 'incident.review_timeline': 'Review the timeline',
  'incident.views': 'Incident views', 'incident.no_session': 'This incident has no session to build a chain from.', 'incident.pinned': '(pinned)', 'incident.no_events': 'No events recorded for this session.',
  'incident.change_status': 'Change status…', 'incident.save_status': 'Save status', 'incident.na_title': 'Not available on this device', 'incident.stored_local': 'stored on this device', 'incident.no_notes': 'No notes yet.',
  'incident.ent.users': 'Users', 'incident.ent.workspaces': 'Workspaces', 'incident.ent.files': 'Files', 'incident.ent.destinations': 'Destinations',
  'incident.na.isolate': 'Isolate device', 'incident.na.isolate_why': 'Needs the endpoint sensor in privileged mode (item 70).', 'incident.na.revoke': 'Revoke tokens', 'incident.na.revoke_why': 'Needs the fleet server (item 25).',
  'incident.na.rotate': 'Rotate credential', 'incident.na.rotate_why': 'Needs a vault connector (item 7).', 'incident.na.disable': 'Disable user', 'incident.na.disable_why': 'Needs the fleet server and an identity provider (item 25).',
  'incident.na.rollback': 'Roll back files', 'incident.na.rollback_why': 'Needs the endpoint sensor (item 71).', 'incident.na.ticket': 'Create ticket', 'incident.na.ticket_why': 'Needs a ticketing connector (item 20).',
  'live.col.time': 'Time', 'live.col.type': 'Type', 'live.col.summary': 'Summary',
  // ---- WS-F pages: live feed ----
  'live.decision.allow': 'Allowed', 'live.decision.deny': 'Denied', 'live.decision.ask': 'Asked',
  'live.filter_feed': 'Filter the live feed', 'live.filter_ph': 'Filter summary, type, user, session', 'live.agent_filter': 'Agent filter', 'live.all_agents': 'All agents',
  'live.min_sev': 'Minimum severity', 'live.all': 'All', 'live.group': 'Group by session', 'live.rate': '{rate} events/s', 'live.sessions': 'sessions', 'live.shown': 'shown',
  'live.sampled': 'Showing a sample: {count} events arrived faster than {cap} rows per second and were stored but not drawn. Export or search the timeline for all of them.',
  'live.no_match': 'No events match these filters', 'live.waiting': 'Waiting for events', 'live.waiting_hint': 'New agent activity appears here as it is collected.',
  'live.col.user': 'User', 'live.col.decision': 'Decision', 'live.col.risk': 'Risk', 'live.events': '{count} events',
  'live.open_replay': 'Open in replay', 'live.block_dest': 'Block destination', 'live.create_exception': 'Create exception',
  // ---- WS-F pages: policy builder ----
  'builder.aria.field': '{label} field', 'builder.aria.operator': '{label} operator', 'builder.aria.value': '{label} value', 'builder.aria.duplicate': 'Duplicate {label}', 'builder.aria.delete': 'Delete {label}',
  'builder.aria.move_up': 'Move condition {n} up', 'builder.aria.move_down': 'Move condition {n} down', 'builder.aria.delete_group': 'Delete group {n}', 'builder.aria.delete_block': 'Delete block {n}',
  'builder.duplicate': 'Duplicate', 'builder.delete': 'Delete', 'builder.yaml_error': 'The YAML has a syntax problem, so the builder is paused: {error}', 'builder.start': 'Write or pick a template to start.',
  'builder.id': 'Policy id', 'builder.name': 'Name', 'builder.mode': 'Mode', 'builder.priority': 'Priority', 'builder.when': 'When', 'builder.agent': 'Agent (empty means any)', 'builder.agent_ph': 'claude-code, cursor',
  'builder.actions': 'Actions', 'builder.does': 'does', 'builder.target': 'on a target matching', 'builder.target_ph': '**/.env*', 'builder.and': 'And these conditions hold', 'builder.no_conditions': 'No extra conditions.',
  'builder.condition': 'Condition {n}', 'builder.group': 'Group {n}', 'builder.group_condition': 'Group {n} condition {m}', 'builder.match': 'Match', 'builder.all_of': 'All of', 'builder.any_of': 'Any of',
  'builder.raw_note': 'The builder cannot show this condition; it is kept exactly as written.', 'builder.then': 'Then', 'builder.decision': 'Decision', 'builder.approvers': 'Approvers', 'builder.approvers_ph': 'SecOps',
  'builder.message': 'Message shown to the agent and the approver', 'builder.sample_wait': 'Appears once the policy is valid.', 'builder.matched': 'Would have matched {matched} of {scanned} recorded actions in the last {days} days.',
  'builder.no_match': 'No recorded action matches yet.', 'builder.use_template': 'Use as a starting point',
  // ---- WS-F pages: held actions and approvals ----
  'gate.kind.command': 'Run a command', 'gate.kind.file_write': 'Write a file', 'gate.kind.file_read': 'Read a file', 'gate.kind.file_delete': 'Delete a file', 'gate.kind.network': 'Connect to',
  'gate.kind.mcp_call': 'Call an MCP tool', 'gate.kind.package_install': 'Install a package', 'gate.kind.secret_request': 'Request a secret', 'gate.kind.git_push': 'Push to git', 'gate.kind.browser_action': 'Browser action',
  'gate.access_request': 'Access request', 'gate.reason': 'Reason', 'gate.reason_required': 'required to deny', 'gate.reason_required_high': 'required to deny and to allow a {severity} action',
  'gate.critical_title': 'CRITICAL action.', 'gate.critical_body': 'Confirm you want to allow it once. This is recorded in the audit log with your reason.', 'gate.critical_yes': 'Yes, allow this CRITICAL action',
  'gate.always_blocked': 'Not available for HIGH or CRITICAL actions', 'gate.always_hint': 'Allow this exact action for this agent and session',
  'gate.allow_once': 'Allow once', 'gate.allow_always': 'Allow always for this agent', 'gate.deny_kill': 'Deny and kill session',
  'gate.why_held': 'Why held?', 'gate.why_default': 'Matched a gate policy that asks for approval.', 'gate.risk_line': 'Risk {score}/100. Similar past actions:', 'gate.none': 'none',
  'gate.modal_title': 'An agent is waiting for your decision', 'gate.n_waiting': '{count} actions waiting', 'gate.one_of': '1 of {count}', 'gate.auto_in': 'decided automatically in',
  'gate.observe_hint': 'In observe mode nothing is held; switch to "Ask on risky actions" in Settings, Gate.',
  // ---- WS-F: settings display preferences, onboarding self-test step, links ----
  'settings.appearance': 'Appearance', 'settings.shortcuts': 'Keyboard shortcuts', 'settings.density_desc': 'Compact fits more rows on screen. Stored on this device.',
  'settings.shortcuts_desc': 'Command palette (Ctrl or Cmd plus K), g sequences and the approval keys. Press ? to see them.',
  'settings.language_desc': 'Hindi and Kannada are planned; until a translation ships, English is shown.',
  'settings.check_title': 'Check that it works', 'settings.check_body': 'The safe self-test sends synthetic events only, nothing is executed. It creates a demo detection',
  'settings.check_approval': 'and a demo approval you can answer', 'settings.check_tail': 'so you can see how CorteXtrace reports problems.', 'settings.back': 'Back',
  'settings.selftest_passed': 'Self-test passed: a demo detection was created from synthetic events. Find it under Incidents.', 'settings.open_dashboard': 'Open dashboard',
  'incident.open': 'Open incident', 'chain.sub': 'how one action led to the next',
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
