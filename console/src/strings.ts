// Every user-visible string of the web console (global UI rule: all strings externalised, English first, Hindi and Kannada planned).
// Shared keys live in @cortextrace/ui; console keys are added here and resolved by the same `t` mechanism.
// A unit test checks that every key used in console/src exists here.
import { STRINGS_EN, t, type Catalogue, type StringKey } from '../../src/renderer/ui/strings.ts';
import { SCREEN_STRINGS } from './strings-screens.ts';
import { ENDPOINT_STRINGS } from './strings-endpoint.ts';

export const CONSOLE_EN = {
  'app.name': 'CorteXtrace console',
  'app.skip': 'Skip to main content',
  'auth.title': 'Sign in to the fleet console',
  'auth.sub': 'Use your organisation account. Your session is kept in this browser tab only and ends when you close it.',
  'auth.oidc': 'Sign in with OIDC',
  'auth.saml': 'Sign in with SAML',
  'auth.expired': 'Your session ended. Sign in again.',
  'auth.break_glass': 'If your identity provider is down, ask an owner to use the break-glass account.',
  'auth.step_up': 'This action needs a recent sign-in. Sign in again, then repeat the action.',
  'auth.step_up_btn': 'Sign in again',
  'auth.loading': 'Checking your session…',
  'nav.label': 'Main navigation',
  'nav.home': 'Home', 'nav.devices': 'Devices', 'nav.enrolment': 'Enrolment tokens', 'nav.policies': 'Policies', 'nav.approvals': 'Approvals',
  'nav.events': 'Events', 'nav.alerts': 'Alerts and incidents', 'nav.access': 'Users and roles', 'nav.tenants': 'Tenants', 'nav.audit': 'Audit log',
  'nav.onboarding': 'Setup checklist', 'nav.consent': 'Consent', 'nav.escalations': 'Escalations', 'nav.backups': 'Backups and holds',
  'nav.sessions': 'My sessions', 'nav.group.operate': 'Operate', 'nav.group.govern': 'Govern', 'nav.group.admin': 'Administer',
  'top.tenant': 'Tenant', 'top.search': 'Search devices, policies and events', 'top.bell': 'Notifications', 'top.user': 'Account menu',
  'top.theme': 'Theme', 'top.view': 'View', 'top.signout': 'Sign out', 'top.menu': 'Menu', 'top.search_go': 'Search',
  // theme.* come from the shared catalogue (src/renderer/ui/strings.ts)
  'view.analyst': 'Analyst', 'view.developer': 'Developer', 'view.executive': 'Executive',
  'bell.none': 'Nothing needs your attention.',
  'bell.approvals': '{count} approvals waiting',
  'bell.alerts': '{count} high or critical events in the last 24 hours', 'bell.alerts.one': '1 high or critical event in the last 24 hours',
  'bell.silent': '{count} devices silent',
  'banner.offline': 'You are offline or the server is unreachable. Showing data from the last sync, {time}.',
  'banner.offline_never': 'You are offline or the server is unreachable. Nothing has been loaded yet.',
  'banner.degraded': 'Some parts of this page could not be loaded. The rest is up to date.',
  'banner.live_off': 'Live updates are not available on this server yet. Refresh to see new data.',
  'state.unavailable.title': 'Not available on this server yet',
  'state.unavailable.body': '{what} is not part of this server build. Nothing is shown here rather than made-up data.',
  'state.denied.view': 'Your role cannot open this screen.',
  'state.reload': 'Refresh',
  'list.search_here': 'Search this list',
  'list.actions': 'Actions', 'list.sort_by': 'Sort by {column}',
  'list.load_more': 'Load more',
  'list.loaded': '{count} loaded',
  'list.all_loaded': 'All {count} rows loaded',
  'list.exporting': 'Preparing export…',
  'list.no_match': 'No rows match these filters',
  'list.clear': 'Clear filters',
  'list.filter_all': 'All',
  'list.sort_note': 'Search and sorting apply to the rows loaded so far; load more to widen them. Exports load every row first.',
  'common.reason': 'Reason (required)', 'common.close': 'Close', 'common.copy': 'Copy', 'common.copied': 'Copied',
  'common.yes': 'Yes', 'common.no': 'No', 'common.none': 'None', 'common.unknown': 'Unknown', 'common.create': 'Create', 'common.cancel': 'Cancel',
  'common.working': 'Working…', 'common.open': 'Open', 'common.never': 'Never', 'common.back': 'Back', 'common.refresh': 'Refresh', 'common.save': 'Save', 'common.at': 'Time',
  'common.shown_once': 'Shown once. Copy it now; it cannot be shown again.',
  'time.just_now': 'just now', 'time.min': '{n} min ago', 'time.hour': '{n} h ago', 'time.day': '{n} d ago', 'time.in_min': 'in {n} min', 'time.in_hours': 'in {n} h', 'time.in_days': 'in {n} d',
  'err.network': 'The server could not be reached.',
  'err.generic': 'The request failed.',
  'err.not_found': 'This item was not found, or it belongs to another tenant.',
  'tabs.label': 'Sections',
  'detail.json': 'Raw record',
  'health.healthy': 'Healthy', 'health.needs_attention': 'Needs attention', 'health.at_risk': 'At risk', 'health.unknown': 'Not reported',
  'status.active': 'Active', 'status.stale': 'Stale', 'status.revoked': 'Revoked', 'status.retired': 'Retired',
  'iso.none': 'Not isolated', 'iso.isolating': 'Isolating', 'iso.isolated': 'Isolated', 'iso.releasing': 'Releasing',
  ...SCREEN_STRINGS,
  ...ENDPOINT_STRINGS,
} as const;
export type ConsoleKey = keyof typeof CONSOLE_EN;
const ALL: Catalogue & Record<string, string> = { ...STRINGS_EN, ...CONSOLE_EN };
/** Look up a console or shared-library string; `{name}` placeholders are filled with text (React escapes it). */
export const ct = (key: ConsoleKey | StringKey, vars: Record<string, string | number> = {}): string => t(key as StringKey, vars, ALL);
/** Count-aware lookup: `<key>.one` when count is 1 and that key exists, else `<key>` ("1 device", not "1 devices"). */
export const ctn = (key: ConsoleKey, count: number, vars: Record<string, string | number> = {}): string =>
  ct((count === 1 && `${key}.one` in ALL ? `${key}.one` : key) as ConsoleKey, { ...vars, count });
