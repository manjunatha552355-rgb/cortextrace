// Role-based navigation and views (item 58). The page set shown depends on the operations GET /v2/me lists for the
// person; the view (analyst, developer, executive) comes from the server's default_view and can be switched among the
// views the person's roles allow. The server still refuses what the person may not do.
import type { Me } from '../types.ts';
import type { ConsoleKey } from '../strings.ts';
import { can } from './permissions.ts';

export type ViewId = 'analyst' | 'developer' | 'executive';
export type NavGroup = 'operate' | 'endpoint' | 'govern' | 'admin';
export interface NavItem { id: string; path: string; label: ConsoleKey; icon: string; group: NavGroup; ops: string[]; views: ViewId[] }

export const NAV: NavItem[] = [
  { id: 'home', path: '/', label: 'nav.home', icon: 'overview', group: 'operate', ops: [], views: ['analyst', 'developer', 'executive'] },
  { id: 'devices', path: '/devices', label: 'nav.devices', icon: 'agents', group: 'operate', ops: ['listDevices'], views: ['analyst', 'developer'] },
  { id: 'sessions', path: '/sessions', label: 'nav.sessions', icon: 'sessions', group: 'operate', ops: ['listEvents'], views: ['developer'] },
  { id: 'approvals', path: '/approvals', label: 'nav.approvals', icon: 'approvals', group: 'operate', ops: ['listApprovals'], views: ['analyst', 'developer'] },
  { id: 'events', path: '/events', label: 'nav.events', icon: 'live', group: 'operate', ops: ['listEvents'], views: ['analyst'] },
  { id: 'alerts', path: '/alerts', label: 'nav.alerts', icon: 'threats', group: 'operate', ops: ['listEvents'], views: ['analyst'] },
  { id: 'hunt', path: '/hunt', label: 'nav.hunt', icon: 'timeline', group: 'endpoint', ops: ['hunt'], views: ['analyst'] },
  { id: 'quarantine', path: '/quarantine', label: 'nav.quarantine', icon: 'files', group: 'endpoint', ops: ['listQuarantine'], views: ['analyst'] },
  { id: 'ransomware', path: '/ransomware', label: 'nav.ransomware', icon: 'threats', group: 'endpoint', ops: ['listRansomwareIncidents'], views: ['analyst'] },
  { id: 'vulnerabilities', path: '/vulnerabilities', label: 'nav.vulnerabilities', icon: 'mcp', group: 'endpoint', ops: ['listVulnerabilities'], views: ['analyst'] },
  { id: 'checks', path: '/checks', label: 'nav.checks', icon: 'health', group: 'endpoint', ops: ['getChecksSummary'], views: ['analyst'] },
  { id: 'extensions', path: '/extensions', label: 'nav.extensions', icon: 'tools', group: 'endpoint', ops: ['listBrowserExtensions'], views: ['analyst'] },
  { id: 'email', path: '/email', label: 'nav.email', icon: 'commands', group: 'endpoint', ops: ['listMailVerdicts'], views: ['analyst'] },
  { id: 'applications', path: '/applications', label: 'nav.applications', icon: 'processes', group: 'endpoint', ops: ['listAppRules'], views: ['analyst'] },
  { id: 'device-control', path: '/device-control', label: 'nav.device_control', icon: 'network', group: 'endpoint', ops: ['listDeviceControlRules'], views: ['analyst'] },
  { id: 'dlp', path: '/dlp', label: 'nav.dlp', icon: 'gate', group: 'endpoint', ops: ['listDlpRules'], views: ['analyst'] },
  { id: 'privileged', path: '/privileged', label: 'nav.privileged', icon: 'settings', group: 'endpoint', ops: ['listPrivilegedMode'], views: ['analyst'] },
  { id: 'policies', path: '/policies', label: 'nav.policies', icon: 'policies', group: 'govern', ops: ['listPolicies'], views: ['analyst'] },
  { id: 'audit', path: '/audit', label: 'nav.audit', icon: 'audit', group: 'govern', ops: ['listAudit'], views: ['analyst'] },
  { id: 'consent', path: '/consent', label: 'nav.consent', icon: 'gate', group: 'govern', ops: ['listConsents'], views: ['analyst'] },
  { id: 'escalations', path: '/escalations', label: 'nav.escalations', icon: 'health', group: 'govern', ops: ['listEscalations'], views: ['analyst'] },
  { id: 'backups', path: '/backups', label: 'nav.backups', icon: 'files', group: 'govern', ops: ['listBackups'], views: ['analyst'] },
  { id: 'enrolment', path: '/enrolment', label: 'nav.enrolment', icon: 'network', group: 'admin', ops: ['listEnrolmentTokens'], views: ['analyst'] },
  { id: 'access', path: '/access', label: 'nav.access', icon: 'settings', group: 'admin', ops: ['listRoleBindings'], views: ['analyst'] },
  { id: 'tenants', path: '/tenants', label: 'nav.tenants', icon: 'graph', group: 'admin', ops: ['listTenants'], views: ['analyst'] },
  { id: 'onboarding', path: '/onboarding', label: 'nav.onboarding', icon: 'tools', group: 'admin', ops: ['listEnrolmentTokens'], views: ['analyst'] },
];

/** Views the person may switch to, from their roles. */
export function viewsFor(me: Pick<Me, 'roles'>): ViewId[] {
  const r = me.roles;
  const staff = r.some((x) => !['executive', 'developer'].includes(x));
  const out: ViewId[] = [];
  if (staff || r.length === 0) out.push('analyst');
  if (r.includes('developer')) out.push('developer');
  if (r.includes('executive')) out.push('executive');
  return out.length ? out : ['analyst'];
}
export function activeView(me: Pick<Me, 'roles' | 'default_view'>, chosen: string | null): ViewId {
  const allowed = viewsFor(me);
  return (allowed as string[]).includes(chosen ?? '') ? (chosen as ViewId) : (allowed as string[]).includes(me.default_view) ? me.default_view : allowed[0]!;
}
export function navFor(me: Pick<Me, 'roles' | 'permissions' | 'default_view'>, view: ViewId): NavItem[] {
  return NAV.filter((n) => n.views.includes(view) && n.ops.every((o) => can(me, o)));
}
/** A page outside the person's navigation is reached by URL: it renders a permission-denied state, never silently empty. */
export const itemFor = (path: string) => NAV.find((n) => n.path === path) ?? null;
