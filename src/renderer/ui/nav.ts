// Role-based views (item 58): which view a person gets from their roles, and the navigation of each view for the
// desktop app and the web console. Pure TypeScript. The UI hiding a page is never the only control: the engine (IPC)
// and the fleet server check permissions on every call.
import type { Role } from '../../contracts/fleet.ts';

export const VIEWS = ['admin', 'analyst', 'developer', 'executive', 'employee'] as const;
export type View = (typeof VIEWS)[number];
export const VIEW_LABEL: Record<View, string> = { admin: 'Admin', analyst: 'Analyst', developer: 'Developer', executive: 'Executive', employee: 'Employee' };

const VIEW_OF: Record<Role, View> = {
  owner: 'admin', admin: 'admin', policy_admin: 'analyst', responder: 'analyst', analyst: 'analyst', auditor: 'analyst', approver: 'analyst', executive: 'executive', developer: 'developer',
};
const RANK: View[] = ['admin', 'analyst', 'executive', 'developer', 'employee'];

/** Views a person may switch between: one per role they hold; everyone has the employee view. */
export function availableViews(roles: readonly Role[]): View[] {
  const v = new Set<View>(roles.map((r) => VIEW_OF[r]));
  v.add('employee');
  return RANK.filter((x) => v.has(x));
}
/** Home and navigation come from the highest role (item 58 behaviour 6). */
export const defaultView = (roles: readonly Role[]): View => availableViews(roles)[0]!;

export interface NavItem { id: string; label: string; icon: string }
export interface NavGroup { group: string; items: NavItem[] }

const I = (id: string, label: string, icon: string): NavItem => ({ id, label, icon });
// desktop pages (src/renderer/App.tsx)
const D = {
  home: I('home', 'Home', 'overview'), overview: I('overview', 'Activity overview', 'analytics'), live: I('live', 'Live feed', 'live'), threats: I('threats', 'Incidents', 'threats'),
  timeline: I('timeline', 'Timeline', 'timeline'), agents: I('agents', 'Agents', 'agents'), sessions: I('sessions', 'Sessions', 'sessions'), graph: I('graph', 'Relationships', 'graph'),
  processes: I('processes', 'Processes', 'processes'), commands: I('commands', 'Commands', 'commands'), files: I('files', 'Files', 'files'), tools: I('tools', 'Tools', 'tools'),
  network: I('network', 'Network', 'network'), mcp: I('mcp', 'MCP and tools', 'mcp'), approvals: I('approvals', 'Approvals', 'approvals'), decisions: I('decisions', 'Gate decisions', 'gate'),
  gatePolicies: I('gate-policies', 'Gate policies', 'policies'), egress: I('network-control', 'Egress control', 'network'), policies: I('policies', 'Detection policies', 'policies'),
  analytics: I('analytics', 'Analytics', 'analytics'), reports: I('reports', 'Reports', 'files'), health: I('health', 'Health check', 'health'), audit: I('audit', 'Audit log', 'audit'),
  settings: I('settings', 'Settings', 'settings'), help: I('help', 'What is monitored', 'gate'),
  // pages that arrived with M1 to M5 (WS-A, B, D, E)
  secrets: I('secrets', 'Secrets', 'audit'), mcpTools: I('mcp-tools', 'MCP and tools', 'mcp'), packages: I('packages', 'Packages', 'files'), classification: I('classification', 'Classification', 'audit'),
  aiProviders: I('ai-providers', 'AI providers', 'network'), threatIntel: I('threat-intel', 'Threat intel', 'threats'), posture: I('posture', 'Posture', 'overview'),
  rules: I('rules', 'Rules and coverage', 'policies'), identity: I('identity', 'Identity', 'agents'), aiInventory: I('ai-inventory', 'AI inventory', 'tools'),
  notifications: I('notifications', 'Notifications', 'approvals'), siem: I('siem', 'SIEM export', 'network'), connectors: I('connectors', 'Connectors', 'mcp'),
  consent: I('consent', 'Consent', 'approvals'), escalations: I('escalations', 'Escalations', 'threats'), endpoint: I('endpoint', 'Endpoint protection', 'gate'),
  // WS-I pages
  compliance: I('compliance', 'Compliance', 'compliance'), marketplace: I('marketplace', 'Marketplace', 'marketplace'),
  // pages that arrived with M7 (WS-G)
  canaries: I('canaries', 'Canaries', 'threats'), sandbox: I('sandbox', 'Sandbox', 'gate'), usage: I('usage', 'Usage and cost', 'analytics'),
  behaviour: I('behaviour', 'Normal behaviour', 'analytics'), browser: I('browser', 'Sensitive sites', 'network'), updates: I('updates', 'Updates', 'health'),
};

export const DESKTOP_NAV: Record<View, NavGroup[]> = {
  admin: [
    { group: 'Monitor', items: [D.home, D.live, D.threats, D.timeline, D.overview] },
    { group: 'Inventory', items: [D.agents, D.sessions, D.graph, D.processes] },
    { group: 'Activity', items: [D.commands, D.files, D.tools, D.network, D.mcp] },
    { group: 'Control', items: [D.approvals, D.decisions, D.secrets, D.gatePolicies, D.egress] },
    { group: 'Supply chain', items: [D.mcpTools, D.packages, D.classification, D.aiProviders, D.threatIntel] },
    { group: 'Security', items: [D.posture, D.rules, D.identity, D.aiInventory, D.endpoint] },
    { group: 'Integrations', items: [D.notifications, D.siem, D.connectors] },
    { group: 'Safety nets', items: [D.canaries, D.sandbox, D.usage, D.behaviour, D.browser] },
    { group: 'Manage', items: [D.policies, D.analytics, D.reports, D.compliance, D.marketplace, D.health, D.updates, D.consent, D.escalations, D.audit, D.settings, D.help] },
  ],
  analyst: [
    { group: 'Investigate', items: [D.home, D.live, D.threats, D.timeline, D.sessions, D.graph] },
    { group: 'Respond', items: [D.approvals, D.decisions] },
    { group: 'Rules', items: [D.gatePolicies, D.policies, D.rules, D.audit, D.reports] },
    { group: 'Security', items: [D.posture, D.mcpTools, D.threatIntel, D.aiInventory, D.compliance, D.escalations, D.usage, D.behaviour, D.endpoint] },
    { group: 'System', items: [D.health, D.settings] },
  ],
  developer: [
    { group: 'My device', items: [D.home, D.sessions, D.approvals, D.decisions, D.endpoint] },
    { group: 'Access', items: [D.egress, D.health, D.settings] },
  ],
  executive: [{ group: 'Overview', items: [D.home, D.reports, D.analytics, D.settings] }],
  employee: [{ group: 'You', items: [D.home, D.threats, D.help, D.endpoint, D.settings] }],
};

// console pages (console/src)
const C = {
  home: I('home', 'Home', 'overview'), activity: I('activity', 'Activity', 'live'), agents: I('agents', 'Agents', 'agents'), devices: I('devices', 'Devices', 'processes'),
  policies: I('policies', 'Policies', 'policies'), approvals: I('approvals', 'Approvals', 'approvals'), incidents: I('incidents', 'Incidents', 'threats'),
  secrets: I('secrets', 'Secrets', 'gate'), mcp: I('mcp', 'MCP and tools', 'mcp'), compliance: I('compliance', 'Compliance', 'audit'), consent: I('consent', 'Consent', 'approvals'),
  reports: I('reports', 'Reports', 'files'), onboarding: I('onboarding', 'Onboarding', 'health'), settings: I('settings', 'Settings', 'settings'), mine: I('my-devices', 'My devices', 'processes'),
  help: I('help', 'What is monitored', 'gate'),
};
export const CONSOLE_NAV: Record<View, NavGroup[]> = {
  admin: [{ group: 'Console', items: [C.home, C.activity, C.agents, C.devices, C.policies, C.approvals, C.incidents, C.secrets, C.mcp, C.compliance, C.consent, C.reports, C.onboarding, C.settings] }],
  analyst: [{ group: 'Console', items: [C.home, C.activity, C.incidents, C.approvals, C.policies, C.devices, C.agents, C.mcp, C.settings] }],
  developer: [{ group: 'Console', items: [C.home, C.mine, C.approvals, C.settings] }],
  executive: [{ group: 'Console', items: [C.home, C.reports, C.compliance, C.settings] }],
  employee: [{ group: 'Console', items: [C.home, C.consent, C.help, C.settings] }],
};

export const navIds = (nav: NavGroup[]) => nav.flatMap((g) => g.items.map((i) => i.id));
/** A page id is allowed in a view when its navigation lists it (deep links into other pages show permission denied). */
export const viewAllows = (nav: Record<View, NavGroup[]>, view: View, page: string) => navIds(nav[view]).includes(page);
/** The minimum role named on a permission-denied page for a page outside the current view. */
export function requiredRoleFor(page: string): Role {
  if (page === 'reports') return 'executive';
  if (['policies', 'gate-policies'].includes(page)) return 'policy_admin';
  if (['settings', 'onboarding', 'secrets', 'consent', 'devices', 'audit', 'packages', 'classification', 'ai-providers', 'identity', 'notifications', 'siem', 'connectors', 'escalations', 'marketplace', 'compliance', 'canaries', 'sandbox', 'browser', 'updates'].includes(page)) return 'admin';
  return 'analyst';
}
