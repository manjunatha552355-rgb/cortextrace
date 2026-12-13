// Which operation needs which role, for permission-denied states and role-based navigation (item 58).
// The server enforces every permission on every call; this table only decides what to show and what to name in the
// permission-denied state. tests/console-vm.test.ts checks every role named here against the frozen route table.
import type { Me, Role } from '../types.ts';

/** The nine built-in roles (the contract's ROLES; tests/console-vm.test.ts keeps the two lists equal, so the browser bundle need not import the contract). */
export const ROLE_IDS: Role[] = ['owner', 'admin', 'policy_admin', 'responder', 'analyst', 'approver', 'auditor', 'executive', 'developer'];

/** The most specific role that opens each operation the console calls. */
export const OP_ROLE: Record<string, Role> = {
  listDevices: 'analyst', getDevice: 'analyst', listEvents: 'analyst', query: 'analyst', getEvent: 'analyst', listPolicies: 'analyst', listPolicyVersions: 'analyst', getBundleStatus: 'analyst',
  testPolicy: 'policy_admin', createPolicies: 'policy_admin', promotePolicy: 'policy_admin', rollbackPolicy: 'policy_admin', buildBundle: 'policy_admin', rolloutBundle: 'policy_admin', rollbackBundle: 'policy_admin',
  createCommand: 'responder', createDeviceAction: 'responder', approveCommand: 'responder', cancelCommand: 'responder',
  issueUninstallToken: 'admin', revokeDevice: 'admin', createEnrolmentToken: 'admin', listEnrolmentTokens: 'admin',
  listApprovals: 'approver', getApproval: 'approver', approve: 'approver', deny: 'approver', askInfo: 'approver', delegateApproval: 'approver', approvalMetrics: 'analyst',
  listIncidents: 'analyst', getIncident: 'analyst', updateIncident: 'analyst', addIncidentNote: 'analyst', incidentReport: 'analyst', incidentAction: 'responder', mergeIncidents: 'responder', splitIncident: 'responder',
  listAudit: 'auditor', verifyAudit: 'auditor', exportAudit: 'auditor', listConsents: 'auditor', listBackups: 'auditor', listLegalHolds: 'auditor', listEscalations: 'responder',
  listRoleBindings: 'admin', createRoleBinding: 'admin', deleteRoleBinding: 'admin', listRoles: 'admin', createRole: 'admin', updateRole: 'admin', deleteRole: 'admin',
  hunt: 'analyst', listQuarantine: 'analyst', restoreQuarantine: 'responder', listRansomwareIncidents: 'analyst', restoreDeviceFiles: 'responder', killDeviceProcess: 'responder', getDeviceSensor: 'analyst', listDeviceChecks: 'analyst', getChecksSummary: 'analyst', getDeviceProcesses: 'analyst',
  listAppRules: 'analyst', createAppRule: 'policy_admin', updateAppRule: 'policy_admin', deleteAppRule: 'policy_admin', listDeviceControlRules: 'analyst', createDeviceControlRule: 'policy_admin', updateDeviceControlRule: 'policy_admin', deleteDeviceControlRule: 'policy_admin',
  listDlpRules: 'analyst', createDlpRule: 'policy_admin', updateDlpRule: 'policy_admin', deleteDlpRule: 'policy_admin', getAppAudit: 'analyst', listDlpEvents: 'analyst', listVulnerabilities: 'analyst', importAdvisories: 'admin', getFeedStatus: 'analyst',
  listBrowserExtensions: 'analyst', setExtensionStatus: 'policy_admin', listMailVerdicts: 'analyst', getMailSummary: 'analyst', listPrivilegedMode: 'analyst', setPrivilegedMode: 'admin',
  listTenants: 'owner', createTenant: 'owner', listApiKeys: 'admin', createApiKey: 'admin', revokeApiKey: 'admin',
  verifyBackup: 'auditor', acknowledgeEscalation: 'responder', resolveEscalation: 'responder', createLegalHold: 'auditor', releaseLegalHold: 'admin', getDashboardSummary: 'executive', getMe: 'developer', switchTenant: 'developer',
};
export const requiredRole = (op: string): Role => OP_ROLE[op] ?? 'admin';
/** `permissions` of GET /v2/me are operation ids; a person may call an op when it is listed. */
export const can = (me: Pick<Me, 'permissions'> | null, op: string): boolean => !!me && me.permissions.includes(op);
export const canAny = (me: Pick<Me, 'permissions'> | null, ops: string[]): boolean => ops.some((o) => can(me, o));
