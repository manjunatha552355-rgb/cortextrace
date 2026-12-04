// Wire types of the fleet API as the console uses them: inferred from the frozen contract (type-only imports, erased at build).
import type { z } from 'zod';
import type * as C from '../../src/contracts/fleet.ts';
import type { eventSchema, Severity } from '../../src/core/schema.ts';

export type { Severity };
export type Role = (typeof C.ROLES)[number];
export type Device = z.infer<typeof C.deviceSchema>;
export type EnrolmentToken = z.infer<typeof C.enrolmentToken>;
export type PolicySummary = z.infer<typeof C.policySummary>;
export type PolicyVersion = z.infer<typeof C.policyVersion>;
export type PolicySaveResult = z.infer<typeof C.policySaveResult>;
export type PolicyTestResult = z.infer<typeof C.policyTestResult>;
export type BundleSummary = z.infer<typeof C.bundleSummary>;
export type BundleStatus = z.infer<typeof C.bundleStatus>;
export type Command = z.infer<typeof C.commandSchema>;
export type AgentEvent = z.infer<typeof eventSchema>;
export type Approval = z.infer<typeof C.approvalSchema>;
export type AuditEntry = z.infer<typeof C.auditEntryWire>;
export type AuditVerify = z.infer<typeof C.auditVerifyResult>;
export type Me = z.infer<typeof C.meSchema>;
export type Tenant = z.infer<typeof C.tenantSchema>;
export type RoleBinding = z.infer<typeof C.roleBinding>;
export type CustomRole = z.infer<typeof C.customRoleSchema>;
export type ConsentView = z.infer<typeof C.consentView>;
export type Escalation = z.infer<typeof C.escalationSchema>;
export type BackupRun = z.infer<typeof C.backupRun>;
export type LegalHold = z.infer<typeof C.legalHold>;
export type DashboardSummary = z.infer<typeof C.dashboardSummary>;
export type QueryResponse = z.infer<typeof C.queryResponse>;
export interface Page<T> { items: T[]; next_cursor: string | null }
