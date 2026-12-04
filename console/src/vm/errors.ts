// Fleet API failures as the console understands them, and the screen state each one maps to.
import type { Role } from '../types.ts';
import { ct } from '../strings.ts';

export class ApiFailure extends Error {
  /** HTTP status; 0 when the server could not be reached */
  readonly status: number;
  readonly code: string;
  /** X-Request-Id of the failing request: the support log ID shown to the user */
  readonly supportId: string;
  constructor(status: number, code: string, message: string, supportId: string) { super(message); this.status = status; this.code = code; this.supportId = supportId; }
}

export type FailureState =
  | { kind: 'offline' }
  | { kind: 'unauthenticated' }
  | { kind: 'step_up' }
  | { kind: 'unavailable' }
  | { kind: 'permission_denied'; required_role: Role }
  | { kind: 'error'; message: string; support_id: string };

const ROLE_NAMES = ['owner', 'admin', 'policy_admin', 'responder', 'analyst', 'approver', 'auditor', 'executive', 'developer'] as const;
/** The server names the roles it wants ("needs one of the roles: owner, admin, auditor"); show the most specific one. */
export function roleFromForbidden(message: string): Role {
  const named = ROLE_NAMES.filter((r) => new RegExp(`\\b${r}\\b`).test(message));
  const specific = named.filter((r) => r !== 'owner' && r !== 'admin');
  return (specific[specific.length - 1] ?? named[named.length - 1] ?? 'admin') as Role;
}

export function classify(e: unknown, fallbackRole: Role = 'admin'): FailureState {
  if (!(e instanceof ApiFailure)) return { kind: 'error', message: ct('err.generic'), support_id: '-' };
  if (e.status === 0) return { kind: 'offline' };
  if (e.code === 'step_up_required') return { kind: 'step_up' };
  if (e.status === 401) return { kind: 'unauthenticated' };
  if (e.status === 503 && e.code === 'unavailable') return { kind: 'unavailable' };
  if (e.status === 403) return { kind: 'permission_denied', required_role: /roles?:/.test(e.message) ? roleFromForbidden(e.message) : fallbackRole };
  return { kind: 'error', message: e.status === 404 ? ct('err.not_found') : e.message, support_id: e.supportId };
}
