// Users and groups as the server exposes them: through role bindings (there is no directory route).
import type { RoleBinding } from '../types.ts';

export interface SubjectRow { subject: string; roles: string[]; scopes: string[] }
/** One row per subject with the roles and scopes it holds; `prefix` picks users (user:) or groups (group:). */
export function groupBindings(bindings: RoleBinding[], prefix: 'user:' | 'group:'): SubjectRow[] {
  const m = new Map<string, SubjectRow>();
  for (const b of bindings) {
    if (!b.subject.startsWith(prefix)) continue;
    const r = m.get(b.subject) ?? { subject: b.subject, roles: [], scopes: [] };
    if (!r.roles.includes(b.role)) r.roles.push(b.role);
    const sc = b.scope.type === 'tenant' ? 'tenant' : `${b.scope.type}:${b.scope.id}`;
    if (!r.scopes.includes(sc)) r.scopes.push(sc);
    m.set(b.subject, r);
  }
  return [...m.values()].sort((a, b) => a.subject.localeCompare(b.subject));
}
