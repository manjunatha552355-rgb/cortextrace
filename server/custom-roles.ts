// Custom roles (item 19): a named list of permissions, where a permission is a route operation (`op`) of the frozen
// route table, so a custom role can only ever grant what an existing route offers. An `effect: 'deny'` role removes
// operations from everything else the user has (spec edge case: union of roles, except explicit deny roles).
// Bound with role = `custom:<role_id>` in role_bindings. The CRUD routes (/v2/roles, decision WSC-19) are served by
// roleHandlers(); the `custom:` value in the role-binding body is not in the contract, so binding is a service call.
import { FLEET_ROUTES } from '../src/contracts/fleet.ts';
import { ApiError, bindingsFor, notFound, reply, type Handler, type Principal } from './app.ts';
import { randomId } from './crypto.ts';
import type { Db, Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';

/**
 * Operations a custom role may contain: routes a signed-in person can call, excluding everything that manages identity
 * (role bindings, API keys, tenants, break-glass) and owner-only routes. A custom role can therefore never be used to
 * hand out the ability to grant roles: no privilege escalation by role design.
 */
export const ASSIGNABLE_OPS: ReadonlySet<string> = new Set(
  FLEET_ROUTES.filter((r) => r.auth.includes('user') && r.tag !== 'auth' && r.tag !== 'tenants' && !(r.roles.length === 1 && r.roles[0] === 'owner') && r.op !== 'stream').map((r) => r.op),
);

/** Operations only an owner or admin may call: a deny role over these must never take them from every administrator. */
const ADMIN_ONLY: ReadonlySet<string> = new Set(FLEET_ROUTES.filter((r) => ASSIGNABLE_OPS.has(r.op) && r.roles.length > 0 && r.roles.every((x) => x === 'owner' || x === 'admin')).map((r) => r.op));

/**
 * Item 19 edge case: the tenant always keeps an administrator. An owner/admin subject is neutralised when a deny role
 * bound to it (for a person: to them or to a group they are in, by SCIM) takes away an admin-only operation. Throws
 * 409 (rolling the surrounding transaction back) when no enabled administrator is left unaffected.
 */
async function assertAdminRemains(q: Q): Promise<void> {
  const admins = (await q<{ subject: string }>(`SELECT DISTINCT subject FROM role_bindings WHERE role IN ('owner','admin')`)).map((r) => r.subject);
  const denies = await q<{ subject: string; permissions: string[] }>(`SELECT b.subject, c.permissions FROM role_bindings b JOIN custom_roles c ON b.role = 'custom:' || c.role_id WHERE c.effect = 'deny' AND c.deleted_at IS NULL`);
  const takes = (perms: string[]) => perms.some((p) => ADMIN_ONLY.has(p));
  for (const subject of admins) {
    if (subject.startsWith('user:')) {
      const uid = subject.slice(5);
      const u = (await q<{ disabled: boolean }>('SELECT disabled FROM users WHERE user_id = $1', [uid]))[0];
      if (!u || u.disabled) continue;
      if (!takes((await bindingsFor(q, uid, [])).denied_ops)) return;
    } else if (!denies.some((d) => d.subject === subject && takes(d.permissions))) return;
  }
  throw new ApiError(409, 'conflict', 'this change would leave the tenant without an administrator who can still use every admin operation');
}

export interface CustomRole { role_id: string; name: string; effect: 'allow' | 'deny'; permissions: string[]; created_by: string; created_at: number; updated_at: number }
const view = (r: Record<string, any>): CustomRole => ({ role_id: r.role_id, name: r.name, effect: r.effect, permissions: r.permissions, created_by: r.created_by, created_at: Number(r.created_at), updated_at: Number(r.updated_at) });
const NAME = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/;

function check(name: string, effect: string, permissions: string[]) {
  if (!NAME.test(name)) throw new ApiError(422, 'validation_failed', 'role name must be 1-64 letters, digits, space, dash, dot or underscore');
  if (effect !== 'allow' && effect !== 'deny') throw new ApiError(422, 'validation_failed', 'effect must be allow or deny');
  if (!permissions.length || permissions.length > 200) throw new ApiError(422, 'validation_failed', 'a role needs 1 to 200 permissions');
  const bad = permissions.filter((p) => !ASSIGNABLE_OPS.has(p));
  if (bad.length) throw new ApiError(422, 'validation_failed', `not assignable permissions: ${bad.slice(0, 5).join(', ')}`);
  if (['owner', 'admin', 'policy_admin', 'responder', 'analyst', 'approver', 'auditor', 'executive', 'developer'].includes(name.toLowerCase())) throw new ApiError(409, 'conflict', 'that name is a built-in role');
}

export async function createRole(db: Db, tenantId: string, by: string, b: { name: string; effect?: 'allow' | 'deny'; permissions: string[] }, now: number): Promise<CustomRole> {
  const effect = b.effect ?? 'allow';
  const perms = [...new Set(b.permissions)].sort();
  check(b.name, effect, perms);
  return db.tx(tenantId, async (q) => {
    const id = randomId('cr_');
    try { await q('INSERT INTO custom_roles (role_id, name, effect, permissions, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$6)', [id, b.name, effect, JSON.stringify(perms), by, now]); }
    catch (e) { if ((e as { code?: string }).code === '23505') throw new ApiError(409, 'conflict', 'a role with that name exists'); throw e; }
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: null, via: 'fleet' }, action: 'role.created', category: 'identity', target: id, subject: b.name, tenant_id: tenantId, after: { name: b.name, effect, permissions: perms } });
    return view((await q('SELECT * FROM custom_roles WHERE role_id = $1', [id]))[0]!);
  });
}

export async function updateRole(db: Db, tenantId: string, by: string, roleId: string, b: { name?: string; effect?: 'allow' | 'deny'; permissions?: string[] }, now: number): Promise<CustomRole> {
  return db.tx(tenantId, async (q) => {
    const cur = (await q('SELECT * FROM custom_roles WHERE role_id = $1 AND deleted_at IS NULL', [roleId]))[0];
    if (!cur) throw notFound('role not found');
    const next = { name: b.name ?? cur.name, effect: b.effect ?? cur.effect, permissions: b.permissions ? [...new Set(b.permissions)].sort() : cur.permissions };
    check(next.name, next.effect, next.permissions);
    await q('UPDATE custom_roles SET name = $2, effect = $3, permissions = $4, updated_at = $5 WHERE role_id = $1', [roleId, next.name, next.effect, JSON.stringify(next.permissions), now]);
    await assertAdminRemains(q);
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: null, via: 'fleet' }, action: 'role.updated', category: 'identity', target: roleId, subject: next.name, tenant_id: tenantId,
      before: { name: cur.name, effect: cur.effect, permissions: cur.permissions }, after: next });
    return view((await q('SELECT * FROM custom_roles WHERE role_id = $1', [roleId]))[0]!);
  });
}

/** Soft delete: bindings to it stop granting anything at once (bindingsFor ignores deleted roles) and are removed. */
export async function deleteRole(db: Db, tenantId: string, by: string, roleId: string, now: number): Promise<void> {
  await db.tx(tenantId, async (q) => {
    const cur = (await q('UPDATE custom_roles SET deleted_at = $2 WHERE role_id = $1 AND deleted_at IS NULL RETURNING name', [roleId, now]))[0];
    if (!cur) throw notFound('role not found');
    await q('DELETE FROM role_bindings WHERE role = $1', [`custom:${roleId}`]);
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: null, via: 'fleet' }, action: 'role.deleted', category: 'identity', target: roleId, subject: cur.name, tenant_id: tenantId });
  });
}

export async function listRoles(db: Db, tenantId: string): Promise<CustomRole[]> {
  return (await db.tx(tenantId, (q) => q('SELECT * FROM custom_roles WHERE deleted_at IS NULL ORDER BY name'))).map(view);
}

/**
 * Privilege-escalation guard (WSC-29): a person may only bind an allow role whose operations they can call themselves
 * (through a built-in role or a custom role of their own, and not denied). Built-in roles keep their own rule in the
 * createRoleBinding handler (only an owner hands out owner or admin).
 */
export function holdsOp(p: Extract<Principal, { kind: 'user' }>, op: string): boolean {
  if (p.denied_ops.includes(op)) return false;
  const r = FLEET_ROUTES.find((x) => x.op === op);
  return p.custom_ops.includes(op) || !!r && r.roles.some((x) => p.roles.includes(x));
}

/** Binds a custom role to `user:<id>` or `group:<name>`; scoped like built-in roles. Audited. */
export async function bindCustomRole(db: Db, tenantId: string, by: string, roleId: string, subject: string, scope: { type: 'tenant' | 'device_group' | 'business_unit'; id: string | null }, now: number): Promise<string> {
  if (!/^(user|group):.+$/.test(subject)) throw new ApiError(422, 'validation_failed', 'subject must be user:<id> or group:<name>');
  if (scope.type !== 'tenant' && !scope.id) throw new ApiError(422, 'validation_failed', 'scope.id is required for a group or business unit scope');
  return db.tx(tenantId, async (q) => {
    if (!(await q('SELECT 1 FROM custom_roles WHERE role_id = $1 AND deleted_at IS NULL', [roleId]))[0]) throw notFound('role not found');
    const id = randomId('rb_');
    await q('INSERT INTO role_bindings (binding_id, subject, role, scope_type, scope_id, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)', [id, subject, `custom:${roleId}`, scope.type, scope.type === 'tenant' ? null : scope.id, by, now]);
    await assertAdminRemains(q);
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: null, via: 'fleet' }, action: 'role_binding.created', category: 'identity', target: id, subject, tenant_id: tenantId, after: { role: `custom:${roleId}`, scope } });
    return id;
  });
}

const roleRow = (r: Record<string, any>) => view(r);
export function roleHandlers(): Record<string, Handler> {
  const user = (ctx: Parameters<Handler>[0]) => {
    if (ctx.principal.kind !== 'user') throw new ApiError(403, 'forbidden', 'this route needs a signed-in person');
    return ctx.principal;
  };
  return {
    async listRoles(ctx) {
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM custom_roles WHERE deleted_at IS NULL AND role_id > $1 ORDER BY role_id LIMIT $2', [ctx.query.cursor ?? '', limit + 1]);
      return { items: rows.slice(0, limit).map(roleRow), next_cursor: rows.length > limit ? rows[limit - 1]!.role_id : null };
    },
    async createRole(ctx) { return reply(201, await createRole(ctx.app.db, ctx.principal.tenant_id, user(ctx).user_id, ctx.body, ctx.app.now())); },
    async updateRole(ctx) {
      if (ctx.body.name === undefined && ctx.body.effect === undefined && ctx.body.permissions === undefined) throw new ApiError(422, 'validation_failed', 'nothing to change');
      return updateRole(ctx.app.db, ctx.principal.tenant_id, user(ctx).user_id, ctx.params.id!, ctx.body, ctx.app.now());
    },
    async deleteRole(ctx) { await deleteRole(ctx.app.db, ctx.principal.tenant_id, user(ctx).user_id, ctx.params.id!, ctx.app.now()); return null; },
  };
}
