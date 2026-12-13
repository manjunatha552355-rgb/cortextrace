// SCIM 2.0 user and group provisioning (item 19, RFC 7643/7644 subset: Users, Groups, filter `eq`, PATCH add/remove/replace).
// Roles do not travel in SCIM: groups provisioned here become `group:<displayName>` subjects, and the existing role
// bindings (and OIDC group mapping) decide what a group may do; membership is evaluated on every request, so a removal
// takes effect on the user's next call. Deprovisioning (active=false or DELETE) disables the user and revokes every
// console session at once (spec: within 5 minutes). Users are never hard-deleted: audit entries keep referring to them.
// /scim/v2/* is served by `App.scim` (app.ts) with an admin-scope API key that an owner created; it speaks SCIM's own
// media type and errors, so it is not in the /v2 route table. `handleScim` is the transport-free dispatcher.
import { ApiError } from './app.ts';
import { randomId } from './crypto.ts';
import type { Db, Q } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { BREAK_GLASS_USER } from './break-glass.ts';

const USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
const GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';
const PATCH_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

export class ScimError extends Error {
  status: number; scimType?: string;
  constructor(status: number, message: string, scimType?: string) { super(message); this.status = status; this.scimType = scimType; }
}
const SYS = (by: string) => ({ type: 'system' as const, id: `scim:${by}`, role: null, via: 'scim' });
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;

const userDoc = (r: Record<string, any>) => ({
  schemas: [USER_SCHEMA], id: r.user_id, externalId: r.external_id ?? undefined, userName: r.email, displayName: r.name ?? undefined,
  name: r.name ? { formatted: r.name } : undefined, emails: [{ value: r.email, primary: true }], active: !r.disabled,
  meta: { resourceType: 'User', created: new Date(Number(r.created_at)).toISOString(), lastModified: new Date(Number(r.updated_at)).toISOString() },
});
const groupDoc = (r: Record<string, any>, members: string[]) => ({
  schemas: [GROUP_SCHEMA], id: r.group_id, externalId: r.external_id ?? undefined, displayName: r.display_name, members: members.map((m) => ({ value: m })),
  meta: { resourceType: 'Group', created: new Date(Number(r.created_at)).toISOString(), lastModified: new Date(Number(r.updated_at)).toISOString() },
});

/** `userName eq "x"` / `externalId eq "x"` / `displayName eq "x"`: the filters IdPs actually send. Anything else is a 400. */
function parseFilter(f: string | undefined, allowed: string[]): { attr: string; value: string } | null {
  if (!f) return null;
  const m = /^\s*(\w+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$/i.exec(f);
  if (!m || !allowed.includes(m[1]!)) throw new ScimError(400, 'unsupported filter; only eq on ' + allowed.join(', ') + ' is supported', 'invalidFilter');
  return { attr: m[1]!, value: m[2]!.replace(/\\(.)/g, '$1') };
}

async function revokeSessions(q: Q, userId: string, now: number) { await q('UPDATE console_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL', [userId, now]); }

function guard(userId: string) { if (userId === BREAK_GLASS_USER) throw new ScimError(403, 'the break-glass account is not managed by SCIM', 'mutability'); }

export class ScimService {
  private db: Db;
  private tenant: string;
  private by: string;
  private now: () => number;
  constructor(db: Db, tenantId: string, by: string, now: () => number = Date.now) { this.db = db; this.tenant = tenantId; this.by = by; this.now = now; }

  private tx<T>(fn: (q: Q, audit: ReturnType<typeof pgConfigStore>['appendAudit']) => Promise<T>) { return this.db.tx(this.tenant, (q) => fn(q, (i) => pgConfigStore(q, this.tenant).appendAudit(i))); }

  // ---------- users ----------
  async createUser(b: Record<string, any>) {
    const email = String(b.userName ?? b.emails?.[0]?.value ?? '').trim().toLowerCase();
    if (!EMAIL.test(email)) throw new ScimError(400, 'userName must be an email address', 'invalidValue');
    const name = (b.displayName ?? b.name?.formatted ?? [b.name?.givenName, b.name?.familyName].filter(Boolean).join(' ')) || null;
    const now = this.now();
    return this.tx(async (q, audit) => {
      const ex = (await q('SELECT * FROM users WHERE lower(email) = $1', [email]))[0];
      if (ex) {
        if (ex.user_id === BREAK_GLASS_USER) throw new ScimError(409, 'user exists', 'uniqueness');
        if (ex.scim_managed) throw new ScimError(409, 'a user with this userName already exists', 'uniqueness');
        // an account created by hand (invitation) is adopted by the IdP's record; its roles stay as they are
        await q('UPDATE users SET scim_managed = true, external_id = $2, name = COALESCE($3, name), disabled = $4, updated_at = $5 WHERE user_id = $1', [ex.user_id, b.externalId ?? null, name, b.active === false, now]);
        await audit({ actor: SYS(this.by), action: 'scim.user_adopted', category: 'identity', target: ex.user_id, subject: email, tenant_id: this.tenant });
        return userDoc((await q('SELECT * FROM users WHERE user_id = $1', [ex.user_id]))[0]!);
      }
      const id = randomId('u_');
      await q('INSERT INTO users (user_id, email, name, external_id, scim_managed, disabled, created_at, updated_at, created_by) VALUES ($1,$2,$3,$4,true,$5,$6,$6,$7)', [id, email, name, b.externalId ?? null, b.active === false, now, `scim:${this.by}`]);
      await audit({ actor: SYS(this.by), action: 'scim.user_created', category: 'identity', target: id, subject: email, tenant_id: this.tenant, after: { externalId: b.externalId ?? null, active: b.active !== false } });
      return userDoc((await q('SELECT * FROM users WHERE user_id = $1', [id]))[0]!);
    });
  }

  async getUser(id: string) {
    const r = (await this.db.tx(this.tenant, (q) => q('SELECT * FROM users WHERE user_id = $1', [id])))[0];
    if (!r || r.user_id === BREAK_GLASS_USER) throw new ScimError(404, 'user not found');
    return userDoc(r);
  }

  async listUsers(o: { filter?: string; startIndex?: number; count?: number } = {}) {
    const f = parseFilter(o.filter, ['userName', 'externalId']);
    const start = Math.max(1, o.startIndex ?? 1), count = Math.min(200, Math.max(0, o.count ?? 100));
    const col = f?.attr === 'externalId' ? 'external_id' : 'lower(email)';
    const rows = await this.db.tx(this.tenant, (q) => q(`SELECT * FROM users WHERE user_id <> $1 ${f ? `AND ${col} = $2` : ''} ORDER BY created_at, user_id`, f ? [BREAK_GLASS_USER, f.attr === 'userName' ? f.value.toLowerCase() : f.value] : [BREAK_GLASS_USER]));
    return { schemas: [LIST_SCHEMA], totalResults: rows.length, startIndex: start, itemsPerPage: Math.min(count, Math.max(0, rows.length - (start - 1))), Resources: rows.slice(start - 1, start - 1 + count).map(userDoc) };
  }

  private async applyUser(id: string, ch: { email?: string; name?: string | null; externalId?: string | null; active?: boolean }, action: string) {
    guard(id);
    const now = this.now();
    return this.tx(async (q, audit) => {
      const cur = (await q('SELECT * FROM users WHERE user_id = $1', [id]))[0];
      if (!cur) throw new ScimError(404, 'user not found');
      if (ch.email !== undefined) {
        if (!EMAIL.test(ch.email)) throw new ScimError(400, 'userName must be an email address', 'invalidValue');
        const clash = (await q('SELECT 1 FROM users WHERE lower(email) = $1 AND user_id <> $2', [ch.email, id]))[0];
        if (clash) throw new ScimError(409, 'userName already used', 'uniqueness');
      }
      const next = { email: ch.email ?? cur.email, name: ch.name === undefined ? cur.name : ch.name, external_id: ch.externalId === undefined ? cur.external_id : ch.externalId, disabled: ch.active === undefined ? cur.disabled : !ch.active };
      await q('UPDATE users SET email = $2, name = $3, external_id = $4, disabled = $5, updated_at = $6 WHERE user_id = $1', [id, next.email, next.name, next.external_id, next.disabled, now]);
      if (next.disabled && !cur.disabled) {
        await revokeSessions(q, id, now);
        await audit({ actor: SYS(this.by), action: 'scim.user_deprovisioned', category: 'identity', target: id, subject: next.email, tenant_id: this.tenant, reason: 'disabled by the identity provider; sessions revoked' });
      } else if (!next.disabled && cur.disabled) {
        await audit({ actor: SYS(this.by), action: 'scim.user_reactivated', category: 'identity', target: id, subject: next.email, tenant_id: this.tenant });
      } else await audit({ actor: SYS(this.by), action, category: 'identity', target: id, subject: next.email, tenant_id: this.tenant });
      return userDoc((await q('SELECT * FROM users WHERE user_id = $1', [id]))[0]!);
    });
  }

  replaceUser(id: string, b: Record<string, any>) {
    const email = String(b.userName ?? '').trim().toLowerCase();
    return this.applyUser(id, { email, name: b.displayName ?? b.name?.formatted ?? null, externalId: b.externalId ?? null, active: b.active !== false }, 'scim.user_replaced');
  }

  patchUser(id: string, b: Record<string, any>) {
    const ch: Parameters<ScimService['applyUser']>[1] = {};
    for (const op of patchOps(b)) {
      const path = (op.path ?? '').toLowerCase();
      const vals: Record<string, any> = path ? { [path]: op.value } : Object.fromEntries(Object.entries((op.value ?? {}) as Record<string, unknown>).map(([k, v]) => [k.toLowerCase(), v]));
      for (const [k, v] of Object.entries(vals)) {
        if (k === 'active') ch.active = v === true || String(v).toLowerCase() === 'true';
        else if (k === 'username') ch.email = String(v).trim().toLowerCase();
        else if (k === 'displayname' || k === 'name.formatted') ch.name = v == null ? null : String(v);
        else if (k === 'externalid') ch.externalId = v == null ? null : String(v);
        else throw new ScimError(400, `attribute ${k} cannot be patched`, 'mutability');
      }
    }
    return this.applyUser(id, ch, 'scim.user_patched');
  }

  /** DELETE: deprovision (disable and revoke sessions). The row stays for audit references. */
  async deleteUser(id: string) { await this.applyUser(id, { active: false }, 'scim.user_deleted'); }

  // ---------- groups ----------
  private async members(q: Q, groupId: string) { return (await q<{ user_id: string }>('SELECT user_id FROM scim_group_members WHERE group_id = $1 ORDER BY user_id', [groupId])).map((r) => r.user_id); }

  private async setMembers(q: Q, groupId: string, ids: string[]) {
    for (const id of ids) { guard(id); if (!(await q('SELECT 1 FROM users WHERE user_id = $1', [id]))[0]) throw new ScimError(400, `member ${id} is not a known user`, 'invalidValue'); }
    for (const id of ids) await q('INSERT INTO scim_group_members (group_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING', [groupId, id]);
  }

  async createGroup(b: Record<string, any>) {
    const name = String(b.displayName ?? '').trim();
    if (!name || name.length > 200 || /[\r\n]/.test(name)) throw new ScimError(400, 'displayName is required', 'invalidValue');
    const now = this.now();
    return this.tx(async (q, audit) => {
      if ((await q('SELECT 1 FROM scim_groups WHERE display_name = $1', [name]))[0]) throw new ScimError(409, 'group exists', 'uniqueness');
      const id = randomId('g_');
      await q('INSERT INTO scim_groups (group_id, display_name, external_id, created_at, updated_at) VALUES ($1,$2,$3,$4,$4)', [id, name, b.externalId ?? null, now]);
      await this.setMembers(q, id, (b.members ?? []).map((m: { value: string }) => String(m.value)));
      await audit({ actor: SYS(this.by), action: 'scim.group_created', category: 'identity', target: id, subject: name, tenant_id: this.tenant, after: { members: (b.members ?? []).length } });
      return groupDoc((await q('SELECT * FROM scim_groups WHERE group_id = $1', [id]))[0]!, await this.members(q, id));
    });
  }

  async getGroup(id: string) {
    return this.db.tx(this.tenant, async (q) => {
      const g = (await q('SELECT * FROM scim_groups WHERE group_id = $1', [id]))[0];
      if (!g) throw new ScimError(404, 'group not found');
      return groupDoc(g, await this.members(q, id));
    });
  }

  async listGroups(o: { filter?: string; startIndex?: number; count?: number } = {}) {
    const f = parseFilter(o.filter, ['displayName']);
    const start = Math.max(1, o.startIndex ?? 1), count = Math.min(200, Math.max(0, o.count ?? 100));
    return this.db.tx(this.tenant, async (q) => {
      const rows = await q(`SELECT * FROM scim_groups ${f ? 'WHERE display_name = $1' : ''} ORDER BY created_at, group_id`, f ? [f.value] : []);
      const page = rows.slice(start - 1, start - 1 + count);
      return { schemas: [LIST_SCHEMA], totalResults: rows.length, startIndex: start, itemsPerPage: page.length, Resources: await Promise.all(page.map(async (g) => groupDoc(g, await this.members(q, g.group_id)))) };
    });
  }

  private async changeGroup(id: string, action: string, fn: (q: Q, g: Record<string, any>) => Promise<Record<string, unknown>>) {
    const now = this.now();
    return this.tx(async (q, audit) => {
      const g = (await q('SELECT * FROM scim_groups WHERE group_id = $1', [id]))[0];
      if (!g) throw new ScimError(404, 'group not found');
      const detail = await fn(q, g);
      await q('UPDATE scim_groups SET updated_at = $2 WHERE group_id = $1', [id, now]);
      await audit({ actor: SYS(this.by), action, category: 'identity', target: id, subject: (detail.name as string | undefined) ?? g.display_name, tenant_id: this.tenant, after: detail });
      const after = (await q('SELECT * FROM scim_groups WHERE group_id = $1', [id]))[0];
      return after ? groupDoc(after, await this.members(q, id)) : null; // null: the group was deleted
    });
  }

  replaceGroup(id: string, b: Record<string, any>) {
    return this.changeGroup(id, 'scim.group_replaced', async (q, g) => {
      const name = String(b.displayName ?? g.display_name).trim();
      if (name !== g.display_name) {
        if ((await q('SELECT 1 FROM scim_groups WHERE display_name = $1 AND group_id <> $2', [name, id]))[0]) throw new ScimError(409, 'group exists', 'uniqueness');
        await q('UPDATE scim_groups SET display_name = $2 WHERE group_id = $1', [id, name]);
      }
      await q('DELETE FROM scim_group_members WHERE group_id = $1', [id]);
      await this.setMembers(q, id, (b.members ?? []).map((m: { value: string }) => String(m.value)));
      return { name, members: (b.members ?? []).length };
    });
  }

  patchGroup(id: string, b: Record<string, any>) {
    return this.changeGroup(id, 'scim.group_patched', async (q, g) => {
      const added: string[] = [], removed: string[] = [];
      for (const op of patchOps(b)) {
        const kind = String(op.op).toLowerCase();
        const path = (op.path ?? '').toLowerCase();
        if (path === 'displayname' || (!path && (op.value as Record<string, unknown> | undefined)?.displayName)) {
          const name = String(path ? op.value : (op.value as Record<string, string>).displayName).trim();
          if ((await q('SELECT 1 FROM scim_groups WHERE display_name = $1 AND group_id <> $2', [name, id]))[0]) throw new ScimError(409, 'group exists', 'uniqueness');
          await q('UPDATE scim_groups SET display_name = $2 WHERE group_id = $1', [id, name]);
        } else if (path === 'members' || path.startsWith('members[') || (!path && (op.value as Record<string, unknown> | undefined)?.members)) {
          const m = /^members\[value eq "([^"]+)"\]$/i.exec(op.path ?? '');
          const list: string[] = m ? [m[1]!] : ((path ? op.value : (op.value as { members: unknown }).members) as { value: string }[] | undefined ?? []).map((x) => String(x.value));
          if (kind === 'remove') { for (const u of list.length ? list : await this.members(q, id)) { await q('DELETE FROM scim_group_members WHERE group_id = $1 AND user_id = $2', [id, u]); removed.push(u); } }
          else if (kind === 'replace') { await q('DELETE FROM scim_group_members WHERE group_id = $1', [id]); await this.setMembers(q, id, list); added.push(...list); }
          else { await this.setMembers(q, id, list); added.push(...list); }
        } else throw new ScimError(400, `path ${op.path ?? ''} is not supported`, 'invalidPath');
      }
      return { name: g.display_name, added, removed };
    });
  }

  /** Removes the group and its memberships; role bindings naming `group:<name>` stay (they grant nothing without members) and are listed in the audit entry. */
  async deleteGroup(id: string) {
    await this.changeGroup(id, 'scim.group_deleted', async (q, g) => {
      await q('DELETE FROM scim_group_members WHERE group_id = $1', [id]);
      await q('DELETE FROM scim_groups WHERE group_id = $1', [id]);
      return { name: g.display_name };
    });
  }
}

function patchOps(b: Record<string, any>): { op: string; path?: string; value?: unknown }[] {
  if (!Array.isArray(b?.Operations) || !b.Operations.length || b.Operations.length > 100) throw new ScimError(400, 'Operations is required', 'invalidSyntax');
  if (b.schemas && !b.schemas.includes(PATCH_SCHEMA)) throw new ScimError(400, 'schemas must include PatchOp', 'invalidSyntax');
  return b.Operations.map((o: Record<string, unknown>) => ({ op: String(o.op ?? '').toLowerCase(), path: o.path as string | undefined, value: o.value }));
}

export const scimError = (e: unknown) => {
  if (e instanceof ScimError) return { status: e.status, body: { schemas: [ERROR_SCHEMA], status: String(e.status), scimType: e.scimType, detail: e.message } };
  if (e instanceof ApiError) return { status: e.status, body: { schemas: [ERROR_SCHEMA], status: String(e.status), detail: e.message } };
  throw e;
};

/** Transport-free dispatcher for `/scim/v2/*` (path without the prefix, e.g. `/Users/u_1`). */
export async function handleScim(svc: ScimService, method: string, path: string, query: Record<string, string> = {}, body: Record<string, any> = {}): Promise<{ status: number; body: unknown }> {
  try {
    const seg = path.replace(/^\/+|\/+$/g, '').split('/');
    const [coll, id] = seg;
    const m = method.toUpperCase();
    const page = { filter: query.filter, startIndex: query.startIndex ? Number(query.startIndex) : undefined, count: query.count ? Number(query.count) : undefined };
    if (coll === 'ServiceProviderConfig' && m === 'GET') return { status: 200, body: { schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'], patch: { supported: true }, bulk: { supported: false }, filter: { supported: true, maxResults: 200 }, changePassword: { supported: false }, sort: { supported: false }, etag: { supported: false }, authenticationSchemes: [{ type: 'oauthbearertoken', name: 'API key', description: 'Bearer API key with the admin scope' }] } };
    if (coll === 'Users') {
      if (!id) return m === 'GET' ? { status: 200, body: await svc.listUsers(page) } : m === 'POST' ? { status: 201, body: await svc.createUser(body) } : { status: 405, body: null };
      if (m === 'GET') return { status: 200, body: await svc.getUser(id) };
      if (m === 'PUT') return { status: 200, body: await svc.replaceUser(id, body) };
      if (m === 'PATCH') return { status: 200, body: await svc.patchUser(id, body) };
      if (m === 'DELETE') { await svc.deleteUser(id); return { status: 204, body: null }; }
    }
    if (coll === 'Groups') {
      if (!id) return m === 'GET' ? { status: 200, body: await svc.listGroups(page) } : m === 'POST' ? { status: 201, body: await svc.createGroup(body) } : { status: 405, body: null };
      if (m === 'GET') return { status: 200, body: await svc.getGroup(id) };
      if (m === 'PUT') return { status: 200, body: await svc.replaceGroup(id, body) };
      if (m === 'PATCH') return { status: 200, body: await svc.patchGroup(id, body) };
      if (m === 'DELETE') { await svc.deleteGroup(id); return { status: 204, body: null }; }
    }
    return { status: 404, body: { schemas: [ERROR_SCHEMA], status: '404', detail: 'no such SCIM resource' } };
  } catch (e) { return scimError(e); }
}
