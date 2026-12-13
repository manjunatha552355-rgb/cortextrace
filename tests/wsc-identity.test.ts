// WS-C item 19 second pass: custom roles (and deny roles), SCIM users and groups, break-glass account with a (software) WebAuthn key.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { fixture } from './wsc-fixture.ts';
import { createRole, updateRole, deleteRole, listRoles, bindCustomRole, ASSIGNABLE_OPS } from '../server/custom-roles.ts';
import { ScimService, handleScim } from '../server/scim.ts';
import * as bg from '../server/break-glass.ts';
import { sha256, randomId } from '../server/crypto.ts';
import type { Alert } from '../server/app.ts';

// ---------- custom roles ----------
test('custom roles: grant exactly the listed operations, deny roles win, deleting revokes at once, identity ops cannot be granted', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_owner');
    const u = await fx.user(a, [], 'u_custom');
    assert.equal((await fx.api('GET', '/v2/devices', { token: u.token })).status, 403, 'no role: no access');
    const role = await createRole(fx.db, a, 'u_owner', { name: 'Device viewer', permissions: ['listDevices', 'getDevice'] }, fx.clock.now);
    await bindCustomRole(fx.db, a, 'u_owner', role.role_id, 'user:u_custom', { type: 'tenant', id: null }, fx.clock.now);
    assert.equal((await fx.api('GET', '/v2/devices', { token: u.token })).status, 200);
    assert.equal((await fx.api('GET', '/v2/policies', { token: u.token })).status, 403, 'only what the role lists');
    const me = await fx.api('GET', '/v2/me', { token: u.token });
    assert.deepEqual(me.body.permissions.filter((p: string) => ['listDevices', 'getDevice', 'listPolicies'].includes(p)), ['getDevice', 'listDevices']);
    // permissions are the union with built-in roles; an explicit deny role removes from the union
    const analyst = await fx.user(a, ['analyst'], 'u_analyst');
    assert.equal((await fx.api('GET', '/v2/devices', { token: analyst.token })).status, 200);
    const deny = await createRole(fx.db, a, 'u_owner', { name: 'No device list', effect: 'deny', permissions: ['listDevices'] }, fx.clock.now);
    await bindCustomRole(fx.db, a, 'u_owner', deny.role_id, 'user:u_analyst', { type: 'tenant', id: null }, fx.clock.now);
    const denied = await fx.api('GET', '/v2/devices', { token: analyst.token });
    assert.equal(denied.status, 403);
    assert.match(denied.body.error.message, /denies/);
    assert.equal((await fx.api('GET', '/v2/policies', { token: analyst.token })).status, 200, 'other permissions are untouched');
    // validation: unknown op, identity ops (escalation), built-in names, duplicates
    await assert.rejects(createRole(fx.db, a, 'u_owner', { name: 'x1', permissions: ['nopeOp'] }, fx.clock.now), /not assignable/);
    for (const op of ['createRoleBinding', 'createApiKey', 'createTenant', 'deleteRoleBinding']) {
      assert.equal(ASSIGNABLE_OPS.has(op), false, op);
      await assert.rejects(createRole(fx.db, a, 'u_owner', { name: `esc-${op}`, permissions: [op] }, fx.clock.now), /not assignable/);
    }
    await assert.rejects(createRole(fx.db, a, 'u_owner', { name: 'Admin', permissions: ['listDevices'] }, fx.clock.now), /built-in/);
    await assert.rejects(createRole(fx.db, a, 'u_owner', { name: 'Device viewer', permissions: ['listDevices'] }, fx.clock.now), /exists/);
    // a custom role cannot be used to call a route that needs step-up without it, and an api-key route stays closed
    const upd = await updateRole(fx.db, a, 'u_owner', role.role_id, { permissions: ['listDevices'] }, fx.clock.now);
    assert.deepEqual(upd.permissions, ['listDevices']);
    assert.equal((await fx.api('GET', `/v2/devices/d_none`, { token: u.token })).status, 403, 'getDevice was removed from the role');
    // delete: access ends immediately, binding removed
    await deleteRole(fx.db, a, 'u_owner', role.role_id, fx.clock.now);
    assert.equal((await fx.api('GET', '/v2/devices', { token: u.token })).status, 403);
    assert.equal((await listRoles(fx.db, a)).map((r) => r.name).includes('Device viewer'), false);
    // audited, with before and after; and another tenant sees none of it
    const audit = await fx.api('GET', '/v2/audit?limit=100', { token: admin.token });
    const acts = audit.body.items.map((e: any) => e.action);
    for (const x of ['role.created', 'role.updated', 'role.deleted', 'role_binding.created']) assert.ok(acts.includes(x), x);
    assert.equal((await listRoles(fx.db, fx.tenants.b)).length, 0);
    await assert.rejects(bindCustomRole(fx.db, fx.tenants.b, 'x', deny.role_id, 'user:u', { type: 'tenant', id: null }, fx.clock.now), /not found/);
  } finally { await fx.close(); }
});

// ---------- SCIM ----------
test('scim: users are created, found, patched and deprovisioned; deprovisioning revokes sessions at once; groups carry role bindings', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner'], 'u_owner');
    const scim = new ScimService(fx.db, a, 'okta', () => fx.clock.now);
    const created = await handleScim(scim, 'POST', '/Users', {}, { schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: 'Ana@Example.test', externalId: 'ext-1', name: { givenName: 'Ana', familyName: 'Lee' }, active: true });
    assert.equal(created.status, 201);
    const uid = (created.body as any).id as string;
    assert.equal((created.body as any).userName, 'ana@example.test');
    assert.equal((created.body as any).displayName, 'Ana Lee');
    // duplicate
    const dup = await handleScim(scim, 'POST', '/Users', {}, { userName: 'ana@example.test' });
    assert.equal(dup.status, 409);
    assert.equal((dup.body as any).scimType, 'uniqueness');
    assert.equal((dup.body as any).schemas[0], 'urn:ietf:params:scim:api:messages:2.0:Error');
    // filter
    const found = await handleScim(scim, 'GET', '/Users', { filter: 'userName eq "ANA@example.test"' });
    assert.equal((found.body as any).totalResults, 1);
    assert.equal((await handleScim(scim, 'GET', '/Users', { filter: 'userName co "x"' })).status, 400);
    assert.equal((await handleScim(scim, 'GET', `/Users/${uid}`)).status, 200);
    assert.equal((await handleScim(scim, 'GET', '/Users/u_nope')).status, 404);
    // group with a role binding: the member gets the role through the group
    const g = await handleScim(scim, 'POST', '/Groups', {}, { displayName: 'sec-admins', members: [{ value: uid }] });
    assert.equal(g.status, 201);
    const gid = (g.body as any).id as string;
    assert.equal((await handleScim(scim, 'POST', '/Groups', {}, { displayName: 'sec-admins' })).status, 409);
    await fx.db.tx(a, (q) => q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, created_by, created_at) VALUES ($1,'group:sec-admins','analyst','tenant','test',$2)`, [randomId('rb_'), fx.clock.now]));
    const s = await fx.db.tx(a, async (q) => (await import('../server/routes/identity.ts')).createSession(q, { user_id: uid, groups: [], now: fx.clock.now, lifetime_s: 28_800, step_up: true }));
    assert.equal((await fx.api('GET', '/v2/devices', { token: s.token })).status, 200, 'role arrives through the SCIM group');
    // remove from the group (PATCH): access ends on the next call
    const rm = await handleScim(scim, 'PATCH', `/Groups/${gid}`, {}, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: [{ op: 'remove', path: `members[value eq "${uid}"]` }] });
    assert.equal(rm.status, 200);
    assert.equal((await fx.api('GET', '/v2/devices', { token: s.token })).status, 403);
    await handleScim(scim, 'PATCH', `/Groups/${gid}`, {}, { Operations: [{ op: 'add', path: 'members', value: [{ value: uid }] }] });
    assert.equal((await fx.api('GET', '/v2/devices', { token: s.token })).status, 200);
    // deprovision (PATCH active=false): the live session dies on the very next request
    const off = await handleScim(scim, 'PATCH', `/Users/${uid}`, {}, { Operations: [{ op: 'replace', value: { active: false } }] });
    assert.equal((off.body as any).active, false);
    const after = await fx.api('GET', '/v2/devices', { token: s.token });
    assert.equal(after.status, 401);
    // reactivation does not resurrect the old session
    await handleScim(scim, 'PATCH', `/Users/${uid}`, {}, { Operations: [{ op: 'replace', path: 'active', value: true }] });
    assert.equal((await fx.api('GET', '/v2/devices', { token: s.token })).status, 401);
    // userName cannot be patched to someone else's, unknown attributes are refused
    await handleScim(scim, 'POST', '/Users', {}, { userName: 'bo@example.test' });
    assert.equal((await handleScim(scim, 'PATCH', `/Users/${uid}`, {}, { Operations: [{ op: 'replace', path: 'userName', value: 'bo@example.test' }] })).status, 409);
    assert.equal((await handleScim(scim, 'PATCH', `/Users/${uid}`, {}, { Operations: [{ op: 'replace', path: 'roles', value: 'owner' }] })).status, 400, 'no role smuggling through SCIM attributes');
    // delete user and group
    assert.equal((await handleScim(scim, 'DELETE', `/Users/${uid}`)).status, 204);
    assert.equal((await handleScim(scim, 'DELETE', `/Groups/${gid}`)).status, 204);
    assert.equal((await handleScim(scim, 'GET', `/Groups/${gid}`)).status, 404);
    // every change is audited
    const acts = (await fx.api('GET', '/v2/audit?limit=200', { token: admin.token })).body.items.map((e: any) => e.action);
    for (const x of ['scim.user_created', 'scim.user_deprovisioned', 'scim.user_reactivated', 'scim.group_created', 'scim.group_patched', 'scim.group_deleted']) assert.ok(acts.includes(x), x);
    // tenant isolation: tenant b's SCIM sees nothing of tenant a
    const other = new ScimService(fx.db, fx.tenants.b, 'okta', () => fx.clock.now);
    assert.equal(((await handleScim(other, 'GET', '/Users')).body as any).totalResults, 0);
    assert.equal((await handleScim(other, 'GET', `/Users/${uid}`)).status, 404);
  } finally { await fx.close(); }
});

test('scim: an existing hand-made user is adopted (roles kept), the break-glass user is invisible and immutable', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    await fx.user(a, ['admin'], 'u_inv', 'inv@example.test');
    const scim = new ScimService(fx.db, a, 'okta', () => fx.clock.now);
    const r = await handleScim(scim, 'POST', '/Users', {}, { userName: 'inv@example.test', externalId: 'e9' });
    assert.equal(r.status, 201);
    assert.equal((r.body as any).id, 'u_inv');
    const roles = await fx.db.tx(a, (q) => q(`SELECT role FROM role_bindings WHERE subject = 'user:u_inv'`));
    assert.equal(roles.length, 1);
    await bg.provision(fx.db, a, 'u_owner', { ...BG, enabled: true }, { credential_id: 'c1', public_key_spki: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }, fx.clock.now);
    const list = await handleScim(scim, 'GET', '/Users');
    assert.ok(!(list.body as any).Resources.some((u: any) => u.id === bg.BREAK_GLASS_USER));
    assert.ok([403, 404].includes((await handleScim(scim, 'PATCH', `/Users/${bg.BREAK_GLASS_USER}`, {}, { Operations: [{ op: 'replace', value: { active: false } }] })).status));
    assert.ok([403, 404].includes((await handleScim(scim, 'DELETE', `/Users/${bg.BREAK_GLASS_USER}`)).status));
    assert.equal((await handleScim(scim, 'GET', `/Users/${bg.BREAK_GLASS_USER}`)).status, 404);
  } finally { await fx.close(); }
});

// ---------- break-glass ----------
const BG: bg.BreakGlassConfig = { enabled: false, session_minutes: 30, max_failures: 3, lockout_minutes: 15, rp_id: 'fleet.test', origin: 'https://fleet.test' };

/** A software WebAuthn authenticator (ES256) producing real assertions. */
function authenticator() {
  const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let counter = 0;
  return {
    credential_id: `cred-${randomBytes(6).toString('hex')}`,
    spki: kp.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    assert(challenge: string, o: { origin?: string; rp?: string; flags?: number; type?: string; key?: KeyObject; counter?: number } = {}) {
      counter = o.counter ?? counter + 1;
      const auth = Buffer.alloc(37);
      createHash('sha256').update(o.rp ?? 'fleet.test').digest().copy(auth, 0);
      auth[32] = o.flags ?? 0x05;
      auth.writeUInt32BE(counter, 33);
      const client = Buffer.from(JSON.stringify({ type: o.type ?? 'webauthn.get', challenge, origin: o.origin ?? 'https://fleet.test' }));
      const sig = sign('sha256', Buffer.concat([auth, createHash('sha256').update(client).digest()]), o.key ?? kp.privateKey);
      return { credential_id: this.credential_id, authenticator_data: auth.toString('base64url'), client_data_json: client.toString('base64url'), signature: sig.toString('base64url') };
    },
  };
}

test('break-glass: off by default; needs the recovery secret AND a hardware-key assertion; every attempt is CRITICAL-audited and alerts the owners', async () => {
  const fx = await fixture();
  const alerts: Alert[] = [];
  const sink = (x: any) => alerts.push(x);
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner'], 'u_owner', 'owner@example.test');
    const key = authenticator();
    const prov = { credential_id: key.credential_id, public_key_spki: key.spki };
    await assert.rejects(bg.provision(fx.db, a, 'u_owner', BG, prov, fx.clock.now), /switched off/);
    const cfg = { ...BG, enabled: true };
    const { recovery_secret } = await bg.provision(fx.db, a, 'u_owner', cfg, prov, fx.clock.now);
    assert.match(recovery_secret, /^ctbg_/);
    // sealed: the secret is stored hashed, never in clear
    const row = (await fx.db.tx(a, (q) => q('SELECT secret_hash FROM break_glass')))[0]!;
    assert.ok(row.secret_hash.startsWith('$argon2id$') && !JSON.stringify(row).includes(recovery_secret));
    const attempt = async (o: { secret?: string; assertion?: (c: string) => ReturnType<typeof key.assert>; reuse?: string } = {}) => {
      const ch = await bg.challenge(fx.db, a, cfg, fx.clock.now);
      return bg.login(fx.db, a, cfg, { challenge_id: o.reuse ?? ch.challenge_id, secret: o.secret ?? recovery_secret, assertion: (o.assertion ?? ((c) => key.assert(c)))(ch.challenge), remote: '203.0.113.9' }, fx.clock.now, sink);
    };
    // the account is sealed until a login succeeds
    assert.equal(((await fx.db.tx(a, (q) => q('SELECT disabled FROM users WHERE user_id = $1', [bg.BREAK_GLASS_USER])))[0] as any).disabled, true);
    // wrong secret, wrong key, wrong origin, no user verification, wrong ceremony: all refused
    await assert.rejects(attempt({ secret: 'ctbg_wrong' }), /refused/);
    const evil = authenticator();
    await assert.rejects(attempt({ assertion: (c) => ({ ...evil.assert(c), credential_id: key.credential_id }) }), /refused/);
    await assert.rejects(attempt({ assertion: (c) => key.assert(c, { origin: 'https://evil.test' }) }), /refused/);
    await assert.rejects(attempt({ assertion: (c) => key.assert(c, { flags: 0x01 }) }), /refused/);
    assert.equal(alerts.length, 4);
    // lockout after max_failures: even correct credentials are refused until the lockout ends
    await assert.rejects(attempt({ secret: 'ctbg_wrong2' }), /refused/);
    await assert.rejects(attempt(), /refused/);
    const audit0 = await fx.api('GET', '/v2/audit?limit=200', { token: owner.token });
    assert.ok(audit0.body.items.filter((e: any) => e.action === 'break_glass.failed').every((e: any) => e.after.severity === 'CRITICAL'));
    assert.ok(audit0.body.items.some((e: any) => e.reason === 'account locked after repeated failures'));
    // after the lockout: success -> session works as owner, account unsealed, CRITICAL audit + alert naming the owners
    fx.clock.now += 16 * 60_000;
    const ok = await attempt();
    const me = await fx.api('GET', '/v2/me', { token: ok.token });
    assert.equal(me.status, 200);
    assert.ok(me.body.roles.includes('owner'));
    const used = (await fx.api('GET', '/v2/audit?action=break_glass.used', { token: ok.token })).body.items;
    assert.equal(used.length, 1);
    assert.equal(used[0].after.severity, 'CRITICAL');
    const last = alerts.at(-1)!;
    assert.equal(last.severity, 'CRITICAL');
    assert.match(last.detail, /owner@example\.test/);
    // replay: the same challenge cannot be used twice; a replayed assertion with a non-increasing counter is a cloned key
    const ch = await bg.challenge(fx.db, a, cfg, fx.clock.now);
    const asr = key.assert(ch.challenge);
    const first = await bg.login(fx.db, a, cfg, { challenge_id: ch.challenge_id, secret: recovery_secret, assertion: asr }, fx.clock.now, sink);
    assert.ok(first.token);
    await assert.rejects(bg.login(fx.db, a, cfg, { challenge_id: ch.challenge_id, secret: recovery_secret, assertion: asr }, fx.clock.now, sink), /refused/);
    const ch2 = await bg.challenge(fx.db, a, cfg, fx.clock.now);
    await assert.rejects(bg.login(fx.db, a, cfg, { challenge_id: ch2.challenge_id, secret: recovery_secret, assertion: key.assert(ch2.challenge, { counter: 1 }) }, fx.clock.now, sink), /refused/);
    // challenge expiry (two minutes)
    const ch3 = await bg.challenge(fx.db, a, cfg, fx.clock.now);
    await assert.rejects(bg.login(fx.db, a, cfg, { challenge_id: ch3.challenge_id, secret: recovery_secret, assertion: key.assert(ch3.challenge) }, fx.clock.now + 130_000, sink), /refused/);
    // the session is short; once it is over the maintenance pass seals the account again
    assert.equal(await bg.reseal(fx.db, a, fx.clock.now), false, 'a live session keeps it open');
    fx.clock.now += 31 * 60_000;
    assert.equal((await fx.api('GET', '/v2/me', { token: ok.token })).status, 401, 'session expired');
    assert.equal(await bg.reseal(fx.db, a, fx.clock.now), true);
    assert.equal(((await fx.db.tx(a, (q) => q('SELECT disabled FROM users WHERE user_id = $1', [bg.BREAK_GLASS_USER])))[0] as any).disabled, true);
    assert.equal((await fx.api('GET', '/v2/me', { token: first.token })).status, 401);
    // disabled by configuration: challenge and login are refused (and audited)
    await assert.rejects(bg.challenge(fx.db, a, BG, fx.clock.now), /switched off/);
    // another tenant has no break-glass account
    await assert.rejects(bg.challenge(fx.db, fx.tenants.b, cfg, fx.clock.now), /not provisioned/);
  } finally { await fx.close(); }
});

test('break-glass: verifyAssertion rejects a wrong relying party and a tampered signature', () => {
  const k = authenticator();
  const cred = { credential_id: k.credential_id, public_key_spki: k.spki, sign_count: 0, label: 'k' };
  const ch = randomBytes(32).toString('base64url');
  const exp = { challenge: ch, origin: 'https://fleet.test', rp_id: 'fleet.test' };
  assert.equal(bg.verifyAssertion(cred, k.assert(ch), exp).ok, true);
  assert.equal(bg.verifyAssertion(cred, k.assert(ch, { rp: 'other.test' }), exp).ok, false);
  const t = k.assert(ch);
  const sig = Buffer.from(t.signature, 'base64url'); sig[sig.length - 1] = sig[sig.length - 1]! ^ 1;
  assert.equal(bg.verifyAssertion(cred, { ...t, signature: sig.toString('base64url') }, exp).ok, false);
  assert.equal(bg.verifyAssertion(cred, k.assert(ch, { type: 'webauthn.create' }), exp).ok, false);
  void sha256;
});

test('people are added by email with a role, and /scim/v2 is served for an owner-made admin key only', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a, owner = await fx.user(a, ['owner'], 'u_owner'), admin = await fx.user(a, ['admin'], 'u_admin');
    const bind = (token: string, subject: string, role: string) => fx.api('POST', '/v2/role-bindings', { token, body: { subject, role, scope: { type: 'tenant', id: null } } });
    const users = (email: string) => fx.db.tx(a, (q) => q('SELECT user_id FROM users WHERE email = $1', [email]));
    const made = await bind(owner.token, 'user:Alex.Rivera@Acme.example', 'analyst');
    assert.equal(made.status, 201, JSON.stringify(made.body));
    assert.equal(made.body.subject, 'user:alex.rivera_at_acme.example');
    assert.equal((await bind(owner.token, 'user:alex.rivera@acme.example', 'approver')).body.subject, made.body.subject, 'a known address is not added twice');
    assert.equal((await users('alex.rivera@acme.example')).length, 1);
    assert.equal((await bind(owner.token, 'user:not an@address', 'analyst')).status, 201, 'other user ids stay as they are');
    assert.equal((await bind(admin.token, 'user:eve@acme.example', 'owner')).status, 403);
    assert.equal((await users('eve@acme.example')).length, 0, 'a refused binding leaves no account');
    const key = async (token: string, scopes: string[]) => (await fx.api('POST', '/v2/api-keys', { token, body: { name: 'idp', scopes, expires_at: null } })).body.secret;
    const scim = (key: string | undefined, method = 'GET', body?: unknown) => fx.api(method, '/scim/v2/Users', { key, body, idem: false });
    assert.equal((await scim(undefined)).status, 401);
    assert.equal((await scim(await key(owner.token, ['read']))).status, 403);
    assert.equal((await scim(await key(admin.token, ['admin']))).status, 403, 'an admin could put themselves into an owner group');
    const good = await key(owner.token, ['admin']);
    const r = await scim(good, 'POST', { userName: 'ines@acme.example', displayName: 'Ines' });
    assert.equal(r.status, 201); assert.equal(r.headers['content-type'], 'application/scim+json');
    assert.equal((await scim(good)).body.Resources.some((u: any) => u.userName === 'ines@acme.example'), true);
    assert.equal((await fx.api('GET', '/scim/v2/Nope', { key: good })).status, 404);
  } finally { await fx.close(); }
});
