// WS-C additive contract changes (decisions WSC-17 to WSC-19): uninstall-token routes, bundle long-poll, custom-role routes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { bindCustomRole } from '../server/custom-roles.ts';
import { ROLES } from '../src/contracts/fleet.ts';

const MIN = 60_000;

// ---------- WSC-17: uninstall tokens ----------
test('uninstall token: admin issues with a reason (audited), the device uses it once, others and late use are refused', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner']);
    const analyst = await fx.user(a, ['analyst']);
    const d1 = await fx.device(a);
    const d2 = await fx.device(a);
    const url = `/v2/devices/${d1.device_id}/uninstall-token`;

    assert.equal((await fx.api('POST', url, { token: analyst.token, body: { reason: 'x' } })).status, 403, 'role admin needed');
    assert.equal((await fx.api('POST', url, { token: owner.token, body: {} })).status, 422, 'reason is required');
    assert.equal((await fx.api('POST', url, { token: owner.token, body: { reason: '   ' } })).status, 422, 'blank reason refused');
    assert.equal((await fx.api('POST', `/v2/devices/d_nope/uninstall-token`, { token: owner.token, body: { reason: 'r' } })).status, 404);
    const b = await fx.user(fx.tenants.b, ['owner']);
    assert.equal((await fx.api('POST', url, { token: b.token, body: { reason: 'r' } })).status, 404, 'another tenant sees 404');

    const issued = await fx.api('POST', url, { token: owner.token, body: { reason: 'laptop replaced' } });
    assert.equal(issued.status, 201, JSON.stringify(issued.body));
    assert.match(issued.body.token, /^ctu_/);
    assert.equal(issued.body.expires_at, fx.clock.now + 30 * MIN);
    // stored hashed
    const rows = await fx.db.tx(a, (q) => q('SELECT token_hash FROM uninstall_tokens'));
    assert.equal(rows.length, 1);
    assert.ok(!JSON.stringify(rows).includes(issued.body.token));

    const consume = (dev: typeof d1, token: string) => fx.api('POST', '/v2/devices/self/uninstall-token/consume', { device: dev, body: { token } });
    assert.equal((await consume(d2, issued.body.token)).status, 403, 'another device cannot use it');
    assert.equal((await fx.api('POST', '/v2/devices/self/uninstall-token/consume', { token: owner.token, body: { token: issued.body.token } })).status, 401, 'a person is not a device');
    const ok = await consume(d1, issued.body.token);
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.body, { valid: true });
    assert.equal((await consume(d1, issued.body.token)).status, 403, 'single use');

    const acts = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.map((e: any) => e.action);
    for (const x of ['device.uninstall_token_issued', 'device.uninstall_token_used']) assert.ok(acts.includes(x), x);
    const issuedEntry = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.find((e: any) => e.action === 'device.uninstall_token_issued');
    assert.equal(issuedEntry.reason, 'laptop replaced');

    // expiry
    const late = await fx.api('POST', url, { token: owner.token, body: { reason: 'again' } });
    fx.clock.now += 31 * MIN;
    assert.equal((await consume(d1, late.body.token)).status, 403, 'expired');

  } finally { await fx.close(); }
});

// ---------- WSC-18: bundle long-poll ----------
test('bundle long-poll: returns at once when the set differs, holds while unchanged, wakes on a new bundle, wait is capped at 30 s', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const admin = await fx.user(a, ['owner']);
    const dev = await fx.device(a);
    const yaml = (id: string) => `apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: ${id}, name: ${id} }\nspec: { mode: enforce, decision: deny, match: { action: [command] } }\n`;
    const ship = async (id: string, scope: { type: string; id: string }) => {
      assert.equal((await fx.api('POST', '/v2/policies', { token: admin.token, body: { yaml: yaml(id), comment: 'c' } })).status, 201);
      const b = await fx.api('POST', '/v2/bundles/build', { token: admin.token, body: { scope, priority: 1, comment: id } });
      assert.equal((await fx.api('POST', `/v2/bundles/${b.body.bundle_id}/rollout`, { token: admin.token, body: { stages: [{ percent: 100 }] } })).status, 200);
      return b.body.sha256 as string;
    };
    await ship('p1', { type: 'tenant', id: 'all' });
    const get = (qs = '') => fx.api('GET', `/v2/devices/self/bundles${qs}`, { device: dev });

    const first = await get();
    assert.equal(first.status, 200);
    assert.match(first.body.version, /^[0-9a-f]{64}$/);
    // no wait: plain poll as before
    let t0 = Date.now();
    assert.equal((await get(`?have=${first.body.version}`)).status, 200);
    assert.ok(Date.now() - t0 < 500, 'wait=0 answers at once');
    // a stale `have` answers at once even with a wait
    t0 = Date.now();
    const stale = await get(`?wait=20&have=${'0'.repeat(64)}`);
    assert.ok(Date.now() - t0 < 1500 && stale.body.version === first.body.version, 'stale have answers at once');
    // unchanged: held for about the wait
    t0 = Date.now();
    const same = await get(`?wait=1&have=${first.body.version}`);
    assert.equal(same.status, 200);
    assert.equal(same.body.version, first.body.version);
    assert.ok(Date.now() - t0 >= 900, `held while unchanged (${Date.now() - t0} ms)`);
    // a new bundle wakes the waiter well before the wait is over
    t0 = Date.now();
    const waiting = get(`?wait=20&have=${first.body.version}`);
    await new Promise((r) => setTimeout(r, 300));
    await ship('p2', { type: 'device', id: dev.device_id });
    const woke = await waiting;
    assert.equal(woke.status, 200);
    assert.notEqual(woke.body.version, first.body.version, 'returns the newer bundle set');
    assert.equal(woke.body.bundles.length, 2);
    assert.ok(Date.now() - t0 < 6000, `woke early (${Date.now() - t0} ms)`);
    // capped, validated, device only
    assert.equal((await get('?wait=31')).status, 422);
    assert.equal((await get('?wait=-1')).status, 422);
    assert.equal((await get('?have=nothex')).status, 422);
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles?wait=1&have=' + '0'.repeat(64), { token: admin.token })).status, 401, 'device route');
  } finally { await fx.close(); }
});

// ---------- WSC-19: custom role routes ----------
test('role routes: create, list, update, delete are admin-only, step-up, audited; deny roles; the last administrator stays', async () => {
  const fx = await fixture();
  try {
    const a = fx.tenants.a;
    const owner = await fx.user(a, ['owner'], 'u_o1');
    const analyst = await fx.user(a, ['analyst'], 'u_an');
    const target = await fx.user(a, [], 'u_t');
    const keyRes = await fx.api('POST', '/v2/api-keys', { token: owner.token, body: { name: 'k', scopes: ['admin'], expires_at: null } });

    assert.equal((await fx.api('POST', '/v2/roles', { token: analyst.token, body: { name: 'Viewer', permissions: ['listDevices'] } })).status, 403);
    assert.equal((await fx.api('POST', '/v2/roles', { key: keyRes.body.secret, body: { name: 'Viewer', permissions: ['listDevices'] } })).status, 403, 'API keys cannot manage roles');
    // step-up
    fx.clock.now += 10 * MIN;
    assert.equal((await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Viewer', permissions: ['listDevices'] } })).status, 401, 'needs recent re-authentication');
    await fx.stepUp(owner.token);

    const created = await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Viewer', permissions: ['listDevices', 'getDevice'] } });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    assert.equal(created.body.effect, 'allow');
    assert.deepEqual(created.body.permissions, ['getDevice', 'listDevices']);
    assert.equal((await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Viewer', permissions: ['listDevices'] } })).status, 409, 'duplicate name');
    assert.equal((await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Admin', permissions: ['listDevices'] } })).status, 409, 'built-in name');
    for (const bad of ['createRoleBinding', 'createRole', 'updateRole', 'deleteRole', 'listRoles', 'nopeOp']) {
      const r = await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: `bad-${bad}`, permissions: [bad] } });
      assert.equal(r.status, 422, `${bad} must not be assignable`);
    }
    assert.equal((await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Empty', permissions: [] } })).status, 422);
    assert.equal((await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'Extra', permissions: ['listDevices'], bogus: 1 } })).status, 422, 'strict body');

    // a bound custom role grants exactly its operations
    await bindCustomRole(fx.db, a, 'u_o1', created.body.role_id, 'user:u_t', { type: 'tenant', id: null }, fx.clock.now);
    assert.equal((await fx.api('GET', '/v2/devices', { token: target.token })).status, 200);
    assert.equal((await fx.api('GET', '/v2/roles', { token: target.token })).status, 403, 'custom roles cannot reach role management');

    const list = await fx.api('GET', '/v2/roles?limit=1', { token: owner.token });
    assert.equal(list.status, 200);
    assert.equal(list.body.items.length, 1);
    assert.ok(list.body.next_cursor === null || typeof list.body.next_cursor === 'string');

    const upd = await fx.api('PUT', `/v2/roles/${created.body.role_id}`, { token: owner.token, body: { permissions: ['listDevices'], name: 'Viewer 2' } });
    assert.equal(upd.status, 200);
    assert.deepEqual([upd.body.name, upd.body.permissions], ['Viewer 2', ['listDevices']]);
    assert.equal((await fx.api('PUT', `/v2/roles/${created.body.role_id}`, { token: owner.token, body: {} })).status, 422, 'nothing to change');
    assert.equal((await fx.api('PUT', '/v2/roles/cr_missing', { token: owner.token, body: { name: 'z' } })).status, 404);
    assert.equal((await fx.api('GET', '/v2/roles', { token: (await fx.user(fx.tenants.b, ['owner'])).token })).body.items.length, 0, 'tenant isolation');

    // deny role: bound to the only administrator it may not take an admin-only operation; this one is fine, and wins
    const deny = await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'No device list', effect: 'deny', permissions: ['listDevices'] } });
    assert.equal(deny.status, 201);
    await bindCustomRole(fx.db, a, 'u_o1', deny.body.role_id, 'user:u_o1', { type: 'tenant', id: null }, fx.clock.now);
    assert.equal((await fx.api('GET', '/v2/devices', { token: owner.token })).status, 403, 'explicit deny beats the owner role');

    // the last administrator: a deny role over an admin-only operation cannot be bound to (or edited onto) every administrator
    const strong = await fx.api('POST', '/v2/roles', { token: owner.token, body: { name: 'No revoke', effect: 'deny', permissions: ['revokeDevice'] } });
    assert.equal(strong.status, 201);
    await assert.rejects(bindCustomRole(fx.db, a, 'u_o1', strong.body.role_id, 'user:u_o1', { type: 'tenant', id: null }, fx.clock.now), /without an administrator/);
    assert.equal((await fx.db.tx(a, (q) => q(`SELECT 1 FROM role_bindings WHERE role = $1`, [`custom:${strong.body.role_id}`]))).length, 0, 'the binding was rolled back');
    const edit = await fx.api('PUT', `/v2/roles/${deny.body.role_id}`, { token: owner.token, body: { permissions: ['revokeDevice'] } });
    assert.equal(edit.status, 409, JSON.stringify(edit.body));
    assert.deepEqual((await fx.db.tx(a, (q) => q('SELECT permissions FROM custom_roles WHERE role_id = $1', [deny.body.role_id])))[0]!.permissions, ['listDevices'], 'the edit was rolled back');
    // with a second, unaffected administrator it is allowed
    await fx.user(a, ['admin'], 'u_o2');
    assert.equal((await fx.api('PUT', `/v2/roles/${deny.body.role_id}`, { token: owner.token, body: { permissions: ['revokeDevice'] } })).status, 200);
    // a disabled administrator does not count
    await fx.db.tx(a, (q) => q(`UPDATE users SET disabled = true WHERE user_id = 'u_o2'`));
    assert.equal((await fx.api('PUT', `/v2/roles/${deny.body.role_id}`, { token: owner.token, body: { permissions: ['revokeDevice', 'listDevices'] } })).status, 409);

    // delete: access goes with it; audited with who/what
    assert.equal((await fx.api('DELETE', `/v2/roles/${created.body.role_id}`, { token: owner.token })).status, 204);
    assert.equal((await fx.api('GET', '/v2/devices', { token: target.token })).status, 403);
    assert.equal((await fx.api('DELETE', `/v2/roles/${created.body.role_id}`, { token: owner.token })).status, 404);
    const acts = (await fx.api('GET', '/v2/audit?limit=200', { token: owner.token })).body.items.map((e: any) => e.action);
    for (const x of ['role.created', 'role.updated', 'role.deleted']) assert.ok(acts.includes(x), x);
    assert.ok(ROLES.length > 0);
  } finally { await fx.close(); }
});
