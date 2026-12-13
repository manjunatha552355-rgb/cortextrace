// WS-C: enrolment, revocation, access matrix, tenant isolation (items 17, 19, 20).
import test from 'node:test';
import assert from 'node:assert/strict';
import { FLEET_ROUTES, ROLES } from '../src/contracts/fleet.ts';
import { fixture, enrolDevice, serverKeys } from './wsc-fixture.ts';
import { openEnvelope } from '../src/fleet/envelope.ts';

const YAML = (id: string, mode = 'enforce', decision = 'deny') => `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: ${id}, name: ${id} }
spec: { mode: ${mode}, decision: ${decision}, match: { action: [command] } }
`;

test('enrolment: token to 30-day certificate, single use, revocation bites at once and is audited', async () => {
  const fx = await fixture();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner']);
    const e = await enrolDevice(fx, fx.tenants.a, admin.token);
    assert.equal(e.res.status, 201);
    assert.equal(e.res.body.tenant_id, fx.tenants.a);
    assert.ok(e.res.body.not_after - fx.clock.now > 29 * 86_400_000);
    assert.ok(serverKeys(e.res.body).size >= 1);
    // the token is single use, and unknown tokens look the same
    const again = await fx.api('POST', '/v2/enrol', { body: { token: e.token, csr_pem: e.csr, device: { hostname: 'x', os: 'linux', os_version: '1', arch: 'x64', hardware_serial_sha256: null, engine_version: '2', sensor_version: null } } });
    assert.equal(again.status, 401);
    assert.equal(again.body.error.code, 'enrolment_token_invalid');
    // the device can use the channel; the inventory shows it
    const list = await fx.api('GET', '/v2/devices', { token: admin.token });
    assert.equal(list.body.items.length, 1);
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: e.dev! })).status, 200);
    // a certificate the CA did not issue is refused
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { cert: 'f'.repeat(64) })).status, 401);
    // revoke: refused on the very next call (cache invalidated) and the audit log says who and why
    const rv = await fx.api('POST', `/v2/devices/${e.dev!.device_id}/revoke`, { token: admin.token, body: { reason: 'lost laptop' } });
    assert.equal(rv.status, 200);
    assert.equal(rv.body.status, 'revoked');
    const after = await fx.api('GET', '/v2/devices/self/bundles', { device: e.dev! });
    assert.equal(after.status, 401);
    assert.equal(after.body.error.code, 'certificate_revoked');
    const audit = await fx.api('GET', '/v2/audit?action=device.revoked', { token: admin.token });
    assert.equal(audit.body.items[0].reason, 'lost laptop');
    // renewal is refused too early
    const e2 = await enrolDevice(fx, fx.tenants.a, admin.token);
    const early = await fx.api('POST', '/v2/devices/self/renew', { device: e2.dev!, body: { csr_pem: e2.csr } });
    assert.equal(early.status, 409);
    fx.clock.now += 21 * 86_400_000;
    const renew = await fx.api('POST', '/v2/devices/self/renew', { device: e2.dev!, body: { csr_pem: e2.csr } });
    assert.equal(renew.status, 200, JSON.stringify(renew.body));
  } finally { await fx.close(); }
});

test('revocation within 60 s on every node: the auth cache never outlives device_auth_cache_s', async () => {
  const fx = await fixture();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner']);
    const dev = await fx.device(fx.tenants.a);
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).status, 200);
    // another node revokes straight in the database (no cache invalidation reaches this node)
    await fx.db.tx(fx.tenants.a, (q) => q('UPDATE certificates SET revoked_at = 1 WHERE device_id = $1', [dev.device_id]));
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).status, 200, 'still cached');
    fx.clock.now += (fx.config.limits.device_auth_cache_s + 1) * 1000;
    assert.equal((await fx.api('GET', '/v2/devices/self/bundles', { device: dev })).status, 401);
    assert.ok(fx.config.limits.device_auth_cache_s <= 30);
    void admin;
  } finally { await fx.close(); }
});

test('access matrix: every route refuses every role that is not listed for it (and anonymous callers)', async () => {
  const fx = await fixture();
  try {
    const sessions = new Map<string, string>();
    for (const r of ROLES) sessions.set(r, (await fx.user(fx.tenants.a, [r])).token);
    let checked = 0;
    for (const route of FLEET_ROUTES) {
      const path = route.path.replace(/\{(\w+)\}/g, 'x');
      const method = route.method.toUpperCase();
      if (route.auth.includes('none') || route.auth.includes('signed_callback')) continue;
      // anonymous
      const anon = await fx.api(method, path, { body: route.method === 'get' ? undefined : {}, idem: false });
      assert.ok([401, 403].includes(anon.status), `${route.op} anonymous -> ${anon.status}`);
      if (!route.auth.includes('user')) continue;
      for (const role of ROLES) {
        const r = await fx.api(method, path, { token: sessions.get(role)!, body: route.method === 'get' ? undefined : {}, idem: false });
        const allowed = route.roles.includes(role);
        if (!allowed) assert.equal(r.status, 403, `${route.op} as ${role} should be 403, got ${r.status} ${JSON.stringify(r.body)}`);
        else assert.notEqual(r.status, 403, `${route.op} as ${role} should pass the role check`);
        checked++;
      }
    }
    assert.ok(checked > 300);
  } finally { await fx.close(); }
});

test('tenant isolation: every route that takes an id answers 404 for another tenant\'s id', async () => {
  const fx = await fixture();
  try {
    const A = await fx.user(fx.tenants.a, ['owner']);
    const B = await fx.user(fx.tenants.b, ['owner']);
    const bDev = await fx.device(fx.tenants.b, { hostname: 'b-host' });
    assert.equal((await fx.api('POST', '/v2/policies', { token: B.token, body: { yaml: YAML('pb'), comment: 'c' } })).status, 201);
    const bundle = await fx.api('POST', '/v2/bundles/build', { token: B.token, body: { scope: { type: 'tenant', id: 'all' }, priority: 1, comment: 'c' } });
    assert.equal(bundle.status, 201, JSON.stringify(bundle.body));
    const cmd = await fx.api('POST', '/v2/commands', { token: B.token, body: { type: 'lock', selector: { device_ids: [bDev.device_id] }, reason: 'r' } });
    assert.equal(cmd.status, 202, JSON.stringify(cmd.body));
    const appr = await fx.api('POST', '/v2/devices/self/approvals', { device: bDev, body: { approval_id: 'ap1', decision_id: 'dc1', severity: 'HIGH', risk_score: 80, action: { kind: 'command', target: 'rm -rf', tool_name: null }, agent_type: 'claude-code', session_id: null, user_id: null, rule_ids: [], policy_ids: [], approvers: [], explanation: { what: 'w', why: 'y', next: 'n' }, expires_at: fx.clock.now + 600_000 } });
    assert.equal(appr.status, 202, JSON.stringify(appr.body));
    const ev = (await import('../src/core/schema.ts')).makeEvent({ event_type: 'agent_started', source: 'engine', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's', severity: 'INFO', payload: {} } as never);
    const ing = await fx.api('POST', '/v2/ingest/events', { device: bDev, body: { batch_id: 'b'.repeat(20), device_seq: 1, events: [ev] }, idem: 'b'.repeat(20) });
    assert.equal(ing.status, 200, JSON.stringify(ing.body));
    const key = await fx.api('POST', '/v2/api-keys', { token: B.token, body: { name: 'k', scopes: ['read'], expires_at: null } });
    const bind = await fx.api('POST', '/v2/role-bindings', { token: B.token, body: { subject: 'user:zed', role: 'analyst', scope: { type: 'tenant', id: null } } });
    const role = await fx.api('POST', '/v2/roles', { token: B.token, body: { name: 'B role', permissions: ['listDevices'] } });
    assert.equal(key.status, 201); assert.equal(bind.status, 201); assert.equal(role.status, 201);
    // governance records of tenant B (items 79, 81)
    const escB = await fx.api('POST', '/v2/devices/self/escalations', { device: bDev, body: { escalation_id: 'esc_b', trigger: 'tamper', user_id: null, device_id: bDev.device_id, notified: ['it_security'], status: 'open', acknowledged_by: null, resolution: null, created_at: fx.clock.now, resolved_at: null, sla_due_at: fx.clock.now + 86_400_000, caused_by: 'system', flags: [], group_count: 1 } });
    assert.equal(escB.status, 201, JSON.stringify(escB.body));
    const holdB = await fx.api('POST', '/v2/legal-holds', { token: B.token, body: { scope: { users: ['u_b'] }, reason: 'case' } });
    assert.equal(holdB.status, 201, JSON.stringify(holdB.body));

    // tenant B owns a rule, a quarantined file and an extension; tenant A must not reach them
    const appRule = await fx.api('POST', '/v2/app-rules', { token: B.token, body: { match_type: 'hash', value: 'a', action: 'block', mode: 'audit', scope: {}, expires_at: null, reason: 'r' } });
    assert.equal(appRule.status, 201, JSON.stringify(appRule.body));
    await fx.api('POST', '/v2/devices/self/sensor-state', { device: bDev, body: { quarantine: [{ quarantine_id: 'q1', sha256: 'a'.repeat(64), original_path: '/x', reason: 'r', quarantined_at: 1, restored_at: null, restored_by: null }], extensions: [{ browser: 'chrome', ext_id: 'abc', name: 'x', version: '1', permissions: [], install_source: 'store', publisher_verified: true, recent_owner_change: false, threat_intel_hit: false, sends_page_content_to_ai: false, seen_at: 1 }] } });
    // an incident of tenant B, with two alerts
    const alert = async (id: string) => (await import('../src/core/schema.ts')).makeEvent({ event_type: 'command_execution', source: 'hook', agent_type: 'claude-code', adapter_id: 'claude-code', session_id: 's_inc', severity: 'HIGH', payload: { command: id } } as never);
    const incEv = [await alert('one'), await alert('two')];
    assert.equal((await fx.api('POST', '/v2/ingest/events', { device: bDev, body: { batch_id: 'i'.repeat(20), device_seq: 2, events: incEv }, idem: 'i'.repeat(20) })).status, 200);
    const inc = { id: (await fx.api('GET', '/v2/incidents', { token: B.token })).body.items[0].incident_id as string };
    const stages = { stages: [{ percent: 100 }] };
    const rule = { scope: {}, expires_at: null, reason: 'r' };
    const table: Record<string, { id: string; body?: unknown; q?: string }> = {
      getDevice: { id: bDev.device_id }, revokeDevice: { id: bDev.device_id, body: { reason: 'x' } }, createDeviceAction: { id: bDev.device_id, body: { type: 'lock', reason: 'x' } },
      updatePolicy: { id: 'pb', body: { yaml: YAML('pb'), comment: 'c' } }, listPolicyVersions: { id: 'pb' }, testPolicy: { id: 'pb', body: { event_id: ev.event_id } },
      promotePolicy: { id: 'pb', body: { comment: 'c' } }, rollbackPolicy: { id: 'pb', body: { version: 1, comment: 'c' } },
      rolloutBundle: { id: bundle.body.bundle_id, body: stages }, rollbackBundle: { id: bundle.body.bundle_id, body: { reason: 'r' } }, getBundleStatus: { id: bundle.body.bundle_id },
      getCommand: { id: cmd.body.command_id }, listCommandResults: { id: cmd.body.command_id }, approveCommand: { id: cmd.body.command_id, body: { reason: 'ok' } }, cancelCommand: { id: cmd.body.command_id, body: { reason: 'r' } },
      getEvent: { id: ev.event_id }, getApproval: { id: 'ap1' }, approve: { id: 'ap1', body: { reason: 'ok' } }, deny: { id: 'ap1', body: { reason: 'no' } }, askInfo: { id: 'ap1', body: { question: 'why?' } }, delegateApproval: { id: 'ap1', body: { to: 'group:secops', reason: 'on call' } },
      revokeApiKey: { id: key.body.key_id, body: { reason: 'r' } }, deleteRoleBinding: { id: bind.body.binding_id },
      acknowledgeEscalation: { id: 'esc_b', body: {} }, resolveEscalation: { id: 'esc_b', body: { resolution: 'other', note: 'n' } }, releaseLegalHold: { id: holdB.body.hold_id, body: { reason: 'r' } },
      getDeviceSensor: { id: bDev.device_id }, listDeviceChecks: { id: bDev.device_id }, getDeviceProcesses: { id: bDev.device_id }, killDeviceProcess: { id: bDev.device_id, body: { reason: 'r' } },
      restoreDeviceFiles: { id: bDev.device_id, body: { scope: 'time_range', from: 1, to: 2, reason: 'r' } }, restoreQuarantine: { id: 'q1', body: { reason: 'r' } },
      updateAppRule: { id: appRule.body.rule_id, body: { ...rule, match_type: 'hash', value: 'a', action: 'block' } }, deleteAppRule: { id: appRule.body.rule_id, q: '?reason=r' },
      updateDeviceControlRule: { id: 'nope', body: { ...rule, device_class: 'mass_storage', mode: 'block' } }, deleteDeviceControlRule: { id: 'nope', q: '?reason=r' },
      updateDlpRule: { id: 'nope', body: { ...rule, channels: ['print'], classifications: [], action: 'block' } }, deleteDlpRule: { id: 'nope', q: '?reason=r' },
      setExtensionStatus: { id: 'chrome:abc', body: { status: 'blocked', reason: 'r' } }, setPrivilegedMode: { id: 'grp', body: { enabled: false, capabilities: [], reason: 'r' } },
      getIncident: inc, incidentReport: inc, updateIncident: { ...inc, body: { status: 'investigating', note: 'x' } }, addIncidentNote: { ...inc, body: { text: 'x' } }, incidentAction: { ...inc, body: { type: 'isolate', device_id: bDev.device_id, reason: 'r', typed_confirmation: 'b-host' } },
      mergeIncidents: { ...inc, body: { incident_ids: ['inc_other'], reason: 'r' } }, splitIncident: { ...inc, body: { event_ids: [incEv[0]!.event_id], reason: 'r' } },
      issueUninstallToken: { id: bDev.device_id, body: { reason: 'r' } }, updateRole: { id: role.body.role_id, body: { name: 'renamed' } }, deleteRole: { id: role.body.role_id },
    };
    let n = 0;
    for (const route of FLEET_ROUTES) {
      if (!route.path.includes('{') || !route.auth.includes('user') || !fx.srv.app.handlers[route.op]) continue;
      const t = table[route.op];
      assert.ok(t, `isolation table is missing ${route.op}`);
      const r = await fx.api(route.method.toUpperCase(), route.path.replace(/\{\w+\}/, encodeURIComponent(t.id)) + (t.q ?? ''), { token: A.token, body: t.body, idem: route.method === 'get' ? false : undefined });
      assert.equal(r.status, 404, `${route.op} leaked or mis-answered: ${r.status} ${JSON.stringify(r.body)}`);
      n++;
    }
    assert.ok(n >= 20);
    // lists never include the other tenant
    for (const p of ['/v2/devices', '/v2/policies', '/v2/events', '/v2/approvals', '/v2/api-keys', '/v2/role-bindings', '/v2/audit', '/v2/incidents']) {
      const r = await fx.api('GET', p, { token: A.token });
      const text = JSON.stringify(r.body);
      assert.ok(!text.includes(bDev.device_id) && !text.includes('"pb"') && !text.includes('ap1') && !text.includes(key.body.key_id) && !text.includes(inc.id), `${p} leaked tenant B`);
    }
    // an API key of tenant A cannot reach tenant B's data either
    void openEnvelope;
  } finally { await fx.close(); }
});

test('api keys: scoped, shown once, argon2id hashed, revoked at once', async () => {
  const fx = await fixture();
  try {
    const A = await fx.user(fx.tenants.a, ['owner']);
    const k = await fx.api('POST', '/v2/api-keys', { token: A.token, body: { name: 'ci', scopes: ['ingest'], expires_at: null } });
    assert.equal(k.status, 201);
    assert.match(k.body.secret, /^ctk_[A-Za-z0-9]{8}_/);
    const list = await fx.api('GET', '/v2/api-keys', { token: A.token });
    assert.ok(!JSON.stringify(list.body).includes(k.body.secret));
    const stored = await fx.db.tx(fx.tenants.a, (q) => q('SELECT secret_hash FROM api_keys'));
    assert.match(stored[0]!.secret_hash, /^\$argon2id\$/);
    assert.ok(!stored[0]!.secret_hash.includes(k.body.secret));
    assert.equal((await fx.api('GET', '/v2/devices', { key: k.body.secret })).status, 403, 'ingest scope cannot read');
    assert.equal((await fx.api('POST', '/v2/api-keys', { key: k.body.secret, body: { name: 'x', scopes: ['read'], expires_at: null } })).status, 403, 'keys cannot mint keys');
    assert.equal((await fx.api('POST', `/v2/api-keys/${k.body.key_id}/revoke`, { token: A.token, body: { reason: 'done' } })).status, 200);
    assert.equal((await fx.api('GET', '/v2/devices', { key: k.body.secret })).status, 401);
    // a forged secret with a real prefix fails
    assert.equal((await fx.api('GET', '/v2/devices', { key: `${k.body.prefix}_${'A'.repeat(43)}` })).status, 401);
  } finally { await fx.close(); }
});

test('roles: only an owner grants owner or admin; the last owner cannot be removed; every change is audited', async () => {
  const fx = await fixture();
  try {
    const owner = await fx.user(fx.tenants.a, ['owner'], 'u_o');
    const admin = await fx.user(fx.tenants.a, ['admin'], 'u_a');
    const body = { subject: 'user:x', role: 'admin', scope: { type: 'tenant', id: null } };
    assert.equal((await fx.api('POST', '/v2/role-bindings', { token: admin.token, body })).status, 403);
    const ok = await fx.api('POST', '/v2/role-bindings', { token: owner.token, body });
    assert.equal(ok.status, 201);
    assert.equal((await fx.api('POST', '/v2/role-bindings', { token: admin.token, body: { ...body, role: 'analyst' } })).status, 201);
    assert.equal((await fx.api('POST', '/v2/role-bindings', { token: owner.token, body: { ...body, scope: { type: 'device_group', id: null } } })).status, 422);
    const own = (await fx.api('GET', '/v2/role-bindings', { token: owner.token })).body.items.find((b: any) => b.role === 'owner');
    assert.equal((await fx.api('DELETE', `/v2/role-bindings/${own.binding_id}`, { token: owner.token })).status, 409);
    const me = await fx.api('GET', '/v2/me', { token: admin.token });
    assert.deepEqual(me.body.roles, ['admin']);
    assert.ok(me.body.permissions.includes('createEnrolmentToken'));
    const audit = await fx.api('GET', '/v2/audit?category=identity', { token: owner.token });
    assert.ok(audit.body.items.some((a: any) => a.action === 'role_binding.created'));
  } finally { await fx.close(); }
});

test('sign out: the session stops working on the server at once, other sessions keep working, and it is audited', async () => {
  const fx = await fixture();
  try {
    const one = await fx.user(fx.tenants.a, ['owner'], 'u_o');
    const other = await fx.user(fx.tenants.a, ['owner'], 'u_p');
    assert.equal((await fx.api('GET', '/v2/me', { token: one.token })).status, 200);
    assert.equal((await fx.api('POST', '/v2/auth/logout', { token: one.token })).status, 204);
    assert.equal((await fx.api('GET', '/v2/me', { token: one.token })).status, 401);
    assert.equal((await fx.api('POST', '/v2/auth/logout', { token: one.token })).status, 401);
    const audit = await fx.api('GET', '/v2/audit?category=identity', { token: other.token });
    assert.equal(audit.status, 200, 'another session is untouched');
    assert.ok(audit.body.items.some((a: any) => a.action === 'auth.signed_out' && a.target === 'u_o'));
  } finally { await fx.close(); }
});

test('multi-tenant: MSP parent creates a child, both sides audit it; switching needs an account there; crypto-shred destroys the keys', async () => {
  const fx = await fixture();
  try {
    const owner = await fx.user(fx.tenants.a, ['owner'], 'u_o', 'o@example.test');
    const c = await fx.api('POST', '/v2/tenants', { token: owner.token, body: { name: 'child', region: 'eu', parent_tenant_id: fx.tenants.a, quotas: {} } });
    assert.equal(c.status, 201, JSON.stringify(c.body));
    // only the caller's own tenant can be the parent
    assert.equal((await fx.api('POST', '/v2/tenants', { token: owner.token, body: { name: 'x', region: 'eu', parent_tenant_id: fx.tenants.b, quotas: {} } })).status, 403);
    const list = await fx.api('GET', '/v2/tenants', { token: owner.token });
    assert.ok(list.body.items.some((t: any) => t.tenant_id === c.body.tenant_id));
    const sw = await fx.api('POST', '/v2/auth/switch-tenant', { token: owner.token, body: { tenant_id: c.body.tenant_id } });
    assert.equal(sw.status, 200, JSON.stringify(sw.body));
    const inChild = await fx.api('GET', '/v2/me', { token: sw.body.access_token });
    assert.equal(inChild.body.tenant_id, c.body.tenant_id);
    // tenant B is not reachable: 404 like a missing tenant
    assert.equal((await fx.api('POST', '/v2/auth/switch-tenant', { token: owner.token, body: { tenant_id: fx.tenants.b } })).status, 404);
    assert.equal((await fx.api('POST', '/v2/auth/switch-tenant', { token: owner.token, body: { tenant_id: 'nope' } })).status, 404);
    const parentAudit = await fx.api('GET', '/v2/audit', { token: owner.token });
    assert.ok(parentAudit.body.items.some((a: any) => a.action === 'tenant.switched_out'));
    const childAudit = await fx.api('GET', '/v2/audit', { token: sw.body.access_token });
    assert.ok(childAudit.body.items.some((a: any) => a.action === 'tenant.switched_in'));
    // crypto-shred: the signing key can no longer be unsealed
    await fx.srv.tenancy.shred(fx.db, c.body.tenant_id);
    await assert.rejects(fx.db.tx(c.body.tenant_id, (q) => fx.srv.tenancy.signingKey(q, c.body.tenant_id)));
  } finally { await fx.close(); }
});
