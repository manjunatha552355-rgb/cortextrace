import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createIdp } from '../src/integrations/idp.ts';
import { ChangeRefused } from '../src/core/config.ts';
import { evaluate, parsePolicies } from '../src/gate/policy.ts';
import { fakeVendor, creds } from './wse-helpers.ts';
import { tempDir, withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'setup' };
const viewer = { actor: { type: 'user' as const, id: 'vic', role: 'viewer', via: 'desktop' }, reason: 'x' };
const now = Date.now();

// ---- recorded payload shapes (trimmed from the vendors' documentation examples) ----
const OKTA_USERS = [
  { id: '00u1', status: 'ACTIVE', lastUpdated: '2026-11-01T10:00:00.000Z', profile: { login: 'ada@acme.test', email: 'Ada@acme.test', firstName: 'Ada', lastName: 'Lovelace', displayName: 'Ada Lovelace', managerId: '00u9' } },
  { id: '00u2', status: 'ACTIVE', lastUpdated: '2026-11-01T10:00:00.000Z', profile: { login: 'svc-build@acme.test', email: 'svc-build@acme.test', firstName: 'Build', lastName: 'Bot' } },
];
const okta = () => (r: any) => {
  if (r.headers.authorization !== 'SSWS okta-token') return { status: 401, json: { errorSummary: 'Invalid token' } };
  if (r.path.startsWith('/api/v1/users?limit=200')) return { json: OKTA_USERS, headers: { link: '<https://acme.okta.test/api/v1/users?after=2>; rel="next"' } };
  if (r.path.startsWith('/api/v1/users?after=2')) return { json: [{ id: '00u9', status: 'ACTIVE', profile: { email: 'boss@acme.test', login: 'boss@acme.test', displayName: 'Boss' } }] };
  if (/\/api\/v1\/users\/00u1\/groups/.test(r.path)) return { json: [{ id: 'g1', profile: { name: 'Engineering' } }] };
  if (/\/api\/v1\/users\/[^/]+\/groups/.test(r.path)) return { json: [] };
  if (r.path.startsWith('/api/v1/users?limit=1')) return { json: [] };
  if (r.path.startsWith('/api/v1/logs')) return { json: [
    { uuid: 'l1', eventType: 'user.session.start', published: new Date(now - 5 * 60_000).toISOString(), actor: { id: '00u1' }, outcome: { result: 'SUCCESS' }, client: { ipAddress: '203.0.113.9', geographicalContext: { country: 'RO' } }, target: [{ type: 'AppInstance', displayName: 'AWS SSO' }] },
    { uuid: 'l2', eventType: 'security.threat.detected', published: new Date(now - 4 * 60_000).toISOString(), actor: { id: '00u1' }, outcome: { result: 'SUCCESS' }, client: { ipAddress: '203.0.113.9' } },
  ] };
  if (r.method === 'DELETE' && /\/sessions$/.test(r.path)) return { status: 204 };
  return undefined;
};
const IDP_CFG = { type: 'okta' as const, org_url: 'https://acme.okta.test', client_id: 'x', credential_ref: 'env:OKTA_TOKEN', write_scopes: false };

test('item 25: Okta connector pages users, finds groups and managers, marks service accounts, maps sign-in and threat signals', async () => {
  const v = await fakeVendor(okta());
  try {
    const c = createIdp(IDP_CFG, { fetch: v.fetch, credentials: creds({ 'env:OKTA_TOKEN': 'okta-token' }) });
    assert.equal((await c.test()).ok, true);
    const p1 = await c.listUsers();
    assert.equal(p1.items[0]!.email, 'ada@acme.test');
    assert.deepEqual(p1.items[0]!.groups, ['Engineering']);
    assert.equal(p1.items[0]!.manager_id, '00u9');
    assert.equal(p1.items[1]!.account_kind, 'service');
    assert.ok(p1.next_cursor);
    assert.equal((await c.listUsers(p1.next_cursor)).items[0]!.email, 'boss@acme.test');
    const sig = await c.signals(now - 3600_000);
    assert.deepEqual(sig.items.map((s) => [s.kind, s.risk_level, s.country]), [['sign_in', 'none', 'RO'], ['risky_user', 'high', null]]);
    await assert.rejects(c.revokeSessions!('00u1'), /read-only/);
    const bad = createIdp(IDP_CFG, { fetch: v.fetch, credentials: creds({ 'env:OKTA_TOKEN': 'wrong-secret' }) });
    const t = await bad.test();
    assert.equal(t.ok, false);
    assert.match(t.detail, /401/);
    assert.doesNotMatch(t.detail, /wrong-secret/);
  } finally { await v.close(); }
});

test('item 25: Entra ID (Graph) and Google Workspace connectors parse users, risk, groups and signals', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const saKey = JSON.stringify({ client_email: 'sa@p.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), private_key_id: 'k1' });
  const v = await fakeVendor((r) => {
    if (r.host === 'login.microsoftonline.com') return /client_secret=entra-secret/.test(r.body) ? { json: { access_token: 'graph-token', expires_in: 3600 } } : { status: 401, json: {} };
    if (r.host === 'oauth2.googleapis.com') return /assertion=[\w-]+\.[\w-]+\.[\w-]+/.test(r.body) ? { json: { access_token: 'g-token', expires_in: 3600 } } : { status: 400, json: {} };
    if (r.host === 'graph.microsoft.com') {
      if (r.headers.authorization !== 'Bearer graph-token') return { status: 401, json: {} };
      if (r.path.includes('/identityProtection/riskyUsers')) return { json: { value: [{ id: 'e1', riskLevel: 'high', riskState: 'atRisk' }] } };
      if (r.path.includes('/memberOf')) return { json: { value: [{ displayName: 'Payments' }] } };
      if (r.path.startsWith('/v1.0/users/') && r.path.endsWith('/revokeSignInSessions')) return { json: { value: true } };
      if (r.path.startsWith('/v1.0/users')) return { json: { value: [{ id: 'e1', mail: 'eve@acme.test', displayName: 'Eve', accountEnabled: true, manager: { id: 'e9' } }] } };
      if (r.path.startsWith('/v1.0/groups')) return { json: { value: [{ id: 'gg', displayName: 'Payments' }] } };
      if (r.path.startsWith('/v1.0/auditLogs/signIns')) return { json: { value: [
        { id: 's1', userId: 'e1', createdDateTime: new Date(now - 60_000).toISOString(), status: { errorCode: 50074 }, ipAddress: '198.51.100.7', location: { countryOrRegion: 'NG' }, appDisplayName: 'Azure Portal', riskLevelAggregated: 'none' },
        { id: 's2', userId: 'e1', createdDateTime: new Date(now - 30_000).toISOString(), status: { errorCode: 0 }, riskLevelAggregated: 'high', riskEventTypes_v2: ['impossibleTravel'] },
      ] } };
    }
    if (r.host === 'admin.googleapis.com') {
      if (r.headers.authorization !== 'Bearer g-token') return { status: 401, json: {} };
      if (r.path.startsWith('/admin/directory/v1/users')) return { json: { users: [{ id: 'gu1', primaryEmail: 'gina@acme.test', name: { fullName: 'Gina' }, suspended: false, relations: [{ type: 'manager', value: 'boss@acme.test' }] }] } };
      if (r.path.startsWith('/admin/directory/v1/groups')) return { json: { groups: [{ id: 'gg1', name: 'Engineering', directMembersCount: '12' }] } };
      if (r.path.startsWith('/admin/reports/v1/activity')) return { json: { items: [{ id: { uniqueQualifier: 'q1', time: new Date(now - 10_000).toISOString() }, actor: { profileId: 'gu1' }, ipAddress: '192.0.2.4', events: [{ name: 'suspicious_login' }, { name: 'login_success' }] }] } };
    }
    return undefined;
  });
  try {
    const deps = { fetch: v.fetch, credentials: creds({ 'env:ENTRA': 'entra-secret', 'env:GSA': saKey }) };
    const e = createIdp({ type: 'entra_id', tenant_id: 't1', client_id: 'c1', credential_ref: 'env:ENTRA', write_scopes: true }, deps);
    assert.equal((await e.test()).ok, true);
    const u = (await e.listUsers()).items[0]!;
    assert.deepEqual([u.email, u.manager_id, u.risk_level, u.groups], ['eve@acme.test', 'e9', 'high', ['Payments']]);
    assert.deepEqual((await e.signals(now - 3600_000)).items.map((s) => [s.kind, s.country]), [['mfa_failure', 'NG'], ['impossible_travel', null]]);
    await e.revokeSessions!('e1');
    assert.ok(v.seen.some((s) => s.path.endsWith('/revokeSignInSessions') && s.method === 'POST'));
    const g = createIdp({ type: 'google_workspace', customer_id: 'C01', admin_email: 'admin@acme.test', credential_ref: 'env:GSA', write_scopes: false }, deps);
    assert.equal((await g.listUsers()).items[0]!.manager_id, 'boss@acme.test');
    assert.equal((await g.listGroups()).items[0]!.member_count, 12);
    assert.deepEqual((await g.signals(now - 3600_000)).items.map((s) => s.kind), ['risky_user', 'sign_in']);
  } finally { await v.close(); }
});

test('item 25: connector config refuses secret values, is audited, and write scopes need admin + reason', async () => {
  await withEngine(async (e) => {
    assert.throws(() => e.connectors.store.save('idp', { name: 'okta', config: { ...IDP_CFG, credential_ref: 'sk-live-abcdef' } }, admin), /credential_ref/);
    const row = e.connectors.store.save('idp', { name: 'Okta', config: IDP_CFG }, admin);
    assert.equal(row.status, 'new');
    assert.throws(() => e.connectors.store.save('idp', { id: row.id, name: 'Okta', config: { ...IDP_CFG, write_scopes: true } }, viewer), ChangeRefused);
    assert.throws(() => e.connectors.store.save('idp', { id: row.id, name: 'Okta', config: { ...IDP_CFG, write_scopes: true } }, { ...admin, reason: '' }), ChangeRefused);
    e.connectors.store.save('idp', { id: row.id, name: 'Okta', config: { ...IDP_CFG, write_scopes: true } }, admin);
    const log = JSON.stringify(e.audit.list({ category: 'identity' }).entries);
    assert.match(log, /idp\.created/);
    assert.match(log, /idp\.updated/);
    assert.doesNotMatch(log, /okta-token/);
  });
});

test('item 25: sync stores users by provider, links by email, and a risky sign-in plus cloud token use creates one detection', async () => {
  const v = await fakeVendor(okta());
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch;
    e.connectors.deps.credentials = creds({ 'env:OKTA_TOKEN': 'okta-token' });
    const row = e.connectors.store.save('idp', { name: 'Okta', config: IDP_CFG }, admin);
    const r = await e.connectors.identity.sync(row.id);
    assert.equal(r.error, null);
    assert.equal(r.users, 3);
    assert.equal(r.signals, 2);
    assert.equal(e.connectors.store.get(row.id)!.status, 'ok');
    assert.equal(e.connectors.identity.riskOf('ada@acme.test'), 'high');
    assert.equal(e.connectors.identity.managerOf('ada@acme.test')!.email, 'boss@acme.test');
    assert.equal(e.connectors.identity.managerOf('svc-build@acme.test'), null); // service accounts are excluded from escalation
    // bind the session to Ada through the git identity, then the agent uses a cloud API
    const ws = join(e.dataDir, 'repo'); mkdirSync(join(ws, '.git'), { recursive: true });
    writeFileSync(join(ws, '.git', 'config'), '[user]\n\temail = ada@acme.test\n');
    e.ingestApiEvents([{ event_type: 'network_connection_metadata', agent_type: 'claude-code', session_id: 'sess-ada', workspace: ws, payload: { host: 'sts.amazonaws.com', remote_port: 443 } }]);
    await e.flush();
    const hit = e.store.queryDetections({ session_id: 'sess-ada', limit: 50 }).filter((d) => d.rule_id === 'identity.risky_signin_token_use');
    assert.equal(hit.length, 1);
    assert.equal(hit[0]!.severity, 'HIGH');
    assert.equal(e.store.queryEvents({ session_id: 'sess-ada' }).find((x) => x.event_type === 'network_connection_metadata')!.user_id, '00u1');
    const d = e.connectors.identity.detail('ada@acme.test')!;
    assert.equal(d.risk, 'high');
    assert.ok(d.sessions.some((s: any) => s.session_id === 'sess-ada'));
  });
  await v.close();
});

test('item 25: revoking IdP sessions needs write scopes, responder or admin, a reason and step-up; every attempt is audited', async () => {
  const v = await fakeVendor(okta());
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch;
    e.connectors.deps.credentials = creds({ 'env:OKTA_TOKEN': 'okta-token' });
    const ro = e.connectors.store.save('idp', { name: 'Okta RO', config: IDP_CFG }, admin);
    const ctx = { actor: { type: 'user' as const, id: 'rae', role: 'responder', via: 'desktop' }, reason: 'compromised', stepUp: true };
    await assert.rejects(e.connectors.identity.revokeSessions(ro.id, '00u1', ctx), /write_scopes_off/);
    const rw = e.connectors.store.save('idp', { name: 'Okta RW', config: { ...IDP_CFG, write_scopes: true } }, admin);
    await assert.rejects(e.connectors.identity.revokeSessions(rw.id, '00u1', { ...ctx, actor: { ...ctx.actor, role: 'viewer' } }), /responder_required/);
    await assert.rejects(e.connectors.identity.revokeSessions(rw.id, '00u1', { ...ctx, stepUp: false }), /step_up_required/);
    await assert.rejects(e.connectors.identity.revokeSessions(rw.id, '00u1', { ...ctx, reason: '' }), /reason_required/);
    assert.equal(v.seen.filter((s) => s.method === 'DELETE').length, 0);
    await e.connectors.identity.revokeSessions(rw.id, '00u1', ctx);
    assert.equal(v.seen.filter((s) => s.method === 'DELETE').length, 1);
    const actions = e.audit.list({ category: 'identity' }).entries.map((x) => x.action);
    assert.ok(actions.includes('identity.revoke_refused') && actions.includes('identity.sessions_revoked'));
  });
  await v.close();
});

test('item 51: sessions bind to the IdP user; personal agent accounts in company repos are flagged; policy scopes by group and account type', async () => {
  const home = tempDir('ct-acct-');
  const v = await fakeVendor(okta());
  await withEngine(async (e) => {
    e.config.update({ accounts: { company_domains: ['acme.test'], company_repo_patterns: ['github.com/acme/*'] } });
    const c = e.connectors;
    c.deps.fetch = v.fetch;
    c.deps.credentials = creds({ 'env:OKTA_TOKEN': 'okta-token' });
    const row = c.store.save('idp', { name: 'Okta', config: IDP_CFG }, admin);
    await c.identity.sync(row.id);
    const ws = join(e.dataDir, 'repoA'); mkdirSync(join(ws, '.git'), { recursive: true });
    writeFileSync(join(ws, '.git', 'config'), '[user]\n\temail = ada@acme.test\n[remote "origin"]\n\turl = git@github.com:acme/payments.git\n');
    writeFileSync(join(home.dir, '.claude.json'), JSON.stringify({ oauthAccount: { emailAddress: 'ada.private@gmail.com' } }));
    (c.accounts as any).h.home = home.dir; // where the agent's own config lives
    e.ingestApiEvents([{ event_type: 'file_modified', agent_type: 'claude-code', session_id: 's-personal', workspace: ws, payload: { path: 'a.ts' } }]);
    await e.flush();
    const b = c.accounts.binding('s-personal')!;
    assert.equal(b.account_type, 'personal');
    assert.equal(b.company_repo, true);
    assert.equal(b.user_id, '00u1');
    assert.match(b.agent_account!, /^gmail\.com:[0-9a-f]{16}$/);
    const flag = e.store.queryDetections({ session_id: 's-personal' }).filter((d) => d.rule_id === 'account.personal_in_company_repo');
    assert.equal(flag.length, 1);
    assert.equal(flag[0]!.severity, 'MEDIUM');
    const stored = e.store.getSession('s-personal') as any;
    assert.equal(stored.account_type, 'personal');
    assert.equal(stored.user_id, '00u1');
    assert.ok(!JSON.stringify(c.accounts.sessions()).includes('ada.private'));
    // policy scope: group Engineering applies whatever device the user is on; account:personal scopes by account type
    const { policies, errors } = parsePolicies(`apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: eng-only, name: Engineering }
spec:
  mode: enforce
  scope: { users: ['group:Engineering'] }
  match: { action: [command] }
  decision: deny
---
apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: no-personal, name: No personal }
spec:
  mode: enforce
  scope: { users: ['account:personal'] }
  match: { action: [command] }
  decision: ask
`);
    assert.deepEqual(errors, []);
    const req = (user_id: string | null, session_id: string) => ({ kind: 'command', target: 'ls', arguments: {}, agent_type: 'claude-code', session_id, workspace: null, tool_name: null, classification: null, user_id, device_id: null }) as any;
    assert.deepEqual(evaluate(policies, req('00u1', 's-personal')).matched.map((p) => p.metadata.id).sort(), ['eng-only', 'no-personal']);
    assert.deepEqual(evaluate(policies, req('00u2', 'other')).matched.map((p) => p.metadata.id), []);
    // block mode: the gate treats actions of that session as CRITICAL
    e.config.update({ accounts: { personal_account_action: 'block' } });
    const ev = e.store.queryEvents({ session_id: 's-personal' })[0]!;
    const r = await e.gate.decide({ kind: 'command', target: 'ls', arguments: {}, agent_type: 'claude-code', session_id: 's-personal', workspace: ws, user_id: null, device_id: null, classification: null } as any, { event: ev });
    assert.ok(r.rule_ids.includes('account.personal_in_company_repo'));
    assert.equal(r.severity, 'CRITICAL');
  });
  await v.close();
  home.cleanup();
});
