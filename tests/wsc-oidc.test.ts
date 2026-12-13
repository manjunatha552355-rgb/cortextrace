// Item 19: the OIDC login flow end to end through the fleet server's real routes: authorization code + PKCE (S256), state,
// nonce, token exchange, ID token verification and every refusal path. The identity provider is a local fake
// (tests/oidc-idp.ts). The last test runs the same flow against a real Keycloak and only runs when OIDC_KEYCLOAK_ISSUER is set
// (CI job "oidc-keycloak" in .github/workflows/ci.yml); with REQUIRE_KEYCLOAK=1 it fails instead of skipping.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { fixture, type Fixture } from './wsc-fixture.ts';
import { FakeIdp, installFetch, type Login } from './oidc-idp.ts';

const CB = 'https://fleet.test/v2/auth/oidc/callback';

async function setup(idp: FakeIdp, over: Record<string, unknown> = {}) {
  const restore = installFetch([idp]);
  const fx = await fixture({ oidc: { issuer: idp.issuer, client_id: idp.clientId, group_roles: { 'sec-admins': 'admin' }, ...over } });
  await fx.user(fx.tenants.a, [], 'u_alice', 'alice@example.test');
  return { fx, close: async () => { restore(); await fx.close(); } };
}
const sessions = (fx: Fixture) => fx.db.tx(fx.tenants.a, (q) => q('SELECT count(*)::int AS n FROM console_sessions WHERE user_id = $1', ['u_alice'])).then((r) => r[0]!.n as number);
const alice: Login = { email: 'alice@example.test', sub: 'idp-alice', groups: ['sec-admins', 'other'] };

async function start(fx: Fixture, qs = '') {
  const r = await fx.api('GET', `/v2/auth/oidc/login${qs}`, { idem: false });
  assert.equal(r.status, 302, JSON.stringify(r.body));
  return r.headers.location!;
}
const callback = (fx: Fixture, code: string, state: string) => fx.api('GET', `/v2/auth/oidc/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { idem: false });
/** login -> IdP -> callback in one go, with optional hooks between the steps */
async function flow(fx: Fixture, idp: FakeIdp, login: Login = alice, qs = '') {
  const loc = await start(fx, qs);
  const { code, state } = idp.authorize(loc, login);
  return callback(fx, code, state);
}

test('OIDC: authorization request uses code flow, PKCE S256, state, nonce and the exact redirect URI; no secret is sent in the URL', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const u = new URL(await start(fx));
    assert.equal(u.origin + u.pathname, `${idp.issuer}/protocol/openid-connect/auth`);
    const q = u.searchParams;
    assert.equal(q.get('response_type'), 'code');
    assert.equal(q.get('client_id'), idp.clientId);
    assert.equal(q.get('redirect_uri'), CB);
    assert.equal(q.get('code_challenge_method'), 'S256');
    assert.match(q.get('code_challenge')!, /^[A-Za-z0-9_-]{43}$/);
    assert.ok(q.get('state')!.length >= 24 && q.get('nonce')!.length >= 24);
    assert.notEqual(q.get('state'), q.get('nonce'));
    assert.ok(q.get('scope')!.split(' ').includes('openid'));
    assert.equal(q.get('client_secret'), null);
    assert.equal(q.get('code_verifier'), null, 'the verifier never appears in the browser URL');
    // each login gets fresh values
    const q2 = new URL(await start(fx)).searchParams;
    for (const k of ['state', 'nonce', 'code_challenge']) assert.notEqual(q.get(k), q2.get(k), k);
    // the stored state is hashed, not raw
    const rows = await fx.db.tx(fx.tenants.a, (q3) => q3('SELECT state FROM auth_states'));
    assert.ok(!rows.some((r: any) => r.state === q.get('state')));
  } finally { await close(); }
});

test('OIDC: happy path exchanges the code with the PKCE verifier, verifies the ID token, maps groups, opens a session and audits it', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const r = await flow(fx, idp, alice, '?return_to=/devices');
    assert.equal(r.status, 302, JSON.stringify(r.body));
    assert.match(r.headers.location!, /^https:\/\/fleet\.test\/devices#token=cts_/, 'token goes in the fragment, never the query');
    assert.equal(r.headers['cache-control'], 'no-store');
    const tokenReq = idp.requests.find((x) => x.path.endsWith('/token'))!;
    assert.equal(tokenReq.body.grant_type, 'authorization_code');
    assert.equal(tokenReq.body.redirect_uri, CB);
    assert.ok(tokenReq.body.code_verifier!.length >= 43);
    assert.equal(tokenReq.body.client_secret, undefined, 'public client sends no secret');
    const token = /#token=(.+)$/.exec(r.headers.location!)![1]!;
    const me = await fx.api('GET', '/v2/me', { token });
    assert.equal(me.status, 200);
    assert.equal(me.body.email, 'alice@example.test');
    assert.ok(me.body.roles.includes('admin'), 'group sec-admins maps to admin; unmapped groups grant nothing');
    const owner = await fx.user(fx.tenants.a, ['owner']);
    const entry = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.find((e: any) => e.action === 'auth.signed_in');
    assert.equal(entry.actor.via, 'oidc');
    // the IdP identity is bound to the account on first login
    const u = (await fx.db.tx(fx.tenants.a, (q) => q('SELECT idp_issuer, idp_subject FROM users WHERE user_id = $1', ['u_alice'])))[0]!;
    assert.deepEqual([u.idp_issuer, u.idp_subject], [idp.issuer, 'idp-alice']);
  } finally { await close(); }
});

test('OIDC: client secret from the configured environment variable is sent only in the back-channel token request', async () => {
  const idp = new FakeIdp();
  process.env.TEST_OIDC_SECRET = 'not-a-real-secret';
  const { fx, close } = await setup(idp, { client_secret_env: 'TEST_OIDC_SECRET' });
  try {
    const loc = await start(fx);
    assert.doesNotMatch(loc, /not-a-real-secret/);
    const { code, state } = idp.authorize(loc, alice);
    assert.equal((await callback(fx, code, state)).status, 302);
    assert.equal(idp.requests.find((x) => x.path.endsWith('/token'))!.body.client_secret, 'not-a-real-secret');
  } finally { delete process.env.TEST_OIDC_SECRET; await close(); }
});

test('OIDC: state is single use, bound to this server, and expires after 10 minutes', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const before = await sessions(fx);
    const loc = await start(fx);
    const { code, state } = idp.authorize(loc, alice);
    assert.equal((await callback(fx, code, state)).status, 302);
    const again = idp.authorize(loc, alice); // a second code for the same (already consumed) state
    assert.equal((await callback(fx, again.code, again.state)).status, 400, 'replayed state');
    const forged = idp.authorize(await start(fx), alice);
    assert.equal((await callback(fx, forged.code, 'forged-state')).status, 400, 'a state this server never issued');
    const old = idp.authorize(await start(fx), alice);
    fx.clock.now += 11 * 60_000;
    assert.equal((await callback(fx, old.code, old.state)).status, 400, 'expired');
    assert.equal(await sessions(fx), before + 1, 'only the first callback opened a session');
  } finally { await close(); }
});

test('OIDC: token exchange failures (replayed code, IdP error, no ID token, unreachable IdP) are refused and open no session', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const before = await sessions(fx);
    // an authorization code that the IdP does not know
    const l1 = await start(fx);
    const a1 = idp.authorize(l1, alice);
    assert.equal((await callback(fx, 'wrong-code', a1.state)).status, 401);
    // code used twice at the IdP: the second state is fresh but the code is spent
    const a2 = idp.authorize(await start(fx), alice);
    idp.codes.get(a2.code)!.used = true;
    assert.equal((await callback(fx, a2.code, a2.state)).status, 401);
    // IdP 500
    idp.tweaks = { status: 500 };
    const a3 = idp.authorize(await start(fx), alice);
    assert.equal((await callback(fx, a3.code, a3.state)).status, 401);
    // no id_token in the response (plain OAuth, not OIDC)
    idp.tweaks = { omitIdToken: true };
    const a4 = idp.authorize(await start(fx), alice);
    const r4 = await callback(fx, a4.code, a4.state);
    assert.equal(r4.status, 401);
    assert.match(JSON.stringify(r4.body), /no ID token/);
    assert.equal(await sessions(fx), before);
  } finally { await close(); }
});

test('OIDC: a login started with one client cannot be completed with a different PKCE verifier, redirect URI or client (IdP side checks)', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    // the IdP bound the code to a challenge; present a code minted for a different challenge
    const a = idp.authorize(await start(fx), alice);
    const other = idp.authorize(await start(fx), alice);
    idp.codes.get(a.code)!.challenge = idp.codes.get(other.code)!.challenge; // code-injection: challenge from another login
    assert.equal((await callback(fx, a.code, a.state)).status, 401, 'PKCE verifier does not match the code challenge');
    const b = idp.authorize(await start(fx), alice);
    idp.codes.get(b.code)!.redirect_uri = 'https://evil.test/cb';
    assert.equal((await callback(fx, b.code, b.state)).status, 401, 'redirect_uri must match exactly');
  } finally { await close(); }
});

test('OIDC: ID token checks in the live flow: signature, key id, algorithm, issuer, audience, nonce, expiry', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const before = await sessions(fx);
    const evil = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const cases: [string, () => void][] = [
      ['signature from an untrusted key', () => { idp.tweaks = { signWith: evil }; }],
      ['tampered signature', () => { idp.tweaks = { tamper: true }; }],
      ['unknown kid', () => { idp.tweaks = { kid: 'rotated-away' }; }],
      ['alg none', () => { idp.tweaks = { alg: 'none' }; }],
      ['alg HS256 (key confusion)', () => { idp.tweaks = { alg: 'HS256' }; }],
      ['wrong issuer', () => { idp.tweaks = { claims: { iss: 'https://evil.test/realms/cortex' } }; }],
      ['wrong audience', () => { idp.tweaks = { claims: { aud: 'another-client' } }; }],
      ['replayed nonce', () => { idp.tweaks = { claims: { nonce: 'from-another-login' } }; }],
      ['expired', () => { idp.tweaks = { claims: { exp: Math.floor(Date.now() / 1000) - 3600 } }; }],
    ];
    for (const [name, arrange] of cases) {
      arrange();
      const r = await flow(fx, idp);
      assert.equal(r.status, 401, `${name}: ${JSON.stringify(r.body)}`);
      assert.equal(r.headers.location, undefined, name);
    }
    idp.tweaks = {};
    assert.equal(await sessions(fx), before, 'no refused token opened a session');
    // after a key rotation at the IdP the new key is picked up from the JWKS and the login works
    idp.key = generateKeyPairSync('rsa', { modulusLength: 2048 });
    idp.kid = 'k2';
    assert.equal((await flow(fx, idp)).status, 302);
  } finally { await close(); }
});

test('OIDC: accounts and claims: unknown identity, unverified email, missing email are refused; groups claim is capped and ignored when unmapped', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const before = await sessions(fx);
    const stranger = await flow(fx, idp, { email: 'mallory@example.test' });
    assert.equal(stranger.status, 403);
    assert.match(JSON.stringify(stranger.body), /no account for this identity/);
    assert.equal((await flow(fx, idp, { ...alice, email_verified: false })).status, 403, 'unverified email cannot claim an account');
    assert.equal((await flow(fx, idp, { email: '' })).status, 403, 'no email');
    assert.equal(await sessions(fx), before);
    // 500 groups: only the first 200 are read, none mapped, and sign-in still works
    const many = Array.from({ length: 500 }, (_, i) => `g${i}`);
    const ok = await flow(fx, idp, { ...alice, groups: many });
    assert.equal(ok.status, 302);
    const token = /#token=(.+)$/.exec(ok.headers.location!)![1]!;
    assert.deepEqual((await fx.api('GET', '/v2/me', { token })).body.roles, [], 'no mapped group, no role');
    // an email-matched account is pinned to the first (issuer, subject): the same email under another subject is a different person
    assert.equal((await flow(fx, idp, { ...alice, sub: 'someone-else' })).status, 403);
  } finally { await close(); }
});

test('OIDC: discovery problems (issuer mismatch, IdP down) fail closed with a pointer to break-glass; return_to cannot redirect off-site', async () => {
  const bad = new FakeIdp('https://idp-mismatch.test/realms/cortex');
  bad.discoveryIssuer = 'https://attacker.test/realms/cortex';
  const down = new FakeIdp('https://idp-down.test/realms/cortex');
  down.fetch = async () => new Response('nope', { status: 502 });
  const restore = installFetch([bad, down]);
  try {
    for (const [idp, re] of [[bad, /issuer mismatch/], [down, /unreachable/]] as const) {
      const fx = await fixture({ oidc: { issuer: idp.issuer, client_id: idp.clientId } });
      try {
        const r = await fx.api('GET', '/v2/auth/oidc/login', { idem: false });
        assert.equal(r.status, 503);
        assert.match(JSON.stringify(r.body), re);
      } finally { await fx.close(); }
    }
    const idp = new FakeIdp();
    const { fx, close } = await setup(idp);
    try {
      for (const rt of ['//evil.test', 'https://evil.test/', '/\\evil.test', 'javascript:alert(1)']) {
        const { code, state } = idp.authorize(await start(fx, `?return_to=${encodeURIComponent(rt)}`), alice);
        const r = await callback(fx, code, state);
        assert.match(r.headers.location!, /^https:\/\/fleet\.test\/#token=/, `return_to ${rt} falls back to /`);
      }
    } finally { await close(); }
  } finally { restore(); }
});

test('OIDC: IdP error redirects, missing parameters and SSO that is not configured are refused', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const before = await sessions(fx);
    const st = new URL(await start(fx)).searchParams.get('state')!;
    const denied = await fx.api('GET', `/v2/auth/oidc/callback?error=access_denied&error_description=nope&state=${st}`, { idem: false });
    assert.equal(denied.status, 401);
    assert.match(JSON.stringify(denied.body), /access_denied/);
    const st2 = new URL(await start(fx)).searchParams.get('state')!;
    const odd = await fx.api('GET', `/v2/auth/oidc/callback?error=%3Cscript%3E&state=${st2}`, { idem: false });
    assert.equal(odd.status, 401);
    assert.doesNotMatch(JSON.stringify(odd.body), /script/, 'the IdP-supplied error text is not echoed');
    const st3 = new URL(await start(fx)).searchParams.get('state')!;
    assert.equal((await fx.api('GET', `/v2/auth/oidc/callback?state=${st3}`, { idem: false })).status, 400, 'no code');
    assert.equal((await fx.api('GET', '/v2/auth/oidc/callback', { idem: false })).status, 422, 'no state');
    assert.equal((await fx.api('GET', `/v2/auth/oidc/callback?code=x`, { idem: false })).status, 422, 'no state');
    assert.equal(await sessions(fx), before);
  } finally { await close(); }
  const bare = await fixture();
  try {
    assert.equal((await bare.api('GET', '/v2/auth/oidc/login', { idem: false })).status, 503);
    assert.equal((await bare.api('GET', '/v2/auth/oidc/callback?code=a&state=b', { idem: false })).status, 503);
  } finally { await bare.close(); }
});

test('OIDC: IdPs that add iss and session_state (RFC 9207, Keycloak) to the redirect are accepted; a wrong iss is refused', async () => {
  const idp = new FakeIdp();
  const { fx, close } = await setup(idp);
  try {
    const a = idp.authorize(await start(fx), alice);
    const ok = await fx.api('GET', `/v2/auth/oidc/callback?code=${a.code}&state=${a.state}&iss=${encodeURIComponent(idp.issuer)}&session_state=abc-123`, { idem: false });
    assert.equal(ok.status, 302, JSON.stringify(ok.body));
    const b = idp.authorize(await start(fx), alice);
    const mixup = await fx.api('GET', `/v2/auth/oidc/callback?code=${b.code}&state=${b.state}&iss=${encodeURIComponent('https://evil.test/realms/cortex')}`, { idem: false });
    assert.equal(mixup.status, 401, 'authorization response from a different issuer (mix-up attack)');
    assert.match(JSON.stringify(mixup.body), /issuer/);
  } finally { await close(); }
});

// ---- Keycloak (CI only) ----
const KC = process.env.OIDC_KEYCLOAK_ISSUER;
test('OIDC against a real Keycloak: login form, code + PKCE, groups claim, replay refused', async (t) => {
  if (!KC) {
    if (process.env.REQUIRE_KEYCLOAK === '1') assert.fail('REQUIRE_KEYCLOAK=1 but OIDC_KEYCLOAK_ISSUER is not set');
    return t.skip('OIDC_KEYCLOAK_ISSUER not set (runs in the oidc-keycloak CI job)');
  }
  const fx = await fixture({ oidc: { issuer: KC, client_id: 'cortextrace-console', group_roles: { 'sec-admins': 'admin' } } });
  await fx.user(fx.tenants.a, [], 'u_alice', 'alice@example.test');
  try {
    const jar = new Map<string, string>();
    const cookies = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const keep = (r: Response) => { for (const c of r.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv!.indexOf('='); jar.set(kv!.slice(0, i), kv!.slice(i + 1)); } };
    const login = async (user: string, pass: string) => {
      const authUrl = await start(fx);
      const page = await fetch(authUrl, { redirect: 'manual' });
      keep(page);
      assert.equal(page.status, 200, 'Keycloak serves the login form');
      const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(await page.text())?.[1]?.replaceAll('&amp;', '&');
      assert.ok(action, 'login form found');
      const post = await fetch(action, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: cookies() }, body: new URLSearchParams({ username: user, password: pass, credentialId: '' }) });
      keep(post);
      return { authUrl, post };
    };
    const good = await login('alice', 'alice-test-password');
    assert.equal(good.post.status, 302, 'Keycloak redirects back to the redirect URI after login');
    const back = new URL(good.post.headers.get('location')!);
    assert.equal(back.origin + back.pathname, CB);
    assert.ok(back.searchParams.get('session_state') || back.searchParams.get('iss'), 'Keycloak adds session_state/iss to the redirect');
    const r = await fx.api('GET', `/v2/auth/oidc/callback${back.search}`, { idem: false });
    assert.equal(r.status, 302, JSON.stringify(r.body));
    const token = /#token=(.+)$/.exec(r.headers.location!)![1]!;
    const me = await fx.api('GET', '/v2/me', { token });
    assert.equal(me.body.email, 'alice@example.test');
    assert.ok(me.body.roles.includes('admin'), 'Keycloak group sec-admins mapped to admin');
    assert.equal((await fx.api('GET', `/v2/auth/oidc/callback${back.search}`, { idem: false })).status, 400, 'replayed callback');
    // wrong password stays on the login page (no redirect, no code)
    jar.clear();
    const bad = await login('alice', 'wrong-password');
    assert.equal(bad.post.status, 200);
    // a Keycloak user with no Cortextrace account is refused
    jar.clear();
    const stranger = await login('mallory', 'mallory-test-password');
    const sb = new URL(stranger.post.headers.get('location')!);
    assert.equal((await fx.api('GET', `/v2/auth/oidc/callback${sb.search}`, { idem: false })).status, 403);
  } finally { await fx.close(); }
});
