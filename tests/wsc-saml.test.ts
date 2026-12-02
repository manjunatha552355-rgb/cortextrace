// WS-C item 19: SAML 2.0 service provider (decision WSC-20). SP-initiated, HTTP-POST binding, signed assertion required.
// The identity provider is a throwaway RSA key and certificate made in this process (tests/saml-idp.ts).
import test from 'node:test';
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { fixture, type Fixture } from './wsc-fixture.ts';
import { makeIdp, signedLogin, assertionXml, responseXml, signElement, newId, type Idp } from './saml-idp.ts';

const ACS = 'https://fleet.test/v2/auth/saml/acs';
const SP = 'https://fleet.test/sp';

async function setup(over: Record<string, unknown> = {}) {
  const idp = await makeIdp();
  const fx = await fixture({ saml: { idp_entity_id: idp.entity_id, idp_sso_url: 'https://idp.test/sso', idp_cert_pem: idp.cert_pem, sp_entity_id: SP, group_roles: { 'sec-admins': 'admin' } }, ...over });
  await fx.user(fx.tenants.a, [], 'u_bob', 'bob@example.test');
  await fx.user(fx.tenants.a, ['owner'], 'u_root', 'root@example.test');
  return { fx, idp };
}

/** Starts a login like a browser: returns the AuthnRequest id and RelayState the IdP would echo. */
async function start(fx: Fixture, qs = '') {
  const r = await fx.api('GET', `/v2/auth/saml/login${qs}`, { idem: false });
  assert.equal(r.status, 302, JSON.stringify(r.body));
  const u = new URL(r.headers.location!);
  assert.equal(u.origin + u.pathname, 'https://idp.test/sso');
  const req = inflateRawSync(Buffer.from(u.searchParams.get('SAMLRequest')!, 'base64')).toString('utf8');
  const id = /ID="([^"]+)"/.exec(req)![1]!;
  assert.match(req, /AssertionConsumerServiceURL="https:\/\/fleet\.test\/v2\/auth\/saml\/acs"/);
  return { id, relay: u.searchParams.get('RelayState')!, req };
}
const acs = (fx: Fixture, b64: string, relay?: string, ct = 'application/x-www-form-urlencoded') =>
  fx.api('POST', '/v2/auth/saml/acs', { idem: false, headers: { 'content-type': ct }, body: Buffer.from(new URLSearchParams({ SAMLResponse: b64, ...(relay ? { RelayState: relay } : {}) }).toString()) });
const sessions = (fx: Fixture) => fx.db.tx(fx.tenants.a, (q) => q('SELECT count(*)::int AS n FROM console_sessions WHERE user_id = $1 OR user_id = $2', ['u_bob', 'u_root'])).then((r) => r[0]!.n as number);
const base = (idp: Idp, inResponseTo: string, over: Record<string, unknown> = {}) => ({ idp, acs: ACS, audience: SP, inResponseTo, nameId: 'bob@example.test', email: 'bob@example.test', ...over });

test('SAML: SP-initiated login with a signed assertion opens a session, maps IdP groups, audits it', async () => {
  const { fx, idp } = await setup();
  try {
    const s = await start(fx, '?return_to=/devices');
    assert.match(s.req, /AuthnRequest/);
    const ok = signedLogin(base(idp, s.id, { groups: ['sec-admins', 'other'] }));
    const r = await acs(fx, ok.b64, s.relay);
    assert.equal(r.status, 302, JSON.stringify(r.body));
    const loc = r.headers.location!;
    assert.match(loc, /^https:\/\/fleet\.test\/devices#token=cts_/);
    const token = /#token=(.+)$/.exec(loc)![1]!;
    const me = await fx.api('GET', '/v2/me', { token });
    assert.equal(me.status, 200);
    assert.equal(me.body.email, 'bob@example.test');
    assert.ok(me.body.roles.includes('admin'), 'group sec-admins maps to admin');
    const owner = await fx.user(fx.tenants.a, ['owner'], 'u_o9');
    const audit = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.find((e: any) => e.action === 'auth.signed_in');
    assert.equal(audit.actor.via, 'saml');
  } finally { await fx.close(); }
});

test('SAML: unsigned, wrongly signed, wrong audience, wrong issuer and expired assertions are refused; no session is opened', async () => {
  const { fx, idp } = await setup();
  try {
    const before = await sessions(fx);
    const attacker = await makeIdp(idp.entity_id, 'Attacker');
    const cases: [string, (id: string) => string][] = [
      ['unsigned assertion', (id) => Buffer.from(responseXml({ idp, acs: ACS, inResponseTo: id, inner: assertionXml(base(idp, id)) }).xml).toString('base64')],
      ['unsigned assertion inside a signed response', (id) => {
        const r = responseXml({ idp, acs: ACS, inResponseTo: id, inner: assertionXml(base(idp, id)) });
        return Buffer.from(signElement(r.xml, r.id, idp.key_pem, idp.cert_pem, 'Response')).toString('base64');
      }],
      ['signed by a key the server does not trust', (id) => signedLogin(base(attacker, id)).b64],
      ['wrong audience', (id) => signedLogin(base(idp, id, { audience: 'https://other-sp.test' })).b64],
      ['wrong issuer', (id) => signedLogin(base(idp, id, { issuer: 'https://evil-idp.test' })).b64],
      ['expired NotOnOrAfter', (id) => signedLogin(base(idp, id, { now: Date.now() - 3_600_000, notBefore: Date.now() - 3_660_000, notOnOrAfter: Date.now() - 1_800_000 })).b64],
      ['not yet valid', (id) => signedLogin(base(idp, id, { notBefore: Date.now() + 3_600_000, notOnOrAfter: Date.now() + 4_000_000 })).b64],
      ['tampered after signing (subject changed)', (id) => Buffer.from(Buffer.from(signedLogin(base(idp, id)).b64, 'base64').toString().replace('bob@example.test</saml:NameID>', 'root@example.test</saml:NameID>')).toString('base64')],
      ['not XML', () => Buffer.from('hello').toString('base64')],
    ];
    for (const [name, build] of cases) {
      const s = await start(fx);
      const r = await acs(fx, build(s.id), s.relay);
      assert.equal(r.status, 401, `${name}: ${JSON.stringify(r.body)}`);
      assert.equal(r.headers.location, undefined, name);
    }
    assert.equal(await sessions(fx), before, 'no session was opened by any refused response');
    // refused responses do not burn the login: the real response for the same login still works afterwards
    const s = await start(fx);
    await acs(fx, signedLogin(base(attacker, s.id)).b64, s.relay);
    assert.equal((await acs(fx, signedLogin(base(idp, s.id)).b64, s.relay)).status, 302);
  } finally { await fx.close(); }
});

test('SAML: replayed responses and assertion ids are refused; IdP-initiated and foreign logins are refused', async () => {
  const { fx, idp } = await setup();
  try {
    const s1 = await start(fx);
    const one = signedLogin(base(idp, s1.id));
    assert.equal((await acs(fx, one.b64, s1.relay)).status, 302);
    assert.equal((await acs(fx, one.b64, s1.relay)).status, 400, 'the same response again: login already used');
    // the same signed assertion id presented for a second, genuinely started login
    const s2 = await start(fx);
    const replay = signedLogin(base(idp, s2.id, { assertionId: one.assertionId }));
    assert.equal((await acs(fx, replay.b64, s2.relay)).status, 401, 'assertion id seen before');
    // a captured response replayed against a new login: InResponseTo names the first request
    const s3 = await start(fx);
    assert.equal((await acs(fx, one.b64, s3.relay)).status, 401, 'InResponseTo does not match a pending request');
    // IdP-initiated: no RelayState, or InResponseTo that this server never sent
    assert.equal((await acs(fx, signedLogin(base(idp, newId())).b64)).status, 400, 'no RelayState');
    const s4 = await start(fx);
    assert.equal((await acs(fx, signedLogin(base(idp, newId())).b64, s4.relay)).status, 401, 'unsolicited response');
    assert.equal((await acs(fx, signedLogin(base(idp, s4.id)).b64, 'made-up-relay-state')).status, 400, 'unknown RelayState');
    // an expired login (10 minutes) cannot be completed
    const s5 = await start(fx);
    fx.clock.now += 11 * 60_000;
    assert.equal((await acs(fx, signedLogin(base(idp, s5.id)).b64, s5.relay)).status, 400);
  } finally { await fx.close(); }
});

test('SAML: XML signature wrapping does not let a forged identity in', async () => {
  const { fx, idp } = await setup();
  try {
    const before = await sessions(fx);
    // the attacker legitimately holds a signed assertion for bob (a low-privilege user) and wants to become root
    const forged = (id: string, inner = '') => assertionXml(base(idp, id, { nameId: 'root@example.test', email: 'root@example.test' })).replace('</saml:Assertion>', `${inner}</saml:Assertion>`);
    const variants: [string, (id: string, signed: string) => string][] = [
      ['forged assertion first, signed one in Extensions', (id, signed) => responseXml({ idp, acs: ACS, inResponseTo: id, inner: forged(id), extensions: `<samlp:Extensions>${signed}</samlp:Extensions>` }).xml],
      ['forged assertion carries the signed one in Advice', (id, signed) => responseXml({ idp, acs: ACS, inResponseTo: id, inner: forged(id, `<saml:Advice>${signed}</saml:Advice>`) }).xml],
      ['two assertions (forged then signed)', (id, signed) => responseXml({ idp, acs: ACS, inResponseTo: id, inner: forged(id) + signed }).xml],
      ['two assertions (signed then forged)', (id, signed) => responseXml({ idp, acs: ACS, inResponseTo: id, inner: signed + forged(id) }).xml],
      ['forged assertion reuses the signed assertion id', (id, signed) => {
        const sid = /ID="([^"]+)"/.exec(signed)![1]!;
        return responseXml({ idp, acs: ACS, inResponseTo: id, inner: forged(id).replace(/ID="[^"]+"/, `ID="${sid}"`) + signed }).xml;
      }],
    ];
    for (const [name, build] of variants) {
      const s = await start(fx);
      const legit = signedLogin(base(idp, s.id));
      const r = await acs(fx, Buffer.from(build(s.id, legit.signedAssertion)).toString('base64'), s.relay);
      assert.equal(r.status, 401, `${name}: ${JSON.stringify(r.body)}`);
      assert.equal(r.headers.location, undefined, name);
    }
    assert.equal(await sessions(fx), before);
  } finally { await fx.close(); }
});

test('SAML: input handling (content type, relay state, return_to) and not configured', async () => {
  const { fx, idp } = await setup();
  try {
    const s = await start(fx, '?return_to=//evil.example/x');
    const r = await acs(fx, signedLogin(base(idp, s.id)).b64, s.relay);
    assert.equal(r.status, 302);
    assert.ok(r.headers.location!.startsWith('https://fleet.test/#token='), 'open redirect refused: return_to falls back to /');
    const s2 = await start(fx);
    assert.equal((await acs(fx, signedLogin(base(idp, s2.id)).b64, s2.relay, 'application/json')).status, 415);
    assert.equal((await fx.api('POST', '/v2/auth/saml/acs', { idem: false, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: Buffer.from('RelayState=x') })).status, 422, 'SAMLResponse is required');
    // an identity without an account is refused, not created
    const s3 = await start(fx);
    assert.equal((await acs(fx, signedLogin(base(idp, s3.id, { nameId: 'nobody@example.test', email: 'nobody@example.test' })).b64, s3.relay)).status, 403);
  } finally { await fx.close(); }
  const plain = await fixture();
  try { assert.equal((await plain.api('GET', '/v2/auth/saml/login', { idem: false })).status, 503); } finally { await plain.close(); }
});
