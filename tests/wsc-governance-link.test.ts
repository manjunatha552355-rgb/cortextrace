// WS-C: governance records from a real engine to a real mTLS listener (items 77, 79, 81): the engine pins its governance
// key, queues consents, escalations and backup runs in its outbox and the server stores them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './wsc-fixture.ts';
import { FleetClient } from '../src/fleet/client.ts';
import { fleetTransport, startFleetLink } from '../src/fleet/link.ts';
import { withEngine, tempDir } from './helpers.ts';

const DEV = { hostname: 'laptop', os: 'linux' as const, os_version: '6', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null };

test('engine to server: consent, escalation and backup run arrive, are verified and show in the lists; a forged record is refused for good', async () => {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const t = tempDir();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner'], 'u_admin');
    const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: admin.token, body: { tags: [], mode: 'managed', max_uses: 5, expires_at: fx.clock.now + 3600_000 } });
    const client = await FleetClient.enrol(t.dir, { server_url: `https://127.0.0.1:${l.port}`, token: tok.body.token, ca_pem: fx.srv.pki.root.pem, device: DEV });
    await withEngine(async (engine) => {
      const link = startFleetLink(engine, { dir: t.dir, version: '2.0.0', poll_ms: 3_600_000 });
      assert.ok(link && engine.gov.fleet, 'the link gives governance its transport');
      const flush = () => engine.gov.outbox.flush(engine.gov.fleet, () => false);

      // a real escalation and a real backup run on the engine
      const e = engine.gov.escalations.raise({ trigger: 'tamper', user_id: 'u_1', device_id: engine.deviceId, caused_by: 'user' });
      engine.gov.backups.run();
      assert.ok(engine.gov.outbox.pending() >= 2);
      assert.ok((await flush()) >= 2, 'delivered');
      assert.equal(engine.gov.outbox.pending(), 0);

      const owner = await fx.user(fx.tenants.a, ['owner', 'auditor']);
      const escs = (await fx.api('GET', '/v2/escalations', { token: owner.token })).body.items;
      assert.equal(escs.length, 1);
      assert.equal(escs[0].escalation_id, e.escalation_id);
      assert.equal(escs[0].device_id, client.state.device_id, 'the certificate decides the device');
      assert.deepEqual(escs[0].notified, e.notified);
      // the run the device reported (the listener's own maintenance timer may add the server's daily backup of type audit_anchors at any moment)
      const runs = (await fx.api('GET', '/v2/backups', { token: owner.token })).body.items.filter((r: any) => r.type === 'endpoint_logs');
      assert.equal(runs.length, 1);
      assert.equal(runs[0].status, 'ok');

      // consent: the key was pinned by the first delivery; a record signed with it verifies, a forged one is permanent
      const acts = (await fx.api('GET', '/v2/audit?limit=100', { token: owner.token })).body.items.map((x: any) => x.action);
      assert.ok(acts.includes('device.governance_key_pinned'));
      const tr = fleetTransport(client, engine.gov.keys);
      const rec = { consent_id: 'c_e2e', user_id: 'u_1', notice_version: '1', notice_sha256: 'a'.repeat(64), language: 'en', choices: { baseline: true }, status: 'given', method: 'click', given_at: 1, withdrawn_at: null, app_version: '2', shared_comment: null };
      const { canonical } = await import('../src/storage/audit.ts');
      await tr.call('shipConsent', { ...rec, device_signature: engine.gov.keys.sign(canonical(rec)) }, 'consent-c_e2e-given-1');
      await assert.rejects(tr.call('shipConsent', { ...rec, consent_id: 'c_forged', device_signature: engine.gov.keys.sign('something else') }, 'consent-c_forged-given-1'), (err: Error & { permanent?: boolean }) => err.permanent === true && /refused \(403\)/.test(err.message));
      assert.deepEqual((await fx.api('GET', '/v2/consents', { token: owner.token })).body.items.map((c: any) => c.consent_id), ['c_e2e']);
      link!.stop();
    });
  } finally { t.cleanup(); await l.close(); await fx.close(); }
});

test('engine to server: key rotation reaches the server before anything signed with the new key; queued consents are signed again; device legal holds arrive', async () => {
  const fx = await fixture({ listen: { host: '127.0.0.1', port: 0 }, hostnames: ['localhost', '127.0.0.1'] });
  const l = await fx.srv.listen();
  const t = tempDir();
  try {
    const admin = await fx.user(fx.tenants.a, ['owner', 'auditor'], 'u_admin');
    const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: admin.token, body: { tags: [], mode: 'managed', max_uses: 5, expires_at: fx.clock.now + 3600_000 } });
    const client = await FleetClient.enrol(t.dir, { server_url: `https://127.0.0.1:${l.port}`, token: tok.body.token, ca_pem: fx.srv.pki.root.pem, device: DEV });
    await withEngine(async (engine) => {
      const link = startFleetLink(engine, { dir: t.dir, version: '2.0.0', poll_ms: 3_600_000 });
      assert.ok(link);
      const { canonical } = await import('../src/storage/audit.ts');
      const flush = () => engine.gov.outbox.flush(engine.gov.fleet, () => false);
      const rec = (id: string) => ({ consent_id: id, user_id: 'u_1', notice_version: '1', notice_sha256: 'a'.repeat(64), language: 'en', choices: { baseline: true }, status: 'given', method: 'click', given_at: 1, withdrawn_at: null, app_version: '2', shared_comment: null });
      const signed = (id: string) => ({ ...rec(id), device_signature: engine.gov.keys.sign(canonical(rec(id))) });

      engine.gov.outbox.enqueue('shipConsent', signed('c_before'), 'consent-c_before-given-1');
      assert.ok((await flush()) >= 1);
      const oldFp = engine.gov.keys.fingerprint();

      // consent waiting in the outbox when the key is rotated, and a hold made on the device
      engine.gov.outbox.enqueue('shipConsent', signed('c_queued'), 'consent-c_queued-given-2');
      engine.gov.rotateKey({ actor: { type: 'user', id: 'os:alice', role: 'admin', via: 'desktop' }, reason: 'laptop was reimaged' });
      assert.notEqual(engine.gov.keys.fingerprint(), oldFp);
      engine.gov.outbox.enqueue('shipConsent', signed('c_after'), 'consent-c_after-given-3');
      engine.gov.backups.createHold({ users: ['u_held'] }, 'legal inquiry', { actor: { type: 'user', id: 'os:alice', role: 'owner', via: 'desktop' } });
      assert.ok((await flush()) >= 3);

      const ids = (await fx.api('GET', '/v2/consents', { token: admin.token })).body.items.map((c: any) => c.consent_id).sort();
      assert.deepEqual(ids, ['c_after', 'c_before', 'c_queued'], 'nothing was lost to the rotation');
      const acts = (await fx.api('GET', '/v2/audit?limit=100', { token: admin.token })).body.items.map((x: any) => x.action);
      assert.ok(acts.includes('device.governance_key_rotated'));
      assert.ok(!acts.includes('consent.rejected'));
      assert.equal(engine.gov.keys.pendingRotation(), null, 'the proof is dropped once the server has it');
      const holds = (await fx.api('GET', '/v2/legal-holds', { token: admin.token })).body.items;
      assert.equal(holds.length, 1);
      assert.deepEqual(holds[0].scope, { users: ['u_held'] });

      // an engine whose key was swapped without the proof is refused for good
      const rogue = fleetTransport(client, { publicKeyPem: () => '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n', fingerprint: () => 'f'.repeat(64), pendingRotation: () => null, clearRotation: () => {} });
      await assert.rejects(rogue.call('shipConsent', signed('c_rogue'), 'consent-c_rogue-given-9'), (err: Error & { permanent?: boolean }) => err.permanent === true);
      link!.stop();
    });
  } finally { t.cleanup(); await l.close(); await fx.close(); }
});
