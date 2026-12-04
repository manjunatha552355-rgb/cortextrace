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
      const runs = (await fx.api('GET', '/v2/backups', { token: owner.token })).body.items;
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
