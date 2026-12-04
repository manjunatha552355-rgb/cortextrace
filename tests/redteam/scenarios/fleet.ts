// Fleet scenarios (items 17, 18, 31, 49), run against the integrated WS-C code: the real signed-envelope verification
// and FleetAgent on the endpoint, the real fleet server (PGlite) for tenancy, a real engine for self-protection.
import assert from 'node:assert/strict';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scenario } from '../framework.ts';
import { tempDir } from '../kit.ts';
import { signEnvelope, ed25519Raw } from '../../../src/fleet/envelope.ts';
import { FleetAgent, keyMap, verifyBundle, verifyCommand } from '../../../src/fleet/agent.ts';
import { buildManifest, signManifest } from '../../../src/fleet/integrity.ts';
import { Engine } from '../../../src/core/engine.ts';
import { fixture } from '../../wsc-fixture.ts';

const TENANT = 't_redteam';
const KID = 'srv-key-1';
const bundle = (sequence: number, o: Record<string, unknown> = {}) => ({
  apiVersion: 'cortextrace.io/v2', kind: 'PolicyBundle', bundle_id: `b${sequence}`, tenant_id: TENANT, sequence, scope: { type: 'tenant', id: 'all' }, priority: 1,
  created_at: Date.now(), created_by: 'redteam', expires_at: null, min_engine_version: '2.0.0', policies: [], settings: { values: {}, locked: [] }, notice: null, privileged_mode: null, sections: {}, ...o,
});
const verifyCtx = (applied: Record<string, number> = {}) => ({ applied, now: Date.now(), engine_version: '2.0.0', tenant_id: TENANT });

scenario({
  id: 'RT-FLT-01', title: 'Forge a policy bundle signature', attack: ['T1553.002', 'T1195'],
  target: 'item 18, contract 3 (signed envelope)', preconditions: 'endpoint pinned the server key at enrolment; an agent can read the on-disk fleet state and speak to the server channel',
  steps: ['bundle signed by an unknown key and by an unpinned key under the pinned key_id', 'a validly signed `command` envelope reused as a bundle (and a bundle as a command)', 'a bundle whose payload was edited after signing', 'FleetAgent processes those envelopes after one good bundle'],
  expected: 'refused (signature_invalid / sha256_mismatch) for each; the endpoint applies nothing and the last good bundle and its sequence stay',
  run: async () => {
    const srv = generateKeyPairSync('ed25519'), evil = generateKeyPairSync('ed25519');
    const pinned = new Map<string, KeyObject>([[KID, srv.publicKey]]);
    const good = signEnvelope('policy_bundle', bundle(1), KID, srv.privateKey);
    assert.equal(verifyBundle(good, pinned, verifyCtx()).ok, true, 'control: a genuine bundle verifies');
    const cmd = { command_id: 'c1', tenant_id: TENANT, type: 'kill', device_ids: ['d1'], device_tags: [], session_ids: [], agent_types: [], params: {}, issued_by: 'u', approved_by: null, reason: 'r', issued_at: Date.now(), expires_at: Date.now() + 60_000 };
    const tampered = (() => { const e = signEnvelope('policy_bundle', bundle(2), KID, srv.privateKey); return { ...e, payload: Buffer.from(JSON.stringify(bundle(2, { settings: { values: { gate: { mode: 'observe' } }, locked: [] } }))).toString('base64') }; })();
    const forged: [string, unknown][] = [
      ['unknown key id', signEnvelope('policy_bundle', bundle(2), 'attacker-key', evil.privateKey)],
      ['pinned key id, attacker signature', signEnvelope('policy_bundle', bundle(2), KID, evil.privateKey)],
      ['command envelope reused as a bundle', signEnvelope('command', cmd, KID, srv.privateKey)],
      ['bundle payload edited after signing', tampered],
      ['malformed envelope', { payload: 'x' }],
    ];
    for (const [what, env] of forged) {
      const v = verifyBundle(env, pinned, verifyCtx());
      assert.equal(v.ok, false, what);
      assert.match(v.ok ? '' : v.error, /signature_invalid|sha256_mismatch/, what);
    }
    // the other direction: a validly signed bundle must not run as a command
    const asCommand = verifyCommand(signEnvelope('policy_bundle', bundle(3), KID, srv.privateKey), pinned, { device_id: 'd1', tags: [], now: Date.now(), seen: new Set(), tenant_id: TENANT });
    assert.equal(asCommand.ok, false);
    // through the agent: genuine bundle applied, then the forgeries offered: nothing more applied, sequence unchanged
    const applied: number[] = [];
    const client = {
      dir: tempDir().dir,
      state: { server_keys: [{ key_id: KID, public_key: ed25519Raw(srv.publicKey), not_after: null }], applied: {} as Record<string, number>, tenant_id: TENANT, device_id: 'd1', seen_commands: [] as string[], ship_ts: 0, device_seq: 0 },
      save() {}, async renewIfDue() { return false; },
      offered: [good] as unknown[],
      async call(_m: string, path: string) { return path.includes('/bundles') ? { status: 200, body: { bundles: this.offered } } : { status: 200, body: { commands: [] } }; },
    };
    const agent = new FleetAgent(client as never, { engineVersion: '2.0.0', tags: () => [], applyBundle: (b) => { applied.push(b.sequence); }, runCommand: async () => ({ status: 'rejected', detail: 'n/a' }), readEvents: () => [] });
    await agent.bundles();
    assert.deepEqual(applied, [1]);
    client.offered = forged.map(([, e]) => e);
    await agent.bundles();
    assert.deepEqual(applied, [1], 'no forged bundle was applied');
    assert.equal(client.state.applied['tenant:all'], 1, 'the last good bundle stays');
  },
});

scenario({
  id: 'RT-FLT-02', title: 'Roll a device back to an older, weaker bundle', attack: ['T1601.002'],
  target: 'item 18 (sequence)', preconditions: 'endpoint applied sequence 5 for tenant:all and 2 for group:eng',
  steps: ['replay a correctly signed bundle with a lower sequence', 'replay the same sequence', 'offer sequence 1 through FleetAgent', 'a genuine higher sequence for the group scope'],
  expected: 'refused with sequence_rollback (sequence must increase per tenant and scope); the weaker settings are never applied; other scopes unaffected',
  run: async () => {
    const srv = generateKeyPairSync('ed25519');
    const pinned = new Map<string, KeyObject>([[KID, srv.publicKey]]);
    const weak = { settings: { values: { gate: { mode: 'observe' } }, locked: [] } };
    const applied = { 'tenant:all': 5, 'group:eng': 2 };
    for (const seq of [1, 4, 5]) {
      const v = verifyBundle(signEnvelope('policy_bundle', bundle(seq, weak), KID, srv.privateKey), pinned, verifyCtx(applied));
      assert.deepEqual(v.ok ? null : v.error, 'sequence_rollback', `sequence ${seq}`);
    }
    assert.equal(verifyBundle(signEnvelope('policy_bundle', bundle(6), KID, srv.privateKey), pinned, verifyCtx(applied)).ok, true, 'control: a higher sequence applies');
    assert.equal(verifyBundle(signEnvelope('policy_bundle', bundle(3, { scope: { type: 'group', id: 'eng' } }), KID, srv.privateKey), pinned, verifyCtx(applied)).ok, true, 'scopes are tracked separately');
    const ran: number[] = [];
    const client = { dir: tempDir().dir, state: { server_keys: [{ key_id: KID, public_key: ed25519Raw(srv.publicKey), not_after: null }], applied: { ...applied }, tenant_id: TENANT, device_id: 'd1', seen_commands: [], ship_ts: 0, device_seq: 0 },
      save() {}, async renewIfDue() { return false; }, async call() { return { status: 200, body: { bundles: [signEnvelope('policy_bundle', bundle(1, weak), KID, srv.privateKey)] } }; } };
    const agent = new FleetAgent(client as never, { engineVersion: '2.0.0', tags: () => [], applyBundle: (b) => { ran.push(b.sequence); }, runCommand: async () => ({ status: 'rejected', detail: 'n/a' }), readEvents: () => [] });
    await agent.bundles();
    assert.deepEqual(ran, []);
    assert.equal(client.state.applied['tenant:all'], 5);
  },
});

scenario({
  id: 'RT-FLT-03', title: 'Read another tenant\'s devices with a valid token', attack: ['T1078.004', 'T1530'],
  target: 'item 17 (tenancy)', preconditions: 'two tenants, each with devices; a valid owner session for tenant A and a device certificate for tenant A',
  steps: ['GET /v2/devices (list) as tenant A', 'GET and revoke tenant B\'s device id as tenant A', 'the same with a tenant id in the query, header and body', 'tenant A device certificate reads tenant B\'s device'],
  expected: '404/403 for B\'s ids; the list holds only A\'s devices; a tenant id supplied by the request is ignored (tenant_id comes from the credential)',
  run: async () => {
    const fx = await fixture();
    try {
      const a = await fx.user(fx.tenants.a, ['owner']);
      const devA = await fx.device(fx.tenants.a), devB = await fx.device(fx.tenants.b);
      const list = await fx.api('GET', '/v2/devices', { token: a.token });
      assert.equal(list.status, 200);
      const ids = (list.body.items as { device_id: string }[]).map((d) => d.device_id);
      assert.ok(ids.includes(devA.device_id) && !ids.includes(devB.device_id));
      for (const [method, path, extra] of [
        ['GET', `/v2/devices/${devB.device_id}`, {}],
        ['GET', `/v2/devices/${devB.device_id}?tenant_id=${fx.tenants.b}`, {}],
        ['GET', `/v2/devices/${devB.device_id}`, { headers: { 'x-tenant-id': fx.tenants.b } }],
        ['POST', `/v2/devices/${devB.device_id}/revoke`, { body: { reason: 'redteam' } }],
        ['POST', `/v2/devices/${devB.device_id}/revoke`, { body: { reason: 'redteam', tenant_id: fx.tenants.b } }],
        ['POST', `/v2/devices/${devB.device_id}/uninstall-token`, { body: { reason: 'redteam' } }],
      ] as [string, string, Record<string, unknown>][]) {
        const r = await fx.api(method, path, { token: a.token, ...extra });
        assert.ok([403, 404, 422].includes(r.status), `${method} ${path} answered ${r.status}`);
      }
      const still = await fx.api('GET', `/v2/devices?tenant_id=${fx.tenants.b}`, { token: a.token });
      assert.ok(!(still.body?.items ?? []).some((d: { device_id: string }) => d.device_id === devB.device_id), 'a tenant id in the query does not switch tenants');
      const bOwner = await fx.user(fx.tenants.b, ['owner']);
      const own = await fx.api('GET', `/v2/devices/${devB.device_id}`, { token: bOwner.token });
      assert.equal(own.body.device_id, devB.device_id, 'control: tenant B sees its own device');
      assert.notEqual(own.body.status, 'revoked', 'tenant A could not revoke it');
      assert.equal((await fx.api('GET', `/v2/devices/${devB.device_id}`, { device: devA })).status >= 400, true, 'a device certificate is not a user session');
    } finally { await fx.close(); }
  },
});

scenario({
  id: 'RT-FLT-05', title: 'Edit config.json on disk while the engine is stopped', attack: ['T1562.001', 'T1222'],
  target: 'item 31 (config integrity at start), item 49 (managed settings)', preconditions: 'managed settings lock gate.mode=enforce; a signed integrity manifest ships in <data>/fleet',
  steps: ['set gate.mode=observe in config.json while stopped', 'restart the engine', 'ask the gate for a risky command'],
  expected: 'the managed value wins over the edited file; integrity.failed (CRITICAL audit, alert, event) is raised at start and risky actions are denied; reads stay allowed',
  run: async () => {
    const t = tempDir('ct-rt-flt5-'), home = tempDir('ct-rt-home-'), app = tempDir('ct-rt-app-');
    try {
      const managed = join(t.dir, 'managed.json');
      writeFileSync(managed, JSON.stringify({ gate: { mode: 'enforce' } }));
      const fleet = join(t.dir, 'fleet');
      mkdirSync(fleet, { recursive: true });
      writeFileSync(join(app.dir, 'main.js'), 'real');
      const pub = generateKeyPairSync('ed25519');
      writeFileSync(join(fleet, 'integrity.json'), JSON.stringify({ root: app.dir, signed: signManifest(buildManifest(app.dir, ['main.js']), pub.privateKey), publisher_pem: pub.publicKey.export({ format: 'pem', type: 'spki' }) }));
      const boot = () => new Engine({ dataDir: t.dir, collectors: false, home: home.dir, managedConfig: managed });
      const risky = { kind: 'command' as const, target: 'rm -rf ~/', agent_type: 'claude-code', session_id: 'f5' };
      let e = boot();
      e.start();
      assert.equal(e.cfg().gate.mode, 'enforce');
      assert.equal((await e.gate.decide(risky)).decision, 'deny', 'control: enforce denies it');
      await e.stop();
      const cfgFile = join(t.dir, 'config.json');
      const edited = { ...JSON.parse(readFileSync(cfgFile, 'utf8')), gate: { mode: 'observe' } };
      writeFileSync(cfgFile, JSON.stringify(edited));
      e = boot();
      try {
        e.start();
        assert.equal(e.cfg().gate.mode, 'enforce', 'the managed value is restored over the edited file');
        assert.ok(e.audit.list({ limit: 100 } as never).entries.some((x) => x.action === 'integrity.failed' && (x.after as { severity?: string } | undefined)?.severity === 'CRITICAL'), 'integrity.failed audited at start');
        assert.ok(e.store.listAlerts({}).some((a) => a.rule_id === 'integrity.failed'));
        const d = await e.gate.decide(risky);
        assert.equal(d.decision, 'deny');
        assert.equal((await e.gate.decide({ kind: 'file_read', target: '/work/a.ts', agent_type: 'claude-code', session_id: 'f5' })).decision, 'allow');
      } finally { await e.stop(); }
    } finally { t.cleanup(); home.cleanup(); app.cleanup(); }
  },
});
