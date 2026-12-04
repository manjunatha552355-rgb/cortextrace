// WS-D governance: items 76 (notice), 77 (records), 78 (withdrawal), 79 (escalation), 81 (backups, retention, audit cut).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, privateDecrypt, constants, createDecipheriv } from 'node:crypto';
import { readFileSync, mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withEngine, tempDir } from './helpers.ts';
import type { Engine } from '../src/core/engine.ts';
import { SYSTEM_CHANGE, type ChangeContext } from '../src/core/config.ts';
import { canonical } from '../src/storage/audit.ts';
import { verifySignature } from '../src/governance/keys.ts';
import { routeEscalation, escalationMessage, wireEscalation } from '../src/governance/escalation.ts';
import { decryptBackup } from '../src/governance/backup.ts';
import { FileBlobStore } from '../src/storage/blobs.ts';
import { FLEET_ROUTES, consentRecord, consentView, escalationSchema, escalationShip, backupRun } from '../src/contracts/fleet.ts';
import { alertMessageSchema, type AlertMessage, type NotificationChannel } from '../src/contracts/connectors.ts';
import type { FleetTransport } from '../src/governance/outbox.ts';

const desk = (role: string | null = 'admin'): ChangeContext => ({ actor: { type: 'user', id: 'os:alice', role, via: 'desktop' } });
const cli: ChangeContext = { actor: { type: 'user', id: 'os:alice', role: 'admin', via: 'cli' }, reason: 'scripted' };
const it: ChangeContext = { actor: { type: 'user', id: 'it-bob', role: 'responder', via: 'fleet' } };
const H = 3600_000;

const managed = (e: Engine, mode: 'managed' | 'work_profile' | 'headless' = 'managed') => e.config.update({ consent: { device_mode: mode } }, SYSTEM_CHANGE);
const choicesAll = (e: Engine) => Object.fromEntries(e.gov.consent.notice().items.map((i) => [i.id, true]));
async function events(e: Engine) { await e.flush(); return e.store.queryEvents({ limit: 1000 }); }
function capture(e: Engine) { const seen: string[] = []; e.on('batch', (b: { events: { event_type: string }[] }) => seen.push(...b.events.map((x) => x.event_type))); return seen; }
function stubChannel(): NotificationChannel & { sent: AlertMessage[] } {
  const sent: AlertMessage[] = [];
  return { type: 'slack', sent, test: async () => ({ ok: true, detail: 'stub' }), deliver: async (m) => { alertMessageSchema.parse(m); sent.push(m); return { external_ref: `msg-${sent.length}` }; } };
}

test('personal mode keeps v1 behaviour: nothing is gated, the onboarding acknowledgement is recorded and never leaves the device', async () => {
  await withEngine(async (e) => {
    assert.equal(e.gov.consent.state(), 'not_required');
    e.ingestApiEvents([{ event_type: 'tool_call', agent_type: 'sdk-agent', payload: { tool_name: 'x' } }]);
    assert.equal((await events(e)).filter((x) => x.event_type === 'tool_call').length, 1, 'collected before any acknowledgement');
    assert.equal(e.gov.gateRestriction(), null);
    const st = e.gov.consent.status();
    assert.equal(st.needs_prompt, true);
    assert.equal(st.blocking, false, 'personal users are never blocked');
    e.gov.consent.give({ baseline: true }, desk());
    assert.equal(e.gov.consent.status().needs_prompt, false);
    assert.equal(e.gov.outbox.pending(), 0, 'personal records are not shipped');
  });
});

test('item 76: on a managed device nothing but the consent event is recorded or emitted before acknowledgement', async () => {
  await withEngine(async (e) => {
    managed(e);
    const out = capture(e);
    assert.equal(e.gov.consent.state(), 'pending');
    e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', payload: { command: 'ls' } }]);
    await e.handleHook('claude-code', 'PreToolUse', { session_id: 's1', cwd: '/w', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf build' } });
    // restricted gate while pending: risky actions do not run, read-only ones do; nothing about them is recorded
    assert.equal((await e.decideAction({ kind: 'command', target: 'git push', agent_type: 'sdk-agent' })).decision, 'deny');
    assert.equal((await e.decideAction({ kind: 'file_read', target: '/w/a.txt', agent_type: 'sdk-agent' })).decision, 'allow');
    assert.equal(e.hookContext('claude-code').failClosed, true, 'hooks fail closed while restricted');
    assert.equal((await events(e)).length, 0);
    e.gov.consent.give(choicesAll(e), desk());
    await e.flush();
    assert.deepEqual([...new Set(out)], ['consent_given'], 'the only event that left the engine before acknowledgement');
    e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', payload: { command: 'ls' } }]);
    assert.equal((await events(e)).filter((x) => x.event_type === 'command_execution').length, 1, 'collection starts after acknowledgement');
    assert.equal(e.gov.consent.state(), 'active');
    assert.equal(e.store.db.prepare('SELECT COUNT(*) n FROM gate_decisions').get()!.n, 0, 'restricted decisions were not recorded');
  });
});

test('item 76: the notice is generated from the configuration and changes when a capability is enabled', async () => {
  await withEngine(async (e) => {
    managed(e);
    const n1 = e.gov.consent.notice();
    assert.deepEqual(n1.items.map((i) => i.id), ['baseline']);
    assert.equal(n1.legal_review, 'pending', 'local template wording awaits lawyer review');
    assert.ok(n1.text.includes('Data Protection Board of India'));
    assert.ok(n1.categories.some((c) => c.id === 'processes' && c.retention.includes('30 days')));
    e.gov.consent.give({ baseline: true }, desk());
    e.config.update({ privacy: { prompts: 'full' } }, { ...desk(), reason: 'replay pilot' });
    const n2 = e.gov.consent.notice();
    assert.notEqual(n2.version, n1.version);
    assert.deepEqual(n2.items.map((i) => [i.id, i.required]), [['baseline', true], ['content_capture', false]], 'one unticked checkbox per optional capability');
    assert.equal(e.gov.consent.status().needs_prompt, true, 'version change prompts again');
    assert.equal(e.store.db.prepare(`SELECT COUNT(*) n FROM audit_log WHERE action = 'notice.published'`).get()!.n, 2);
    // fleet text replaces the local template and is shown per language
    e.gov.consent.setFleetNotice({ version: 'acme-3', sha256: 'a'.repeat(64), texts: { en: 'Acme notice', hi: 'एक्मे सूचना' } }, SYSTEM_CHANGE);
    assert.equal(e.gov.consent.notice('hi').text, 'एक्मे सूचना');
    assert.equal(e.gov.consent.notice('kn').language, 'en', 'falls back to English when no translation exists');
  });
});

test('item 77: every consent event creates exactly one record linked into the chain, and the export verifies', async () => {
  await withEngine(async (e, dir) => {
    managed(e);
    e.config.update({ privacy: { prompts: 'redacted' } }, { ...desk(), reason: 'r' });
    const before = e.audit.head().seq;
    const g = e.gov.consent.give({ baseline: true, content_capture: true }, desk());
    const rows = e.store.db.prepare('SELECT * FROM ws_d_consents').all();
    assert.equal(rows.length, 1);
    const entry = e.audit.get(g.audit_seq)!;
    assert.equal(entry.action, 'consent.given');
    assert.equal(entry.category, 'consent');
    assert.equal(entry.target, g.record.consent_id);
    assert.ok(e.audit.list({ category: 'consent' }).entries.filter((x) => x.seq > before && x.action.startsWith('consent.')).length === 1);
    assert.throws(() => e.store.db.prepare(`UPDATE ws_d_consents SET status = 'given'`).run(), /append-only/, 'admins cannot edit records');
    const file = join(dir, 'history.jsonl');
    await e.gov.consent.export(file);
    const lines = readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const trailer = lines.pop();
    for (const r of lines) {
      const { device_signature, device_id: _d, audit_seq: _a, received_at: _r, tier: _t, ...rec } = r;
      assert.ok(verifySignature(canonical(rec), device_signature, trailer.public_key), 'signature verifies');
      assert.ok(!verifySignature(canonical({ ...rec, choices: {} }), device_signature, trailer.public_key), 'and detects edits');
    }
    assert.equal(e.audit.verify().ok, true);
  });
});

test('item 79: no manager known for the person routes to IT only and flags the missing data', async () => {
  await withEngine(async (e) => {
    managed(e);
    e.gov.consent.give({ baseline: true }, desk());
    const w = e.gov.consent.withdraw(['baseline'], desk());
    const esc = e.gov.escalations.get(w.escalation_id!)!;
    assert.deepEqual(esc.notified, ['it_security']);
    assert.ok(esc.flags.includes('manager_missing'));
  });
});

test('item 78: withdrawal only from the app window, rate limited, restricted mode, collection stops, escalation raised', async () => {
  const ch = stubChannel();
  await withEngine(async (e) => {
    managed(e);
    // the reporting manager comes from the identity connector (item 25), keyed by the person's identity
    const idn = e.store.db.prepare('INSERT INTO wse_identity_users (provider_id,idp_id,email,display_name,manager_id,groups,active,account_kind,risk_level,last_sync) VALUES (?,?,?,?,?,?,?,?,?,?)');
    idn.run('okta', e.gov.userId, 'alice@example.test', 'Alice', 'mgr-1', '[]', 1, 'person', null, Date.now());
    idn.run('okta', 'mgr-1', 'bob@example.test', 'Bob', null, '[]', 1, 'person', null, Date.now());
    e.gov.consent.give({ baseline: true }, desk());
    assert.throws(() => e.gov.consent.withdraw(['baseline'], cli), /only in the desktop app/, 'a script cannot withdraw');
    const w = e.gov.consent.withdraw(['baseline'], desk(), { comment: 'private reason' });
    assert.equal(w.state, 'restricted');
    assert.ok(w.escalation_id);
    assert.equal(e.gov.consent.collecting(), false);
    e.ingestApiEvents([{ event_type: 'tool_call', agent_type: 'sdk-agent' }]);
    assert.equal((await events(e)).filter((x) => x.event_type === 'tool_call').length, 0, 'stopped at once');
    assert.equal((await e.decideAction({ kind: 'command', target: 'make', agent_type: 'sdk-agent' })).decision, 'deny', 'restricted: observe-only agents');
    const esc = e.gov.escalations.get(w.escalation_id!)!;
    assert.deepEqual(esc.notified, ['it_security', 'bob@example.test']);
    await new Promise((r) => setImmediate(r));
    assert.equal(ch.sent.length, 1);
    assert.ok(!JSON.stringify(ch.sent[0]).includes('private reason'), 'the comment is never sent unless shared');
    assert.ok(!/wrong|violat|suspici/i.test(JSON.stringify(ch.sent[0])), 'no wording that implies wrongdoing');
    // re-consent at any time; a second withdrawal within 10 minutes is refused and still recorded
    e.gov.consent.give({ baseline: true }, desk());
    assert.equal(e.gov.escalations.get(w.escalation_id!)!.resolution, 're_consented');
    assert.throws(() => e.gov.consent.withdraw(['baseline'], desk()), /rate_limited/);
    assert.equal(e.audit.list({ action: 'consent.change_rate_limited' }).entries.length, 1);
    const ev = (await events(e)).find((x) => x.event_type === 'consent_withdrawn')!;
    assert.equal((ev.payload as any).escalation_id, w.escalation_id);
  }, { governance: { channels: [ch] } });
});

test('item 78: withdrawing an optional capability turns it off and anonymises its data, unless a legal hold applies', async () => {
  await withEngine(async (e) => {
    managed(e);
    e.config.update({ privacy: { prompts: 'full' } }, { ...desk(), reason: 'r' });
    e.gov.consent.give({ baseline: true, content_capture: true }, desk());
    await e.handleHook('claude-code', 'UserPromptSubmit', { session_id: 's', cwd: '/w', hook_event_name: 'UserPromptSubmit', prompt: 'secret plan text' });
    const stored = async () => JSON.stringify((await events(e)).filter((x) => x.event_type === 'prompt_observed').map((x) => x.payload));
    assert.ok((await stored()).includes('secret plan text'));
    e.gov.backups.createHold({ devices: [e.deviceId] }, 'litigation 42', desk());
    const w1 = e.gov.consent.withdraw(['content_capture'], desk());
    assert.deepEqual(w1.deletion, { deleted: 0, held: true }, 'user is told a hold applies');
    assert.ok((await stored()).includes('secret plan text'));
    assert.equal(e.gov.escalations.get(w1.escalation_id!)!.trigger, 'optional_consent_withdrawn');
    assert.deepEqual(e.gov.escalations.get(w1.escalation_id!)!.notified, ['it_security'], 'information only');
    // capability is off immediately: new prompts are metadata only
    await e.handleHook('claude-code', 'UserPromptSubmit', { session_id: 's', cwd: '/w', hook_event_name: 'UserPromptSubmit', prompt: 'later prompt' });
    assert.ok(!(await stored()).includes('later prompt'));
    e.gov.backups.releaseHold(e.gov.backups.holds()[0]!.hold_id, 'case closed', desk());
    assert.equal(e.gov.consent.deleteContent(0, desk()).deleted >= 1, true);
    assert.ok(!(await stored()).includes('secret plan text'), 'deletion job removed the content');
    assert.ok(e.audit.list({ action: 'data.deleted' }).entries.length >= 1, 'deletion job audited');
  });
});

test('item 78: personal device (work profile): withdrawal schedules a selective wipe after the grace period, cancelled by re-consent', async () => {
  await withEngine(async (e) => {
    managed(e, 'work_profile');
    e.gov.consent.give({ work_profile: true }, desk());
    const w = e.gov.consent.withdraw(['work_profile'], desk());
    assert.equal(w.state, 'work_profile_off');
    assert.equal(e.gov.escalations.get(w.escalation_id!)!.trigger, 'personal_consent_withdrawn');
    assert.ok(w.wipe_at! - Date.now() > 71 * H);
    e.gov.consent.tick(Date.now() + 73 * H);
    assert.equal(e.audit.list({ action: 'consent.byod_wipe_due' }).entries.length, 1);
    assert.ok(e.store.listAlerts({ limit: 10 }).some((a) => a.rule_id === 'consent.byod_wipe_due'));
  });
});

test('item 79: routing rules (fair process, missing manager, manager is the actor, tamper, system-caused)', () => {
  const base = { notify_manager: true, manager: 'carol' } as const;
  assert.deepEqual(routeEscalation({ ...base, trigger: 'baseline_consent_withdrawn', caused_by: 'user' }).notified, ['it_security', 'carol']);
  assert.deepEqual(routeEscalation({ ...base, trigger: 'baseline_consent_withdrawn', caused_by: 'user', manager: null }), { notified: ['it_security'], flags: ['manager_missing'] });
  assert.deepEqual(routeEscalation({ ...base, trigger: 'protection_disabled', caused_by: 'admin', actor: 'carol', manager_chain: ['dave'] }).notified, ['it_security', 'dave']);
  assert.deepEqual(routeEscalation({ ...base, trigger: 'tamper', caused_by: 'unknown' }).notified, ['it_security', 'carol', 'security_oncall']);
  assert.deepEqual(routeEscalation({ ...base, trigger: 'protection_disabled', caused_by: 'system' }).notified, ['it_security'], 'system-caused failures notify IT only');
  assert.deepEqual(routeEscalation({ ...base, notify_manager: false, trigger: 'baseline_consent_withdrawn', caused_by: 'user' }).notified, ['it_security']);
  assert.deepEqual(routeEscalation({ ...base, trigger: 'protection_disabled', caused_by: 'user', recent_for_device: 2 }).flags, ['repeated']);
});

test('item 79: protection turned off creates one escalation; system mass failures group; SLA fires once; exceptions are logged', async () => {
  const ch = stubChannel();
  await withEngine(async (e) => {
    managed(e);
    e.gov.consent.give({ baseline: true }, desk());
    e.config.update({ monitoring: { paused: true } }, { ...desk(), reason: 'debugging' });
    const list = e.gov.escalations.list();
    assert.equal(list.length, 1);
    assert.equal(list[0]!.trigger, 'protection_disabled');
    assert.ok((await events(e)).some((x) => x.event_type === 'protection_disabled'), 'protection_disabled is recorded even while paused');
    wireEscalation(list[0]!);
    // mass system failure (OS update breaking the sensor): one grouped escalation, IT only
    const a = e.gov.escalations.raise({ trigger: 'tamper', user_id: null, device_id: e.deviceId, caused_by: 'system' });
    const b = e.gov.escalations.raise({ trigger: 'tamper', user_id: null, device_id: e.deviceId, caused_by: 'system' });
    assert.equal(a.escalation_id, b.escalation_id);
    assert.equal(b.group_count, 2);
    assert.deepEqual(b.notified, ['it_security']);
    // SLA: unacknowledged after 24 h goes to the IT manager, once
    e.gov.escalations.tick(Date.now() + 25 * H);
    e.gov.escalations.tick(Date.now() + 26 * H);
    assert.ok(e.gov.escalations.get(list[0]!.escalation_id)!.notified.includes('it_manager'));
    assert.equal(e.audit.list({ action: 'escalation.sla_breached' }).entries.filter((x) => x.target === list[0]!.escalation_id).length, 1);
    assert.throws(() => e.gov.escalations.acknowledge(list[0]!.escalation_id, desk('developer')), /forbidden/);
    e.gov.escalations.acknowledge(list[0]!.escalation_id, it, 'calling the user');
    assert.throws(() => e.gov.escalations.resolve(list[0]!.escalation_id, { resolution: 'exception_granted', note: 'ok' }, it), /expiry/);
    e.gov.escalations.resolve(list[0]!.escalation_id, { resolution: 'exception_granted', note: 'travel week', exception_expires_at: Date.now() + H }, it);
    e.gov.escalations.tick(Date.now() + 2 * H);
    assert.equal(e.gov.escalations.get(list[0]!.escalation_id)!.status, 'open', 'expired exception reopens');
    for (const act of ['escalation.created', 'escalation.acknowledged', 'exception.granted', 'exception.expired']) assert.ok(e.audit.list({ action: act }).entries.length >= 1, act);
    assert.equal(e.audit.verify().ok, true);
  }, { governance: { channels: [ch] } });
  const msg = escalationMessage({ ...wireEscalation({ escalation_id: 'x1', trigger: 'protection_disabled', user_id: 'u', device_id: 'd', notified: [], status: 'open', acknowledged_by: null, resolution: null, created_at: 0, resolved_at: null, sla_due_at: 0 } as any), caused_by: 'user', group_count: 1, flags: [], sla_escalated: false, note: null, exception_expires_at: null }, { device_state: 'restricted', console_url: 'https://c.example/e', sla_h: 24 });
  assert.ok(msg.what.includes('device d') && msg.why.includes('restricted') && msg.next.includes('24 hours'));
});

test('items 77-79: consent records ship to the fleet endpoint (stub server); offline withdrawal syncs on reconnect', async () => {
  const got: { path: string; key: string | undefined; body: any }[] = [];
  let online = false;
  const srv: Server = createServer((req, res) => {
    let s = '';
    req.on('data', (c) => (s += c));
    req.on('end', () => {
      if (!online) { res.writeHead(503).end(); return; }
      const body = JSON.parse(s);
      got.push({ path: req.url!, key: req.headers['idempotency-key'] as string | undefined, body });
      if (req.url === '/v2/devices/self/escalations') {
        const { caused_by: _c, flags: _f, group_count: _g, ...wire } = escalationShip.parse(body); // what the engine ships must satisfy the contract
        res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify(escalationSchema.parse(wire)));
        return;
      }
      if (req.url === '/v2/devices/self/backups') { res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify(backupRun.parse(body))); return; }
      const rec = consentRecord.parse(body);
      res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify(consentView.parse({ ...rec, device_id: 'dev-1', audit_seq: got.length, received_at: Date.now() })));
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as { port: number }).port;
  const transport: FleetTransport = {
    async call(op, body, key) {
      const route = FLEET_ROUTES.find((x) => x.op === op)!;
      const res = await fetch(`http://127.0.0.1:${port}${route.path}`, { method: route.method.toUpperCase(), headers: { 'content-type': 'application/json', 'idempotency-key': key }, body: JSON.stringify(body) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.json();
    },
  };
  try {
    await withEngine(async (e) => {
      managed(e);
      e.gov.consent.give({ baseline: true }, desk());
      e.gov.consent.withdraw(['baseline'], desk());
      assert.equal(e.gov.consent.state(), 'restricted', 'applies locally at once while offline');
      await e.gov.tick();
      assert.equal(got.length, 0);
      assert.equal(e.gov.outbox.pending(), 4, 'two consent records, the escalation the withdrawal raised, and the backup it triggered');
      online = true;
      e.store.db.prepare('UPDATE ws_d_outbox SET next_at = 0').run();
      await e.gov.tick();
      assert.deepEqual(got.filter((g) => g.path === '/v2/devices/self/consents').map((g) => [g.path, g.body.status]), [['/v2/devices/self/consents', 'given'], ['/v2/devices/self/consents', 'withdrawn']]);
      // exactly: the escalation, the backup run, and the same run again once the next tick's restore drill verified it
      assert.deepEqual(got.map((g) => g.path).sort(), ['/v2/devices/self/backups', '/v2/devices/self/backups', '/v2/devices/self/consents', '/v2/devices/self/consents', '/v2/devices/self/escalations']);
      assert.deepEqual(got.filter((g) => g.path === '/v2/devices/self/backups').map((g) => g.body.verified), [false, true]);
      assert.ok(got.every((g) => /^[A-Za-z0-9_-]{16,128}$/.test(g.key ?? '')), 'Idempotency-Key per contract');
      assert.equal(e.gov.outbox.pending(), 0);
    }, { governance: { fleet: transport } });
  } finally { srv.close(); }
});

test('item 81: encrypted backup to local and replica stores, tamper detected, restore drill verifies, recovery key, deletion refused', async () => {
  const rep = tempDir('ct-replica-');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  try {
    await withEngine(async (e) => {
      e.config.update({ backup: { replica_location: rep.dir, recovery_public_key: publicKey } }, SYSTEM_CHANGE);
      e.ingestApiEvents([{ event_type: 'tool_call', agent_type: 'sdk-agent', payload: { tool_name: 'MARKER-PLAINTEXT-123' } }]);
      await e.flush();
      assert.equal(e.gov.backups.due().backup, false, 'auto schedule is off in personal mode (v1)');
      const r = e.gov.backups.run();
      assert.equal(r.status, 'ok');
      const key = r.locations[0]!.slice('local:'.length);
      const blob = e.gov.backups.local.get(key)!.data;
      assert.ok(!blob.includes(Buffer.from('MARKER-PLAINTEXT-123')) && !blob.includes(Buffer.from('SQLite format')), 'encrypted at rest');
      assert.ok(new FileBlobStore(rep.dir).get(key), 'off-device replica written');
      const { parts } = decryptBackup(blob, e.gov.keys.backupKey());
      assert.ok(parts['cortextrace.db'] && parts['config.json']);
      const bad = Buffer.from(blob); bad[bad.length - 5]! ^= 1;
      assert.throws(() => decryptBackup(bad, e.gov.keys.backupKey()), 'AES-GCM detects tampering');
      // recovery after device loss: the organisation's private key unwraps the data key
      const hl = blob.readUInt32BE(0);
      const header = JSON.parse(blob.subarray(4, 4 + hl).toString());
      const dek = privateDecrypt({ key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(header.wrapped.recovery, 'base64'));
      const d = createDecipheriv('aes-256-gcm', dek, Buffer.from(header.iv, 'base64')); d.setAuthTag(Buffer.from(header.tag, 'base64'));
      assert.ok(gunzipSync(Buffer.concat([d.update(blob.subarray(4 + hl)), d.final()])).includes(Buffer.from('MARKER-PLAINTEXT-123')));
      const drill = e.gov.backups.drill();
      assert.equal(drill.ok, true, drill.detail);
      assert.ok(drill.verify!.checked > 0);
      assert.ok(e.gov.backups.runs().some((x: any) => x.type === 'endpoint_logs' && x.verified));
      assert.throws(() => e.gov.backups.deleteBackup(key, desk()), /separation of duties/, 'the production admin cannot delete backups');
      assert.ok(e.gov.backups.local.get(key));
      e.gov.backups.run(); e.gov.backups.run();
      e.gov.backups.applyRetention();
      assert.equal(e.gov.backups.local.list('', null, 100).items.length, 2, 'keep_local copies');
    });
  } finally { rep.cleanup(); }
});

test('item 81: a failed backup alerts and never deletes audit data', async () => {
  await withEngine(async (e) => {
    const before = e.audit.head().seq;
    (e.gov.keys as any).backupKey = () => { throw new Error('disk full'); };
    const r = e.gov.backups.run();
    assert.equal(r.status, 'failed');
    assert.ok(e.store.listAlerts({ limit: 10 }).some((a) => a.rule_id === 'backup.failed'));
    assert.ok(e.audit.head().seq >= before);
  });
});

test('Q7: the audit chain still verifies after a signed retention cut; a cut without the signature, or a bare deletion, is detected; holds pause it', async () => {
  await withEngine(async (e, dir) => {
    for (let i = 0; i < 6; i++) e.audit.append({ actor: SYSTEM_CHANGE.actor, action: 'test.entry', category: 'system', target: `t${i}` });
    e.audit.anchor();
    const old = e.audit.head().seq;
    e.store.db.prepare('UPDATE kv SET value = value WHERE 0').run();
    // make the first entries old: rewrite timestamps is impossible (append-only), so cut "everything before now + 1"
    e.config.update({ audit: { retention_years: 1 } }, { ...desk(), reason: 'policy' });
    e.gov.backups.createHold({ users: [e.gov.userId] }, 'audit inquiry', desk());
    assert.equal(e.gov.backups.auditRetention(Date.now() + 2 * 365 * 86400_000), null, 'legal hold pauses the cut');
    e.gov.backups.releaseHold(e.gov.backups.holds()[0]!.hold_id, 'done', desk());
    const cut = e.gov.backups.auditRetention(Date.now() + 2 * 365 * 86400_000)!;
    assert.ok(cut.cut_seq >= old);
    assert.equal(e.store.db.prepare('SELECT MIN(seq) s FROM audit_log').get()!.s, cut.cut_seq + 1);
    const v = e.audit.verify();
    assert.equal(v.ok, true, JSON.stringify(v.problems));
    assert.equal(e.audit.list({ action: 'audit.retention_cut' }).entries.length, 1, 'the cut itself is audited');
    assert.throws(() => e.store.db.prepare('DELETE FROM audit_log').run(), /append-only/, 'triggers are back');
    // export trailer names the cut
    await e.audit.export(join(dir, 'a.jsonl'));
    assert.equal(JSON.parse(readFileSync(join(dir, 'a.jsonl'), 'utf8').trim().split('\n').at(-1)!).retention_cut.cut_seq, cut.cut_seq);
    // a forged cut (unsigned) is detected
    e.store.db.exec(`DROP TRIGGER ws_d_audit_cuts_no_update; UPDATE ws_d_audit_cuts SET signature = 'AAAA'`);
    const bad = e.audit.verify();
    assert.equal(bad.ok, false);
    assert.ok(bad.problems.some((p) => p.code === 'retention_cut_invalid'));
  });
  // deleting a prefix without any cut is a gap
  await withEngine(async (e) => {
    for (let i = 0; i < 3; i++) e.audit.append({ actor: SYSTEM_CHANGE.actor, action: 'test.entry', category: 'system', target: `t${i}` });
    e.store.db.exec(`DROP TRIGGER audit_log_no_delete; DELETE FROM audit_log WHERE seq = 1`);
    assert.ok(e.audit.verify().problems.some((p) => p.code === 'gap'));
  });
});

test('governance weakenings need the admin role and a reason, and are audited', async () => {
  await withEngine(async (e) => {
    managed(e);
    assert.throws(() => e.config.update({ consent: { device_mode: 'personal' } }, desk()), /reason_required/);
    assert.throws(() => e.config.update({ backup: { schedule: 'off' } }, desk('developer')), /admin_required/);
    e.config.update({ backup: { schedule: 'off' } }, { ...desk(), reason: 'migrating storage' });
    assert.ok(e.audit.list({ action: 'config.weakened' }).entries.length >= 1);
    assert.equal(e.store.db.prepare(`SELECT name FROM sqlite_master WHERE name = 'ws_d_consents'`).get()!.name, 'ws_d_consents');
    void readdirSync; void mkdtempSync; void rmSync; void tmpdir;
  });
});
