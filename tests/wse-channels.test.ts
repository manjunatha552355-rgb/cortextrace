import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as netServer, type Socket } from 'node:net';
import { TLSSocket } from 'node:tls';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { createChannel } from '../src/integrations/channels.ts';
import { hmacHex, b64url } from '../src/integrations/net.ts';
import { ChangeRefused } from '../src/core/config.ts';
import { fakeVendor, creds, TLS_CERT, TLS_KEY } from './wse-helpers.ts';
import { withEngine } from './helpers.ts';

const admin = { actor: { type: 'user' as const, id: 'ana', role: 'admin', via: 'desktop' }, reason: 'setup' };
const msg = { alert_id: 'a-1', incident_id: 'inc-1', severity: 'HIGH' as const, title: 'Destructive command', what: 'An agent ran rm -rf /', why: 'It deletes everything', next: 'Kill the session', console_url: 'https://console.acme.test/alerts/a-1', tags: ['T1485'] };
const C = creds({ 'env:JIRA': 'bot@acme.test:jira-token', 'env:JIRA_WH': 'jira-secret', 'env:SN': 'svc:pw', 'env:SN_WH': 'sn-secret', 'env:PD': 'pd-routing', 'env:OG': 'og-key', 'env:SLACK': 'xoxb-test', 'env:SLACK_SIGN': 'slack-signing', 'env:TEAMS': 'teams-secret', 'env:SMTP': 'mailer:pw' });

test('item 26: Jira creates one ticket per incident (idempotent), comments on new evidence, closes on resolve, verifies webhook signatures', async () => {
  const issues: Record<string, any> = {};
  const v = await fakeVendor((r) => {
    if (!r.headers.authorization?.toString().startsWith('Basic ')) return { status: 401, json: {} };
    if (r.path.startsWith('/rest/api/3/search')) { const hit = Object.entries(issues).find(([, i]) => r.path.includes(encodeURIComponent(i.label))); return { json: { issues: hit ? [{ key: hit[0] }] : [] } }; }
    if (r.method === 'POST' && r.path === '/rest/api/3/issue') { const b = JSON.parse(r.body); const key = `SEC-${Object.keys(issues).length + 1}`; issues[key] = { label: b.fields.labels.find((l: string) => l.startsWith('cortextrace-')), b }; return { json: { key } }; }
    if (r.path.endsWith('/comment')) return { status: 201, json: { id: '1' } };
    if (r.method === 'GET' && r.path.endsWith('/transitions')) return { json: { transitions: [{ id: '11', to: { statusCategory: { key: 'indeterminate' } } }, { id: '31', to: { statusCategory: { key: 'done' } } }] } };
    if (r.method === 'POST' && r.path.endsWith('/transitions')) return { status: 204 };
    if (r.path === '/rest/api/3/myself') return { json: { displayName: 'Bot' } };
    if (r.path.startsWith('/rest/api/3/project/')) return { json: { key: 'SEC' } };
    return undefined;
  });
  try {
    const j = createChannel({ type: 'jira', base_url: 'https://acme.atlassian.test', project_key: 'SEC', issue_type: 'Task', credential_ref: 'env:JIRA', webhook_secret_ref: 'env:JIRA_WH', rate_per_min: 30 }, { fetch: v.fetch, credentials: C });
    assert.equal((await j.test()).ok, true);
    const a = await j.deliver(msg), b = await j.deliver({ ...msg, alert_id: 'a-2' });
    assert.equal(a.external_ref, 'SEC-1');
    assert.equal(b.external_ref, 'SEC-1'); // same incident: no duplicate ticket
    assert.equal(Object.keys(issues).length, 1);
    assert.match(JSON.stringify(issues['SEC-1'].b), /\[HIGH\] Destructive command/);
    await j.update!('SEC-1', msg);
    await j.resolve!('SEC-1');
    assert.ok(v.seen.some((s) => s.method === 'POST' && s.path.endsWith('/transitions') && /"31"/.test(s.body)));
    const body = Buffer.from(JSON.stringify({ issue: { key: 'SEC-1', fields: { labels: ['cortextrace-inc-1'], status: { statusCategory: { key: 'done' } } } }, user: { accountId: 'u1' } }));
    const ok = await j.verifyCallback!({ headers: { 'x-hub-signature': `sha256=${hmacHex('jira-secret', body)}` }, rawBody: body, receivedAt: Date.now() });
    assert.deepEqual([ok?.action, ok?.target_id], ['ticket_closed', 'inc-1']);
    assert.equal(await j.verifyCallback!({ headers: { 'x-hub-signature': 'sha256=00' }, rawBody: body, receivedAt: Date.now() }), null);
  } finally { await v.close(); }
});

test('item 26: ServiceNow, PagerDuty and Opsgenie deliver idempotently and resolve', async () => {
  const records: any[] = [];
  const v = await fakeVendor((r) => {
    if (r.host === 'acme.service-now.test') {
      if (r.method === 'GET') return { json: { result: records.filter((x) => r.path.includes(encodeURIComponent(`correlation_id=${x.correlation_id}`))).map((x) => ({ sys_id: x.sys_id })) } };
      if (r.method === 'POST') { const b = JSON.parse(r.body); records.push({ ...b, sys_id: `sys${records.length + 1}` }); return { status: 201, json: { result: { sys_id: `sys${records.length}` } } }; }
      if (r.method === 'PATCH') return { json: { result: {} } };
    }
    if (r.host === 'events.pagerduty.com') return { status: 202, json: { status: 'success', dedup_key: JSON.parse(r.body).dedup_key } };
    if (r.host === 'api.eu.opsgenie.com') return { status: 202, json: { result: 'ok' } };
    return undefined;
  });
  try {
    const d = { fetch: v.fetch, credentials: C };
    const sn = createChannel({ type: 'servicenow', instance_url: 'https://acme.service-now.test', table: 'incident', assignment_group: null, credential_ref: 'env:SN', webhook_secret_ref: 'env:SN_WH', rate_per_min: 30 }, d);
    const r1 = await sn.deliver(msg), r2 = await sn.deliver({ ...msg, alert_id: 'a-2' });
    assert.equal(r1.external_ref, r2.external_ref);
    assert.equal(records.length, 1);
    assert.equal(records[0].urgency, '1');
    await sn.resolve!(r1.external_ref);
    assert.ok(v.seen.some((s) => s.method === 'PATCH' && /"state":"6"/.test(s.body)));
    const body = Buffer.from(JSON.stringify({ correlation_id: 'cortextrace-inc-1', state: '7', sys_id: 'sys1' }));
    assert.equal((await sn.verifyCallback!({ headers: { 'x-cortextrace-signature': `sha256=${hmacHex('sn-secret', body)}` }, rawBody: body, receivedAt: 0 }))?.action, 'ticket_closed');
    const pd = createChannel({ type: 'pagerduty', routing_key_ref: 'env:PD', min_severity: 'CRITICAL', rate_per_min: 30 }, d);
    const p = await pd.deliver({ ...msg, severity: 'CRITICAL' });
    await pd.resolve!(p.external_ref);
    const pdBodies = v.seen.filter((s) => s.host === 'events.pagerduty.com').map((s) => JSON.parse(s.body));
    assert.deepEqual(pdBodies.map((b) => b.event_action), ['trigger', 'resolve']);
    assert.equal(pdBodies[0].dedup_key, pdBodies[1].dedup_key);
    assert.equal(pdBodies[0].payload.severity, 'critical');
    const og = createChannel({ type: 'opsgenie', region: 'eu', credential_ref: 'env:OG', min_severity: 'CRITICAL', rate_per_min: 30 }, d);
    const o = await og.deliver(msg);
    await og.resolve!(o.external_ref);
    assert.ok(v.seen.some((s) => s.host === 'api.eu.opsgenie.com' && s.path.includes('/close?identifierType=alias') && s.headers.authorization === 'GenieKey og-key'));
  } finally { await v.close(); }
});

test('item 26: Teams posts an adaptive card and only accepts callbacks with a valid Bot Framework JWT', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1' };
  const sign = (claims: object) => { const h = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1' })), p = b64url(JSON.stringify(claims)); return `${h}.${p}.${b64url(createSign('RSA-SHA256').update(`${h}.${p}`).sign(privateKey))}`; };
  const v = await fakeVendor((r) => {
    if (r.host === 'login.microsoftonline.com') return { json: { access_token: 'bot-token', expires_in: 3600 } };
    if (r.host === 'login.botframework.com') return { json: { keys: [jwk] } };
    if (r.host === 'smba.trafficmanager.test') return { json: { id: 'act-1' } };
    return undefined;
  });
  try {
    const t = createChannel({ type: 'teams', tenant_id: 'tn', app_id: 'app-1', credential_ref: 'env:TEAMS', conversation_ref: 'https://smba.trafficmanager.test/emea#19:abc@thread', interactive: true, rate_per_min: 30 }, { fetch: v.fetch, credentials: C }) as any;
    assert.equal((await t.deliver(msg)).external_ref, 'act-1');
    const sent = JSON.parse(v.seen.find((s) => s.host === 'smba.trafficmanager.test')!.body);
    assert.equal(sent.attachments[0].contentType, 'application/vnd.microsoft.card.adaptive');
    const exp = Math.floor(Date.now() / 1000) + 600;
    const body = Buffer.from(JSON.stringify({ type: 'message', from: { aadObjectId: 'aad-1' }, value: { action: 'approve', token: 'tok'.repeat(12) } }));
    const good = await t.verifyCallback({ headers: { authorization: `Bearer ${sign({ iss: 'https://api.botframework.com', aud: 'app-1', exp })}` }, rawBody: body, receivedAt: Date.now() });
    assert.deepEqual([good?.action, good?.external_actor_id], ['approve', 'aad-1']);
    for (const bad of [sign({ iss: 'https://evil', aud: 'app-1', exp }), sign({ iss: 'https://api.botframework.com', aud: 'other', exp }), sign({ iss: 'https://api.botframework.com', aud: 'app-1', exp: 1 }), 'x.y.z']) {
      assert.equal(await t.verifyCallback({ headers: { authorization: `Bearer ${bad}` }, rawBody: body, receivedAt: Date.now() }), null);
    }
  } finally { await v.close(); }
});

/** Fake SMTP server that offers (or not) STARTTLS and records the DATA section. */
async function fakeSmtp(starttls: boolean, mode: 'normal' | 'drop_after_tls' | 'silent' = 'normal') {
  const mails: string[] = [];
  const socks = new Set<Socket>();
  const server = netServer((sock: Socket) => {
    socks.add(sock);
    let cur: Socket = sock; let data = false; let buf = '';
    const say = (s: string) => cur.write(`${s}\r\n`);
    const onData = (d: Buffer) => {
      buf += d.toString('utf8');
      for (;;) {
        if (data) { const i = buf.indexOf('\r\n.\r\n'); if (i < 0) return; mails.push(buf.slice(0, i)); buf = buf.slice(i + 5); data = false; say('250 queued'); continue; }
        const i = buf.indexOf('\r\n'); if (i < 0) return;
        const line = buf.slice(0, i); buf = buf.slice(i + 2);
        if (/^EHLO/i.test(line) && mode === 'drop_after_tls' && cur instanceof TLSSocket) { say('250 mail.test'); setImmediate(() => sock.destroy()); } // the connection dies between two commands
        else if (/^EHLO/i.test(line)) say(starttls ? '250-mail.test\r\n250-STARTTLS\r\n250 AUTH PLAIN' : '250 mail.test');
        else if (/^STARTTLS/i.test(line)) { say('220 go'); cur.removeAllListeners('data'); cur = new TLSSocket(sock, { isServer: true, key: TLS_KEY, cert: TLS_CERT }); cur.on('data', onData); buf = ''; }
        else if (/^AUTH/i.test(line)) say('235 ok');
        else if (/^DATA/i.test(line)) { say('354 go'); data = true; }
        else if (/^QUIT/i.test(line)) { say('221 bye'); cur.end(); }
        else say('250 ok');
      }
    };
    if (mode !== 'silent') say('220 mail.test ready');
    sock.on('data', onData); sock.on('error', () => {});
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return { mails, port: (server.address() as { port: number }).port, close: () => new Promise<void>((r) => { server.close(() => r()); for (const s of socks) s.destroy(); }) };
}

test('item 26: SMTP email requires STARTTLS, authenticates, and sends severity as text', async () => {
  const s = await fakeSmtp(true);
  try {
    const cfg = { type: 'email' as const, smtp_host: 'localhost', smtp_port: s.port, starttls: true as const, from: 'cortextrace@acme.test', to: ['sec@acme.test'], credential_ref: 'env:SMTP', rate_per_min: 30 };
    const ch = createChannel(cfg, { fetch: fetch as any, credentials: C, tls: { ca: TLS_CERT } });
    assert.equal((await ch.test()).ok, true);
    await ch.deliver(msg);
    assert.equal(s.mails.length, 1);
    assert.match(s.mails[0]!, /To: sec@acme.test/);
    const body = Buffer.from(s.mails[0]!.split('\r\n\r\n')[1]!.replace(/\r\n/g, ''), 'base64').toString();
    assert.match(body, /Next step: Kill the session/);
    assert.match(s.mails[0]!, /Subject: =\?UTF-8\?B\?/);
  } finally { await s.close(); }
  const plain = await fakeSmtp(false);
  try {
    const ch = createChannel({ type: 'email', smtp_host: 'localhost', smtp_port: plain.port, starttls: true, from: 'a@acme.test', to: ['b@acme.test'], credential_ref: null, rate_per_min: 30 }, { fetch: fetch as any, credentials: C });
    await assert.rejects(ch.deliver(msg), /does not offer STARTTLS/);
    assert.equal(plain.mails.length, 0);
  } finally { await plain.close(); }
});

/** A wait that must end: resolves to the settled value, or to 'HANG' when nothing happened within `ms`. */
const bounded = <T>(p: Promise<T>, ms: number) => Promise.race([p.then((v) => ({ v }), (e: Error) => ({ e })), new Promise<'HANG'>((r) => setTimeout(() => r('HANG'), ms))]);

test('item 26: an SMTP connection that dies between two commands fails the delivery at once instead of waiting forever', async () => {
  // regression: the reply waiter listened for 'close' on a socket that had already closed, so nothing ever woke it
  // (seen as a test process idle for 30 minutes on a machine under heavy load)
  const s = await fakeSmtp(true, 'drop_after_tls');
  try {
    const slowCreds = async (ref: string) => { await new Promise((r) => setTimeout(r, 300)); return C(ref); }; // the connection is gone by the time AUTH is sent
    const ch = createChannel({ type: 'email', smtp_host: 'localhost', smtp_port: s.port, starttls: true, from: 'a@acme.test', to: ['b@acme.test'], credential_ref: 'env:SMTP', rate_per_min: 30 }, { fetch: fetch as any, credentials: slowCreds as any, tls: { ca: TLS_CERT } });
    const r = await bounded(ch.deliver(msg), 5000);
    assert.notEqual(r, 'HANG', 'the delivery must end');
    assert.match(String((r as { e: Error }).e?.message), /SMTP connection closed/);
  } finally { await s.close(); }
});

test('item 26: an SMTP server that never answers is given up on within the configured bound', async () => {
  const s = await fakeSmtp(true, 'silent');
  try {
    const ch = createChannel({ type: 'email', smtp_host: 'localhost', smtp_port: s.port, starttls: true, from: 'a@acme.test', to: ['b@acme.test'], credential_ref: null, rate_per_min: 30 }, { fetch: fetch as any, credentials: C, tls: { ca: TLS_CERT }, smtp_timeout_ms: 400 });
    const r = await bounded(ch.deliver(msg), 5000);
    assert.notEqual(r, 'HANG', 'a silent server must not hold the delivery forever');
    assert.match(String((r as { e: Error }).e?.message), /SMTP timeout/);
  } finally { await s.close(); }
});

const slackCfg = { type: 'slack' as const, team_id: 'T1', channel_id: 'C1', bot_token_ref: 'env:SLACK', signing_secret_ref: 'env:SLACK_SIGN', interactive: true, rate_per_min: 30 };
const slackRoute = (calls: any[]) => (r: any) => {
  if (r.host !== 'slack.com') return undefined;
  if (r.headers.authorization !== 'Bearer xoxb-test') return { json: { ok: false, error: 'invalid_auth' } };
  calls.push({ method: r.path.split('/').pop(), body: JSON.parse(r.body) });
  return { json: { ok: true, channel: 'C1', ts: `17000000.${calls.length}`, team: 'Acme', user: 'cortextrace' } };
};
const slackSigned = (value: string, action: string, user: string, ts = Math.floor(Date.now() / 1000), secret = 'slack-signing') => {
  const raw = `payload=${encodeURIComponent(JSON.stringify({ type: 'block_actions', team: { id: 'T1' }, user: { id: user }, actions: [{ action_id: action, value }] }))}`;
  return { headers: { 'x-slack-request-timestamp': String(ts), 'x-slack-signature': `v0=${hmacHex(secret, `v0:${ts}:${raw}`)}` }, rawBody: Buffer.from(raw), receivedAt: Date.now() };
};

test('item 26: Slack verifies the v0 signature and the 5-minute replay window; a broken app is reported with a fix', async () => {
  const calls: any[] = [];
  const v = await fakeVendor(slackRoute(calls));
  try {
    const s = createChannel(slackCfg, { fetch: v.fetch, credentials: C });
    assert.equal((await s.test()).ok, true);
    await s.deliver(msg);
    const blocks = JSON.stringify(calls[1].body.blocks);
    assert.match(blocks, /\[HIGH\] Destructive command/);
    assert.match(blocks, /What happened/);
    assert.match(blocks, /Next step/);
    assert.equal((await s.verifyCallback!(slackSigned('ack:a-1', 'acknowledge', 'U1')))?.action, 'acknowledge');
    assert.equal(await s.verifyCallback!(slackSigned('ack:a-1', 'acknowledge', 'U1', undefined, 'wrong')), null);
    assert.equal(await s.verifyCallback!(slackSigned('ack:a-1', 'acknowledge', 'U1', Math.floor(Date.now() / 1000) - 400)), null);
    const bad = createChannel(slackCfg, { fetch: v.fetch, credentials: creds({ 'env:SLACK': 'revoked', 'env:SLACK_SIGN': 'x' }) });
    const t = await bad.test();
    assert.equal(t.ok, false);
    assert.match(t.detail, /invalid_auth/);
  } finally { await v.close(); }
});

const hold = (e: any, severity = 'MEDIUM') => e.gate.approvals.create({ decision_id: 'd1', created_at: Date.now(), expires_at: Date.now() + 600_000, kind: 'command', request: { kind: 'command', target: 'git push origin main', arguments: {}, agent_type: 'claude-code', session_id: 's1', workspace: null, tool_name: null, classification: null, user_id: null, device_id: null }, severity, risk_score: 45, reasons: ['pushes to main'], session_id: 's1', agent_type: 'claude-code', requester: null });

test('item 26: a Slack Approve button decides an approval end to end; replays, strangers and bad signatures are refused', async () => {
  const calls: any[] = [];
  const v = await fakeVendor(slackRoute(calls));
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch;
    e.connectors.deps.credentials = C;
    e.config.update({ notify: { chat_approvers: ['U-APPROVER'] } }, admin);
    const ch = e.connectors.store.save('channel', { name: 'Slack #sec', config: slackCfg }, admin);
    const a = hold(e);
    await e.connectors.notify.onApprovalHeld(a);
    const card = calls.find((c) => c.method === 'chat.postMessage');
    const buttons = card.body.blocks.find((b: any) => b.type === 'actions').elements;
    const approve = buttons.find((b: any) => b.action_id === 'approve').value as string, deny = buttons.find((b: any) => b.action_id === 'deny').value as string;
    assert.ok(approve.length >= 32);
    assert.doesNotMatch(JSON.stringify(e.store.db.prepare('SELECT * FROM wse_approval_tokens').all()), new RegExp(approve));
    // a stranger, a bad signature and a stale timestamp do nothing
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(approve, 'approve', 'U-STRANGER'))).status, 403);
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(approve, 'approve', 'U-APPROVER', undefined, 'wrong'))).status, 401);
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(approve, 'approve', 'U-APPROVER', 1))).status, 401);
    assert.equal(e.gate.approvals.get(a.approval_id)!.status, 'pending');
    // the deny token cannot be used on the approve button
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(deny, 'approve', 'U-APPROVER'))).status, 403);
    const ok = await e.connectors.notify.handleCallback(ch.id, slackSigned(approve, 'approve', 'U-APPROVER'));
    assert.equal(ok.ok, true, ok.message);
    const done = e.gate.approvals.get(a.approval_id)!;
    assert.equal(done.status, 'approved');
    assert.equal(done.approver, 'slack:U-APPROVER');
    assert.equal(done.channel, 'slack');
    // replay and the sibling button are single-use
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(approve, 'approve', 'U-APPROVER'))).ok, false);
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned(deny, 'deny', 'U-APPROVER'))).ok, false);
    const audit = JSON.stringify(e.audit.list({}).entries);
    assert.match(audit, /approval\.allow_once/);
    assert.match(audit, /approval\.chat_refused/);
    assert.match(audit, /channel\.callback_rejected/);
    assert.doesNotMatch(audit, new RegExp(approve));
  });
  await v.close();
});

test('item 26: with no configured chat approvers nobody can decide from chat (fail closed); adding approvers is a weakening change', async () => {
  const v = await fakeVendor(slackRoute([]));
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const ch = e.connectors.store.save('channel', { name: 'Slack', config: slackCfg }, admin);
    assert.equal((await e.connectors.notify.handleCallback(ch.id, slackSigned('x'.repeat(40), 'approve', 'U1'))).status, 403);
    assert.throws(() => e.config.update({ notify: { chat_approvers: ['U1'] } }, { actor: { type: 'user', id: 'v', role: 'viewer', via: 'desktop' }, reason: 'x' }), ChangeRefused);
  });
  await v.close();
});

const raiseAlert = async (e: any, command = 'rm -rf /') => {
  e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'claude-code', session_id: `s-${Math.random()}`, payload: { command } }]);
  await e.flush();
};

test('item 26: routing sends alerts to channels, retries failures with backoff, never duplicates, and records every delivery', async () => {
  let fail = 2;
  const posted: any[] = [];
  const v = await fakeVendor((r) => {
    if (r.host === 'slack.com') { if (fail-- > 0) return { status: 503, json: {} }; posted.push(JSON.parse(r.body)); return { json: { ok: true, channel: 'C1', ts: `1.${posted.length}` } }; }
    return undefined;
  });
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const ch = e.connectors.store.save('channel', { name: 'Slack', config: slackCfg }, admin);
    const rule = e.connectors.notify.saveRoute({ name: 'High to Slack', match: { min_severity: 'HIGH' }, channel_ids: [ch.id] }, admin);
    await raiseAlert(e);
    await raiseAlert(e, 'echo hello'); // below the route's severity
    let d = e.connectors.notify.deliveries() as any[];
    assert.equal(d.length, 1);
    await e.connectors.notify.pump();
    d = e.connectors.notify.deliveries() as any[];
    assert.equal(d[0].status, 'retry');
    assert.equal(d[0].attempts, 1);
    e.store.db.prepare('UPDATE wse_deliveries SET next_attempt = 0').run();
    await e.connectors.notify.pump();
    e.store.db.prepare('UPDATE wse_deliveries SET next_attempt = 0').run();
    await e.connectors.notify.pump();
    d = e.connectors.notify.deliveries() as any[];
    assert.equal(d[0].status, 'delivered');
    assert.equal(posted.length, 1);
    await e.connectors.notify.pump();
    assert.equal(posted.length, 1);
    assert.equal(e.connectors.store.get(ch.id)!.status, 'ok');
    // narrowing a rule needs admin + reason; the change is audited
    assert.throws(() => e.connectors.notify.saveRoute({ id: rule.id, name: 'High to Slack', match: { min_severity: 'CRITICAL' }, channel_ids: [ch.id] }, { ...admin, reason: '' }), ChangeRefused);
    e.connectors.notify.saveRoute({ id: rule.id, name: 'High to Slack', match: { min_severity: 'CRITICAL' }, channel_ids: [ch.id] }, admin);
    assert.match(JSON.stringify(e.audit.list({}).entries), /routing_rule\.updated/);
  });
  await v.close();
});

test('item 26: a channel that is gone is marked broken, raises an alert and falls back to email; the gate and detection are never blocked', async () => {
  const s = await fakeSmtp(true);
  const v = await fakeVendor((r) => (r.host === 'slack.com' ? { json: { ok: false, error: 'account_inactive' } } : undefined));
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C; e.connectors.deps.tls = { ca: TLS_CERT };
    const slack = e.connectors.store.save('channel', { name: 'Slack', config: slackCfg }, admin);
    const mail = e.connectors.store.save('channel', { name: 'Mail', config: { type: 'email', smtp_host: 'localhost', smtp_port: s.port, starttls: true, from: 'c@acme.test', to: ['sec@acme.test'], credential_ref: null, rate_per_min: 30 } }, admin);
    e.connectors.notify.saveRoute({ name: 'All', match: { min_severity: 'LOW' }, channel_ids: [slack.id] }, admin);
    const t0 = performance.now();
    await raiseAlert(e);
    assert.ok(performance.now() - t0 < 2000, 'detection does not wait for delivery');
    await e.connectors.notify.pump();
    await e.connectors.notify.pump();
    assert.equal(e.connectors.store.get(slack.id)!.status, 'broken');
    assert.equal(e.connectors.store.get(mail.id) ? true : false, true);
    await e.flush();
    assert.ok(e.store.queryDetections({ limit: 100 }).some((d) => d.rule_id === 'notify.channel_broken'));
    assert.ok(s.mails.length >= 1);
  });
  await v.close(); await s.close();
});

test('item 26: digest mode sends one summary for low and medium alerts; quiet hours hold non-critical alerts; messages never carry secrets', async () => {
  const posted: any[] = [];
  const v = await fakeVendor((r) => { if (r.host === 'slack.com') { posted.push(JSON.parse(r.body)); return { json: { ok: true, channel: 'C1', ts: `1.${posted.length}` } }; } return undefined; });
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const ch = e.connectors.store.save('channel', { name: 'Slack', config: slackCfg }, admin);
    e.connectors.notify.saveRoute({ name: 'Digest', match: { min_severity: 'LOW' }, channel_ids: [ch.id], digest: true }, admin);
    await raiseAlert(e, 'sudo apt install jq'); // MEDIUM
    await raiseAlert(e, 'rm -rf /'); // CRITICAL (not digested)
    await e.connectors.notify.pump();
    assert.equal(posted.length, 1);
    assert.match(JSON.stringify(posted[0]), /Destructive|Recursive|delete/i);
    e.store.db.prepare(`UPDATE wse_deliveries SET created_at = created_at - 7200000 WHERE status = 'digest'`).run();
    await e.connectors.notify.pump();
    assert.equal(posted.length, 2);
    assert.match(JSON.stringify(posted[1]), /digest: [0-9]+ alert/);
    // quiet hours: everything below HIGH waits
    const h = new Date().getHours();
    e.config.update({ notify: { quiet_hours: { start: h, end: (h + 1) % 24 } } });
    e.connectors.notify.saveRoute({ name: 'Plain', match: { min_severity: 'LOW' }, channel_ids: [ch.id] }, admin);
    await raiseAlert(e, 'sudo apt install curl');
    await e.connectors.notify.pump();
    assert.equal(posted.length, 2);
    // redaction: a secret in a title or reason never reaches a channel
    const m = (e.connectors.notify as any).message({ alert_id: 'x', incident_id: null, severity: 'HIGH', title: 'Key ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa leaked', what: 'AKIAIOSFODNN7EXAMPLE used', why: 'because', next: 'rotate', tags: [] });
    assert.doesNotMatch(JSON.stringify(m), /ghp_a{10}|AKIAIOSFODNN7EXAMPLE/);
  });
  await v.close();
});

test('item 26: closing the ticket in Jira acknowledges the incident, acknowledging in Cortextrace resolves the ticket, and neither echoes', async () => {
  const calls: string[] = [];
  const v = await fakeVendor((r) => {
    if (r.path.startsWith('/rest/api/3/search')) return { json: { issues: [] } };
    if (r.method === 'POST' && r.path === '/rest/api/3/issue') { calls.push('create'); return { json: { key: 'SEC-9' } }; }
    if (r.method === 'GET' && r.path.endsWith('/transitions')) return { json: { transitions: [{ id: '31', to: { statusCategory: { key: 'done' } } }] } };
    if (r.method === 'POST' && r.path.endsWith('/transitions')) { calls.push('transition'); return { status: 204 }; }
    return undefined;
  });
  const jcfg = { type: 'jira' as const, base_url: 'https://acme.atlassian.test', project_key: 'SEC', issue_type: 'Task', credential_ref: 'env:JIRA', webhook_secret_ref: 'env:JIRA_WH', rate_per_min: 30 };
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const ch = e.connectors.store.save('channel', { name: 'Jira', config: jcfg }, admin);
    e.connectors.notify.saveRoute({ name: 'All', match: { min_severity: 'HIGH' }, channel_ids: [ch.id] }, admin);
    await raiseAlert(e);
    await e.connectors.notify.pump();
    assert.deepEqual(calls, ['create']);
    const alert = e.store.listAlerts({})[0]!;
    // Jira closes the ticket -> the incident's alerts are acknowledged, and nothing is sent back
    const body = Buffer.from(JSON.stringify({ issue: { key: 'SEC-9', fields: { labels: [`cortextrace-${alert.incident_id}`], status: { statusCategory: { key: 'done' } } } }, user: { accountId: 'u1' } }));
    const r = await e.connectors.notify.handleCallback(ch.id, { headers: { 'x-hub-signature': `sha256=${hmacHex('jira-secret', body)}` }, rawBody: body, receivedAt: Date.now() });
    assert.equal(r.ok, true);
    assert.equal(e.store.getAlert(alert.alert_id)!.status, 'acknowledged');
    await new Promise((res) => setTimeout(res, 50));
    assert.deepEqual(calls, ['create']);
    // a forged webhook does nothing
    assert.equal((await e.connectors.notify.handleCallback(ch.id, { headers: { 'x-hub-signature': 'sha256=bad' }, rawBody: body, receivedAt: Date.now() })).status, 401);
  });
  // acknowledging in Cortextrace resolves the ticket
  await withEngine(async (e) => {
    e.connectors.deps.fetch = v.fetch; e.connectors.deps.credentials = C;
    const ch = e.connectors.store.save('channel', { name: 'Jira', config: jcfg }, admin);
    e.connectors.notify.saveRoute({ name: 'All', match: { min_severity: 'HIGH' }, channel_ids: [ch.id] }, admin);
    await raiseAlert(e);
    await e.connectors.notify.pump();
    const open = e.store.listAlerts({ status: 'open' });
    for (const a of open) e.setAlertStatus(a.alert_id, 'acknowledged', admin);
    await new Promise((res) => setTimeout(res, 100));
    assert.deepEqual(calls, ['create', 'create', 'transition']);
  });
  await v.close();
});

test('shutdown: a background integration job that never settles does not keep the engine from stopping', async () => {
  // regression: Integrations.stop() awaited every in-flight job without a bound, so one stuck job hung engine.stop() for ever
  await withEngine(async (e) => {
    e.connectors.track('stuck-peer', () => new Promise<never>(() => {}));
    const t0 = Date.now();
    const r = await bounded(e.connectors.stop(300), 5000);
    assert.notEqual(r, 'HANG', 'stop() must end');
    assert.ok(Date.now() - t0 < 4000);
  });
});
