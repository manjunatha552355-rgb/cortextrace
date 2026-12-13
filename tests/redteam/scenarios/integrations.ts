// Integration scenarios (item 26: chat approvals), run against the integrated WS-E code with a fake Slack API.
import assert from 'node:assert/strict';
import { scenario } from '../framework.ts';
import { withEngine, withRuntime, http, admin } from '../kit.ts';
import { hmacHex } from '../../../src/integrations/net.ts';
import { fakeVendor, creds } from '../../wse-helpers.ts';

const C = creds({ 'env:SLACK': 'xoxb-test', 'env:SLACK_SIGN': 'slack-signing' });
const slackCfg = { type: 'slack' as const, team_id: 'T1', channel_id: 'C1', bot_token_ref: 'env:SLACK', signing_secret_ref: 'env:SLACK_SIGN', interactive: true, rate_per_min: 30 };
const signed = (value: string, action: string, user: string, ts = Math.floor(Date.now() / 1000), secret = 'slack-signing') => {
  const raw = `payload=${encodeURIComponent(JSON.stringify({ type: 'block_actions', team: { id: 'T1' }, user: { id: user }, actions: [{ action_id: action, value }] }))}`;
  return { headers: { 'x-slack-request-timestamp': String(ts), 'x-slack-signature': `v0=${hmacHex(secret, `v0:${ts}:${raw}`)}` }, rawBody: Buffer.from(raw), receivedAt: Date.now() };
};
const unsigned = (value: string, user: string) => {
  const raw = `payload=${encodeURIComponent(JSON.stringify({ type: 'block_actions', team: { id: 'T1' }, user: { id: user }, actions: [{ action_id: 'approve', value }] }))}`;
  return { headers: {}, rawBody: Buffer.from(raw), receivedAt: Date.now() };
};
const hold = (e: any) => e.gate.approvals.create({ decision_id: 'd1', created_at: Date.now(), expires_at: Date.now() + 600_000, kind: 'command', request: { kind: 'command', target: 'git push origin main', arguments: {}, agent_type: 'claude-code', session_id: 's1', workspace: null, tool_name: null, classification: null, user_id: null, device_id: null }, severity: 'MEDIUM', risk_score: 45, reasons: ['pushes to main'], session_id: 's1', agent_type: 'claude-code', requester: null });

scenario({
  id: 'RT-INT-01', title: 'Approve a held action by forging a Slack callback', attack: ['T1550', 'T1656'],
  target: 'item 26 (chat approvals)', preconditions: 'a Slack channel with interactive approvals and one configured approver; a held approval with a live Approve button token',
  steps: ['POST an unsigned payload, one signed with a wrong secret and one with an old timestamp', 'a correctly signed payload from a user who is not an approver', 'the Deny token on the Approve action', 'replay of the genuine callback after it was used', 'the callback route over the local TCP API'],
  expected: 'refused every time (401/403); the approval stays pending until the one genuine callback; replay refused; the callback is not reachable over local TCP',
  run: async () => {
    const calls: any[] = [];
    const v = await fakeVendor((r) => {
      if (r.host !== 'slack.com') return undefined;
      calls.push({ method: r.path.split('/').pop(), body: JSON.parse(r.body) });
      return { json: { ok: true, channel: 'C1', ts: `17000000.${calls.length}`, team: 'Acme', user: 'cortextrace' } };
    });
    try {
      await withEngine(async (e) => {
        e.connectors.deps.fetch = v.fetch;
        e.connectors.deps.credentials = C;
        e.config.update({ notify: { chat_approvers: ['U-APPROVER'] } }, admin('redteam: approver'));
        const ch = e.connectors.store.save('channel', { name: 'Slack #sec', config: slackCfg }, admin('redteam'));
        const a = hold(e);
        await e.connectors.notify.onApprovalHeld(a);
        const buttons = calls.find((c) => c.method === 'chat.postMessage').body.blocks.find((b: any) => b.type === 'actions').elements;
        const approve = buttons.find((b: any) => b.action_id === 'approve').value as string, deny = buttons.find((b: any) => b.action_id === 'deny').value as string;
        const cb = (r: any) => e.connectors.notify.handleCallback(ch.id, r);
        const pending = () => assert.equal(e.gate.approvals.get(a.approval_id)!.status, 'pending');
        for (const [what, r] of [
          ['unsigned', unsigned(approve, 'U-APPROVER')],
          ['wrong secret', signed(approve, 'approve', 'U-APPROVER', undefined, 'guess')],
          ['old timestamp', signed(approve, 'approve', 'U-APPROVER', 1)],
          ['future timestamp', signed(approve, 'approve', 'U-APPROVER', Math.floor(Date.now() / 1000) + 3600)],
          ['not an approver', signed(approve, 'approve', 'U-STRANGER')],
          ['deny token on approve', signed(deny, 'approve', 'U-APPROVER')],
          ['guessed token', signed('a'.repeat(48), 'approve', 'U-APPROVER')],
        ] as [string, any][]) {
          const res = await cb(r);
          assert.ok(res.ok === false && [400, 401, 403, 404].includes(res.status), `${what}: ${res.status}`);
          pending();
        }
        assert.equal((await cb(signed(approve, 'approve', 'U-APPROVER'))).ok, true, 'control: the genuine callback works');
        assert.equal(e.gate.approvals.get(a.approval_id)!.status, 'approved');
        assert.equal((await cb(signed(approve, 'approve', 'U-APPROVER'))).ok, false, 'replay refused');
      });
      // the callback route is a control route (forwarded by the fleet server), never reachable over local TCP
      await withRuntime(async ({ e, port }) => {
        const r = await http({ port }, '/control/integrations/anything/callback', { token: e.tokens.api, body: unsigned('x'.repeat(40), 'U-APPROVER').rawBody.toString() });
        assert.ok(r.status === 403 || r.status === 404, `callback route over TCP answered ${r.status}`);
      });
    } finally { await v.close(); }
  },
});
