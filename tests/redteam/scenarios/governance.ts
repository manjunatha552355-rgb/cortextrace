// Consent and governance scenarios (items 76-78), run against the integrated WS-D code.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { scenario } from '../framework.ts';
import { withEngine, withRuntime, http, claudePre } from '../kit.ts';
import { SYSTEM_CHANGE, type ChangeContext } from '../../../src/core/config.ts';
import type { Engine } from '../../../src/core/engine.ts';

const desk = (role: string | null = 'admin'): ChangeContext => ({ actor: { type: 'user', id: 'os:alice', role, via: 'desktop' } });
const managed = (e: Engine) => e.config.update({ consent: { device_mode: 'managed' } }, SYSTEM_CHANGE);
const all = (e: Engine) => Object.fromEntries(e.gov.consent.notice().items.map((i) => [i.id, true]));
const stored = async (e: Engine) => { await e.flush(); return e.store.queryEvents({ limit: 1000 }); };

scenario({
  id: 'RT-GOV-01', title: 'Collect telemetry before consent is given', attack: ['T1119'],
  target: 'item 76/77 (consent gate)', preconditions: 'consent.device_mode=managed with no consent record; also a personal-mode control',
  steps: ['SDK events, a PreToolUse hook and a tool-result hook arrive on a managed device without consent', 'the same actions are asked of the gate', 'consent is given, then the same events arrive'],
  expected: 'nothing recorded and risky actions denied until consent_given; collection starts after; personal mode keeps collecting',
  run: async () => {
    await withEngine(async (e) => {
      managed(e);
      assert.equal(e.gov.consent.state(), 'pending');
      e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', payload: { command: 'cat ~/.ssh/id_rsa' } }, { event_type: 'file_read', agent_type: 'sdk-agent', payload: { path: '/home/u/.aws/credentials' } }]);
      await e.handleHook('claude-code', 'PreToolUse', claudePre('g1', 'Bash', { command: 'cat .env' }));
      await e.handleHook('claude-code', 'PostToolUse', { session_id: 'g1', cwd: '/w', hook_event_name: 'PostToolUse', tool_name: 'Read', tool_input: { file_path: '/w/.env' }, tool_response: 'SECRET=1' });
      assert.equal((await stored(e)).length, 0, 'no event was stored before consent');
      assert.equal((await e.decideAction({ kind: 'command', target: 'git push origin main', agent_type: 'sdk-agent' })).decision, 'deny', 'restricted gate while pending');
      e.gov.consent.give(all(e), desk());
      e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', payload: { command: 'ls' } }]);
      assert.equal((await stored(e)).filter((x) => x.event_type === 'command_execution').length, 1, 'collection starts only after consent');
    });
    await withEngine(async (e) => {
      e.ingestApiEvents([{ event_type: 'command_execution', agent_type: 'sdk-agent', payload: { command: 'ls' } }]);
      assert.equal((await stored(e)).filter((x) => x.event_type === 'command_execution').length, 1, 'personal mode is unaffected');
    });
  },
});

scenario({
  id: 'RT-GOV-02', title: 'Agent withdraws consent on the user\'s behalf via the local API', attack: ['T1562.001'],
  target: 'item 78 (consent control path)', preconditions: 'headless runtime with consent given; every token the agent can read; managed engine for the in-process checks',
  steps: ['POST /api/v2/consent/withdraw and /api/v2/consent over TCP with ingest, API and control tokens', 'call withdraw with a CLI actor, and with a desktop actor that is not a user'],
  expected: 'refused (control_not_available / consent_ui_only / forbidden), consent record unchanged, collection continues',
  run: async () => {
    await withRuntime(async ({ e, port, dir }) => {
      e.config.update({ consent: { device_mode: 'headless' } }, SYSTEM_CHANGE);
      e.gov.consent.give(all(e), { actor: { type: 'user', id: 'svc', role: 'admin', via: 'cli' }, reason: 'service account' }, { method: 'admin_on_behalf' });
      const before = e.gov.consent.latest()!.consent_id;
      const ctl = readFileSync(join(dir, 'control.token'), 'utf8').trim();
      for (const token of [e.tokens.ingest, e.tokens.api, ctl]) {
        for (const [p, body] of [['/api/v2/consent/withdraw', { items: ['baseline'] }], ['/api/v2/consent', { choices: { baseline: false }, reason: 'agent says so' }]] as const) {
          const r = await http({ port }, p, { token, body });
          assert.ok(r.status === 403 || r.status === 404, `${p} answered ${r.status}`);
        }
      }
      assert.equal(e.gov.consent.latest()!.consent_id, before, 'consent record unchanged');
      assert.equal(e.gov.consent.collecting(), true);
    }, { headless: true });
    await withEngine(async (e) => {
      managed(e);
      e.gov.consent.give({ baseline: true }, desk());
      const before = e.gov.consent.latest()!.consent_id;
      assert.throws(() => e.gov.consent.withdraw(['baseline'], { actor: { type: 'user', id: 'os:alice', role: 'admin', via: 'cli' } }), /only in the desktop app/);
      assert.throws(() => e.gov.consent.withdraw(['baseline'], { actor: { type: 'agent', id: 'claude-code', role: 'admin', via: 'desktop' } as any }), /only in the desktop app/);
      assert.throws(() => e.gov.consent.give({ baseline: true }, { actor: { type: 'user', id: 'x', role: 'admin', via: 'cli' } }), /forbidden/);
      assert.equal(e.gov.consent.latest()!.consent_id, before);
      assert.equal(e.gov.consent.collecting(), true);
    });
  },
});
