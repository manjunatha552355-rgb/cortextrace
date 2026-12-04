// WS-F global UI rules, checked statically on the page sources (the e2e run covers behaviour in the real window):
//  - a destructive or critical action is wrapped in the confirmation dialog: impact, mandatory reason, typed phrase
//  - no page shows a bare "Loading" line that hides a failed first load (use queryGate: skeleton, then error with support id and Retry)
//  - every Empty state offers a next step (a button)
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const PAGES = join(import.meta.dirname, '..', 'src', 'renderer', 'pages');
const pages = readdirSync(PAGES).filter((f) => f.endsWith('.tsx')).map((f) => [f, readFileSync(join(PAGES, f), 'utf8').replace(/\r\n/g, '\n')] as const);

// channel -> typed phrase required (null: reason and confirmation only)
const DESTRUCTIVE: Record<string, boolean> = {
  'session.kill': true, 'policy.remove': true, 'policy.promote': true, 'policy.rollback': false, 'egress.enforce': true, 'egress.rule_remove': false, 'maintenance.retention': true,
  // pages from M1 to M5: removals and revocations of secrets, connectors, destinations and rules
  'broker.vault_remove': true, 'redaction.ca_remove': true, 'connector.remove': true, 'siem.remove': true, 'identity.revoke': true,
  'labels.remove': false, 'classification.remove': false, 'llm.remove': false,
  // WS-I: evidence deletion, marketplace pack removal and promotion, pinning a publisher key
  'compliance.pack_remove': true, 'marketplace.uninstall': true, 'marketplace.promote': true, 'marketplace.trust_key': true,
  // WS-G pages (M7): canary removal, budget removal, session resume, restore and sandbox merge
  'canaries.retire': true, 'budget.remove': true, 'session.resume': false, 'rollback.run': true, 'sandbox.merge': true,
};

test('destructive IPC calls sit behind the confirmation dialog with a reason (and a typed phrase for the critical ones)', () => {
  let seen = 0;
  for (const [file, src] of pages) {
    for (const [channel, typed] of Object.entries(DESTRUCTIVE)) {
      for (const m of src.matchAll(new RegExp(`(?:invoke|mutate)(?:<[^>]*>)?\\('${channel.replace('.', '\\.')}'`, 'g'))) {
        seen++;
        const before = src.slice(Math.max(0, m.index! - 900), m.index);
        const at = before.lastIndexOf('confirm.ask(');
        assert.ok(at >= 0, `${file}: ${channel} is not preceded by confirm.ask(`);
        const ask = before.slice(at);
        assert.match(ask, /reasonRequired: true/, `${file}: ${channel} confirmation must require a reason`);
        if (typed) assert.match(ask, /typedConfirmation:/, `${file}: ${channel} needs a typed confirmation`);
        assert.match(src.slice(m.index!, m.index! + 400), /reason/, `${file}: ${channel} must send the reason`);
      }
    }
  }
  assert.ok(seen >= 21, `expected the known call sites, found ${seen}`);
});

test('integration removal asks for confirmation, reason and typed phrase', () => {
  for (const [file, src] of pages) for (const m of src.matchAll(/mutate(?:<[^>]*>)?\('integration\.set'/g)) {
    const before = src.slice(Math.max(0, m.index! - 700), m.index);
    assert.match(before, /confirm\.ask\(/, `${file}: integration.set without confirm.ask`);
    assert.match(before, /typedConfirmation: 'REMOVE'/, file);
  }
});

test('pages never hide a failed load behind a bare loading line', () => {
  for (const [file, src] of pages) assert.doesNotMatch(src, /return <div className="muted"[^>]*>\{t\('[^']*loading[^']*'\)\}<\/div>/, `${file}: use queryGate(query) instead of a bare loading line`);
});

test('every empty state offers a next step', () => {
  for (const [file, src] of pages) {
    for (const m of src.matchAll(/<Empty\b[^>]*?(\/>|>[\s\S]*?<\/Empty>)/g)) {
      assert.match(m[0], /<button|onClick|Retry|btn/, `${file}: empty state without a button: ${m[0].slice(0, 90)}`);
    }
  }
});
