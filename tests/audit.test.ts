import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { Store } from '../src/storage/db.ts';
import { AuditLog, entryHash, canonical } from '../src/storage/audit.ts';
import { GENESIS_HASH, type AuditEntry } from '../src/core/schema.ts';
import { tempDir, withEngine } from './helpers.ts';

const sys = { type: 'system' as const, id: 'test', role: null, via: 'engine' };
const user = (reason?: string) => ({ actor: { type: 'user' as const, id: 'alice', role: 'admin', via: 'desktop' }, reason: reason ?? null });

function log(n: number) {
  const t = tempDir('ct-audit-');
  const store = new Store(':memory:');
  const audit = new AuditLog(store, join(t.dir, 'audit-anchors.jsonl'));
  for (let i = 0; i < n; i++) audit.append({ actor: sys, action: 'config.changed', category: 'system', target: `k${i}`, before: { v: i }, after: { v: i + 1 }, reason: `r${i}` });
  return { store, audit, t };
}

/** What a same-user attacker does first: drop the append-only triggers. */
const unlock = (s: Store) => s.db.exec('DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete; DROP TRIGGER audit_anchors_no_update; DROP TRIGGER audit_anchors_no_delete;');

test('chain links every entry to the previous one and verifies', () => {
  const { audit, t } = log(25);
  try {
    const r = audit.verify();
    assert.equal(r.ok, true);
    assert.equal(r.checked, 25);
    const first = audit.get(1)!;
    assert.equal(first.prev_hash, GENESIS_HASH);
    assert.equal(audit.get(2)!.prev_hash, first.hash);
    const { hash, ...body } = first;
    assert.equal(entryHash(body), hash, 'hash = SHA-256(canonical entry || prev_hash)');
  } finally { t.cleanup(); }
});

test('append-only: UPDATE and DELETE are refused by the database', () => {
  const { store, t } = log(3);
  try {
    assert.throws(() => store.db.exec(`UPDATE audit_log SET reason='x' WHERE seq=1`), /append-only/);
    assert.throws(() => store.db.exec('DELETE FROM audit_log WHERE seq=3'), /append-only/);
  } finally { t.cleanup(); }
});

test('altering any field of any row makes verification fail at that row', () => {
  const cols: [string, string][] = [
    ['ts', 'ts + 1'], ['tenant_id', `'t2'`], ['actor', `'{"id":"mallory","role":null,"type":"user","via":"desktop"}'`], ['action', `'policy.changed'`],
    ['category', `'policy'`], ['target', `'other'`], ['subject', `'someone'`], ['before', `'{"v":999}'`], ['after', `'{"v":999}'`],
    ['reason', `'nothing to see'`], ['request_id', `'r-forged'`], ['links', `'{"alert_id":"x"}'`], ['prev_hash', `'${'1'.repeat(64)}'`], ['hash', `'${'2'.repeat(64)}'`],
  ];
  for (const row of [1, 7, 12]) {
    for (const [col, val] of cols) {
      const { store, audit, t } = log(12);
      try {
        unlock(store);
        store.db.exec(`UPDATE audit_log SET ${col} = ${val} WHERE seq = ${row}`);
        const r = audit.verify();
        assert.equal(r.ok, false, `${col} @${row}`);
        assert.equal(r.first_bad_seq, row, `${col} @${row}: ${JSON.stringify(r.problems[0])}`);
      } finally { t.cleanup(); }
    }
  }
});

test('deleting the last 10 rows is detected through the anchors', () => {
  const { store, audit, t } = log(30);
  try {
    assert.ok(audit.anchor());
    unlock(store);
    store.db.exec('DELETE FROM audit_log WHERE seq > 20');
    const r = audit.verify();
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'truncated' && p.severity === 'CRITICAL'), JSON.stringify(r.problems));
  } finally { t.cleanup(); }
});

test('a fully re-hashed chain is caught by the anchor file even when the anchor table is wiped', () => {
  const { store, audit, t } = log(15);
  try {
    audit.anchor();
    unlock(store);
    // Attacker edits entry 4 and recomputes every hash after it, so the chain itself is consistent again.
    store.db.exec(`UPDATE audit_log SET reason = 'edited' WHERE seq = 4`);
    let prev = GENESIS_HASH;
    for (let seq = 1; seq <= 15; seq++) {
      const e = audit.get(seq)!;
      const body = { ...e, prev_hash: prev } as Omit<AuditEntry, 'hash'> & { hash?: string };
      delete body.hash;
      const h = entryHash(body);
      store.db.prepare('UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?').run(prev, h, seq);
      prev = h;
    }
    store.db.exec('DELETE FROM audit_anchors');
    const r = audit.verify();
    assert.equal(r.ok, false);
    assert.equal(r.first_bad_seq, null, 'the chain itself looks intact');
    assert.ok(r.problems.some((p) => p.code === 'anchor_mismatch'), JSON.stringify(r.problems));
  } finally { t.cleanup(); }
});

test('reasons and before/after values are redacted; large values become digests', () => {
  const { audit, t } = log(0);
  try {
    const e = audit.append({ actor: sys, action: 'config.changed', category: 'system', target: 'x', after: { webhook: 'https://h.example/?token=ghp_abcdefghijklmnopqrstuvwxyz0123456789', big: 'y'.repeat(5000) }, reason: 'rotated ghp_abcdefghijklmnopqrstuvwxyz0123456789' });
    assert.ok(!JSON.stringify(e).includes('ghp_abcdefghijklmnopqrstuvwxyz0123456789'));
    assert.ok((e.after as any).sha256, 'oversized value stored as a digest');
  } finally { t.cleanup(); }
});

test('export writes the whole chain as JSONL that re-verifies offline', async () => {
  const { audit, t } = log(8);
  try {
    mkdirSync(t.dir, { recursive: true });
    const file = join(t.dir, 'audit.jsonl');
    const r = await audit.export(file);
    assert.equal(r.count, 8);
    const lines = readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.at(-1).type, 'trailer');
    let prev = GENESIS_HASH;
    for (const e of lines.slice(0, -1) as AuditEntry[]) {
      const { hash, ...body } = e;
      assert.equal(body.prev_hash, prev);
      assert.equal(entryHash(body), hash);
      prev = hash;
    }
    assert.equal(prev, lines.at(-1).head_hash);
  } finally { t.cleanup(); }
});

test('canonical JSON is key-order independent', () => {
  assert.equal(canonical({ b: 1, a: { d: [1, { y: 2, x: 1 }], c: null } }), canonical({ a: { c: null, d: [1, { x: 1, y: 2 }] }, b: 1 }));
});

test('item 80: a scripted sequence of 30 governance actions produces 30 linked entries and the chain verifies', async () => {
  await withEngine(async (e, dir) => {
    const start = e.audit.head().seq;
    // config: protection, privacy, policy, ordinary settings (6)
    e.config.update({ monitoring: { paused: true } }, user('maintenance window'));
    e.config.update({ monitoring: { paused: false } }, user());
    e.config.update({ privacy: { prompts: 'redacted' } }, user('debugging prompt rules'));
    e.config.update({ policies: e.cfg().policies.slice(1) }, user('policy retired'));
    e.config.update({ detection: { disabled_rules: ['cmd.curl_pipe_shell'] } }, user('false positive in build scripts'));
    e.config.update({ ui: { theme: 'dark' } }, user());
    // agent trust (2)
    e.store.upsertAgent({ agent_id: 'claude-code@h', agent_type: 'claude-code', display_name: 'Claude Code', version: null, runtime: 'node', executable: null, first_seen: 1, last_seen: 1, trust: 'unknown', installed: true, running: false, meta: {} });
    e.setAgentTrust('claude-code@h', 'trusted', user('vetted by security'));
    e.setAgentTrust('claude-code@h', 'untrusted', user());
    // alert triage (3), each linked to its alert and incident
    const alertId = '00000000-0000-4000-8000-000000000001';
    e.store.insertAlert({ alert_id: alertId, dedup_key: 'k', incident_id: 'inc-1', first_ts: 1, last_ts: 1, count: 1, rule_id: 'r', title: 't', severity: 'HIGH', agent_id: 'claude-code@h', agent_type: 'claude-code', session_id: null, detection_id: 'd', status: 'open', acked_at: null });
    e.setAlertStatus(alertId, 'acknowledged', user());
    e.setAlertStatus(alertId, 'open', user());
    e.setAlertStatus(alertId, 'suppressed', user('known noisy rule'));
    // exports (3)
    e.auditExport('events', join(dir, 'e.jsonl'), 10, user());
    e.auditExport('diagnostics', join(dir, 'd.json'), null, user());
    e.auditExport('audit', join(dir, 'a.jsonl'), null, user());
    // consent and privilege actions arrive with M4; the log accepts them now (5)
    for (const action of ['consent.given', 'consent.withdrawn', 'notice.published']) e.appendAudit({ actor: user().actor, action, category: 'consent', target: 'notice-v1', subject: 'alice' });
    e.appendAudit({ actor: user().actor, action: 'privilege.mode_changed', category: 'privilege', target: 'device', subject: 'laptop-1', reason: 'pilot' });
    e.appendAudit({ actor: sys, action: 'escalation.raised', category: 'protection', target: 'alice', subject: 'alice', links: { escalation_id: 'esc-1' } });
    // bulk change: one parent + 10 children (11)
    const bulk = e.audit.appendBulk(
      { actor: user().actor, action: 'policy.bulk_assigned', category: 'policy', target: '10 devices', reason: 'rollout' },
      Array.from({ length: 10 }, (_, i) => ({ actor: user().actor, action: 'policy.assigned', category: 'policy' as const, target: 'default-policy', subject: `device-${i}` })),
    );

    const entries = e.audit.list({ limit: 500 }).entries.filter((x) => x.seq > start).reverse();
    assert.equal(entries.length, 30);
    assert.deepEqual(entries.slice(0, 6).map((x) => x.action), ['protection.disabled', 'protection.restored', 'config.weakened', 'config.weakened', 'config.weakened', 'config.changed']);
    assert.equal(entries[0]!.reason, 'maintenance window');
    assert.equal(entries[0]!.category, 'protection');
    const alerts = entries.filter((x) => x.action.startsWith('alert.'));
    assert.equal(alerts.length, 3);
    for (const a of alerts) assert.deepEqual(a.links, { alert_id: alertId, incident_id: 'inc-1' });
    assert.ok(bulk.slice(1).every((c) => c.links.parent_seq === bulk[0]!.seq));
    assert.equal(e.audit.list({ subject: 'device-3' }).entries.length, 1, 'per-subject view');
    assert.equal(e.audit.list({ category: 'consent' }).entries.length, 3, 'per-category view');
    assert.equal(e.audit.verify().ok, true);
  });
});

test('weakening a setting without a reason is refused and leaves no trace', async () => {
  await withEngine((e) => {
    const before = e.audit.head().seq;
    assert.throws(() => e.config.update({ monitoring: { paused: true } }, user()), /reason_required/);
    assert.throws(() => e.config.update({ monitoring: { paused: true } }, { actor: { type: 'user', id: 'bob', role: 'viewer', via: 'desktop' }, reason: 'x' }), /admin_required/);
    assert.equal(e.cfg().monitoring.paused, false);
    assert.equal(e.audit.head().seq, before);
  });
});

test('engine anchors, writes audit-anchors.jsonl outside the database, and raises CRITICAL on a broken chain', async () => {
  await withEngine(async (e, dir) => {
    e.appendAudit({ actor: sys, action: 'config.changed', category: 'system', target: 'x' });
    const a = e.anchorAudit();
    assert.ok(a);
    assert.ok(readFileSync(join(dir, 'audit-anchors.jsonl'), 'utf8').includes(a!.head_hash));
    assert.equal((await e.verifyAudit()).ok, true);
    unlock(e.store);
    e.store.db.exec(`UPDATE audit_log SET reason = 'forged' WHERE seq = 1`);
    const r = await e.verifyAudit();
    assert.equal(r.ok, false);
    const open = e.store.listAlerts({ status: 'open' });
    assert.ok(open.some((x) => x.rule_id === 'audit.chain_broken' && x.severity === 'CRITICAL'));
    writeFileSync(join(dir, 'noop'), '');
  });
});
