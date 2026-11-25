import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { makeEvent } from '../../src/core/schema.ts';
import { parsePolicies } from '../../src/gate/policy.ts';
import { localEventStore, localConfigStore } from '../../src/storage/adapters.ts';
import { FileBlobStore } from '../../src/storage/blobs.ts';
import type { BlobStore, ConfigStore, EventStore } from '../../src/contracts/storage.ts';
import { withEngine, tempDir } from '../helpers.ts';

const YAML = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: p1, name: P1 }
spec: { mode: dry_run, decision: deny, match: { action: [command] } }
`;

test('contract 4: the local classes implement EventStore, ConfigStore and BlobStore', async () => {
  await withEngine(async (e, dir) => {
    const events = localEventStore(e.store) satisfies EventStore;
    const config = localConfigStore({ settings: e.config, policies: e.policies, audit: e.audit }) satisfies ConfigStore;
    const blobs = new FileBlobStore(join(dir, 'blobs')) satisfies BlobStore;

    // EventStore: idempotent append, get, cursor paging, count
    const batch = Array.from({ length: 5 }, (_, i) => makeEvent({ event_type: 'tool_call', source: 'api', session_id: 's-store', timestamp: 1000 + i, payload: { tool_name: 'x' } }));
    await events.appendEvents(batch);
    await events.appendEvents(batch);
    assert.equal(await events.countEvents({ session_id: 's-store' }), 5, 'duplicates ignored');
    assert.equal((await events.getEvent(batch[0]!.event_id))?.event_id, batch[0]!.event_id);
    const p1 = await events.queryEvents({ session_id: 's-store', limit: 3 });
    assert.equal(p1.items.length, 3);
    const p2 = await events.queryEvents({ session_id: 's-store', limit: 3, cursor: p1.next_cursor });
    assert.equal(p2.items.length, 2);
    assert.equal(p2.next_cursor, null);
    assert.equal(new Set([...p1.items, ...p2.items].map((x) => x.event_id)).size, 5);

    // ConfigStore: settings with the weakening check, policy versions, audit chain, kv
    const head0 = await config.auditHead();
    await config.updateSettings({ gate: { timeout_s: 60 } }, { actor: { type: 'user', id: 'me', role: 'admin', via: 'test' } });
    assert.equal((await config.getSettings()).gate.timeout_s, 60);
    await assert.rejects(async () => config.updateSettings({ features: { gate: false } }, { actor: { type: 'user', id: 'me', role: 'viewer', via: 'test' } }), /admin_required/);
    assert.ok((await config.auditHead()).seq > head0.seq, 'settings change audited');
    const [saved] = await config.savePolicyVersions([{ policy: parsePolicies(YAML).policies[0]!, yaml: YAML }], 'first', 'me');
    assert.deepEqual(saved, { policy_id: 'p1', version: 1 });
    assert.equal((await config.getPolicyVersion('p1'))?.yaml, YAML);
    assert.equal((await config.listPolicyVersions('p1')).length, 1);
    assert.ok((await config.listPolicies()).some((p) => p.policy_id === 'p1'));
    const entry = await config.appendAudit({ actor: { type: 'system', id: 'test' }, action: 'test.contract', category: 'system', target: 'storage' });
    assert.equal((await config.auditHead()).seq, entry.seq);
    assert.equal((await config.listAudit({ action: 'test.contract' })).entries.length, 1);
    await config.kvSet('contract.k', 'v');
    assert.equal(await config.kvGet('contract.k'), 'v');

    // BlobStore
    const meta = await blobs.put('evidence/pack-1.zip', Buffer.from('hello'), { content_type: 'application/zip' });
    assert.equal(meta.size, 5);
    assert.equal((await blobs.get('evidence/pack-1.zip'))?.data.toString(), 'hello');
    await blobs.put('evidence/pack-2.zip', Buffer.from('x'), { retain_until: Date.now() + 60_000 });
    await blobs.put('replay/a', Buffer.from('y'));
    const page = await blobs.list('evidence/', null, 1);
    assert.deepEqual(page.items.map((m) => m.key), ['evidence/pack-1.zip']);
    assert.deepEqual((await blobs.list('evidence/', page.next_cursor)).items.map((m) => m.key), ['evidence/pack-2.zip']);
    assert.throws(() => blobs.put('../escape', Buffer.from('x')), /invalid blob key/);
    assert.throws(() => blobs.put('a/x.meta', Buffer.from('x')), /invalid blob key/);
    assert.throws(() => blobs.delete('evidence/pack-2.zip'), /retained/);
    assert.equal(await blobs.delete('replay/a'), true);
    assert.equal(await blobs.head('replay/a'), null);
    assert.equal(blobs.worm, false);
  });
});

test('contract 4: blob keys cannot escape the root', () => {
  const { dir, cleanup } = tempDir();
  try {
    const b = new FileBlobStore(dir);
    for (const k of ['/abs', 'a/../../b', 'UPPER', 'a\\b', '']) assert.throws(() => b.put(k, Buffer.from('x')), k);
  } finally { cleanup(); }
});
