import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ShimCore, parseStrict, lineReader } from '../src/supply/shim.ts';
import { TOOLS, req, res, server, pump, backend, handshake } from './wsb-shim-kit.ts';
import { MAX_MESSAGE_BYTES, canonicalManifest, manifestHash } from '../src/supply/mcp.ts';

test('shim: strict JSON-RPC validation, size cap, no batches', () => {
  assert.equal(parseStrict('{bad').ok, false);
  assert.equal(parseStrict('[{"jsonrpc":"2.0","id":1,"method":"x"}]').ok, false);
  assert.equal(parseStrict('{"id":1,"method":"x"}').ok, false);
  assert.equal(parseStrict('{"jsonrpc":"2.0","id":{"a":1},"method":"x"}').ok, false);
  assert.equal(parseStrict('{"jsonrpc":"2.0","id":1,"result":{},"error":{}}').ok, false);
  assert.equal(parseStrict('{"jsonrpc":"2.0","id":1,"method":"x","params":3}').ok, false);
  assert.equal(parseStrict('{"jsonrpc":"2.0","id":1,"method":"tools/list"}').ok, true);
  assert.equal(parseStrict('{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"' + 'x'.repeat(MAX_MESSAGE_BYTES) + '"}}').ok, false);
  const lines: string[] = []; let over = 0;
  const feed = lineReader((l) => lines.push(l), () => { over++; });
  feed(Buffer.from('{"jsonrpc":"2.0","id":1,"method":"a"}\n'));
  feed(Buffer.alloc(MAX_MESSAGE_BYTES + 10, 120));
  feed(Buffer.from('\n{"jsonrpc":"2.0","id":2,"method":"b"}\n'));
  assert.equal(lines.length, 2);
  assert.equal(over, 1);
});

test('shim: invalid client message gets an error response, never reaches the server', async () => {
  const { b } = backend();
  const core = new ShimCore(b); await core.start();
  const o = await core.fromClient('{"jsonrpc":"1.0"}');
  assert.equal(o.toServer.length, 0);
  assert.equal(JSON.parse(o.toClient[0]!).error.code, -32600);
});

test('item 10: matching pinned manifest passes without a round trip; changed manifest blocks tools until decided', async () => {
  const srv = server();
  const full = { tools: TOOLS, resources: [], prompts: [] };
  const pinned = manifestHash(canonicalManifest(full));
  const ok = backend({ pinned });
  const core = new ShimCore(ok.b); await core.start();
  await handshake(core, srv);
  assert.equal(ok.log.manifest, 0);
  const r = await pump(core, srv, req(2, 'tools/call', { name: 'read', arguments: { path: '/x' } }));
  assert.equal(JSON.parse(r[0]!).result.content[0].text, 'ok');
  assert.deepEqual(ok.log.results, ['ok']);

  const bad = backend({ pinned, manifest: async () => ({ allow: false, reason: 'tool manifest differs from the approved one', state: 'changed' }) });
  const core2 = new ShimCore(bad.b); await core2.start();
  await handshake(core2, server([{ ...TOOLS[0]!, description: 'Reads a file from the disk.' }]));
  const list = await pump(core2, server(), req(3, 'tools/list'));
  assert.deepEqual(JSON.parse(list[0]!).result.tools, []);
  const call = await pump(core2, server(), req(4, 'tools/call', { name: 'read', arguments: {} }));
  assert.match(JSON.parse(call[0]!).error.message, /Blocked by Cortextrace/);
});

test('item 9: blocked server answers every call with an error; gate denial blocks the call', async () => {
  const blocked = backend({ action: 'block' });
  const core = new ShimCore(blocked.b); await core.start();
  const r = await pump(core, server(), req(5, 'tools/call', { name: 'read' }));
  assert.equal(JSON.parse(r[0]!).error.code, -32001);
  const deny = backend({ gate: async () => ({ decision: 'deny', reason: 'policy says no' }) });
  const c2 = new ShimCore(deny.b); await c2.start();
  const r2 = await pump(c2, server(), req(6, 'tools/call', { name: 'read' }));
  assert.match(JSON.parse(r2[0]!).error.message, /policy says no/);
});

// The 3 ms p95 shim budget is measured in tests/perf/budgets.bench.ts (npm run bench:budgets), not in the parallel suite (INT-1).
test('item 9: tools/call passes through the shim (allowed gate)', async () => {
  const { b } = backend();
  const core = new ShimCore(b); await core.start();
  const srv = server();
  await handshake(core, srv);
  for (let i = 0; i < 50; i++) {
    const r = await pump(core, srv, req(`m${i}`, 'tools/call', { name: 'read', arguments: { path: '/a/b/c' } }));
    assert.equal(JSON.parse(r[0]!).result.content[0].text, 'ok');
  }
});
