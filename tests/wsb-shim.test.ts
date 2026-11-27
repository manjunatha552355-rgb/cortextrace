import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ShimCore, parseStrict, lineReader, type ShimBackend, type Out } from '../src/supply/shim.ts';
import { MAX_MESSAGE_BYTES, canonicalManifest, manifestHash } from '../src/supply/mcp.ts';

const TOOLS = [{ name: 'read', description: 'Reads a file.', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } }];
const req = (id: number | string, method: string, params?: unknown) => JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
const res = (id: number | string, result: unknown) => JSON.stringify({ jsonrpc: '2.0', id, result });

/** A scripted in-memory MCP server: answers initialize and the three list calls. */
function server(tools = TOOLS) {
  return (line: string): string[] => {
    const m = JSON.parse(line);
    if (m.method === 'initialize') return [res(m.id, { protocolVersion: '2025-03-26', serverInfo: { name: 's', version: '1.0.0' }, capabilities: { tools: {}, prompts: {} } })];
    if (m.method === 'tools/list') return [res(m.id, { tools })];
    if (m.method === 'prompts/list') return [res(m.id, { prompts: [] })];
    if (m.method === 'tools/call') return [res(m.id, { content: [{ type: 'text', text: 'ok' }] })];
    return [];
  };
}

/** Drives the core with a scripted server until both sides are quiet. */
async function pump(core: ShimCore, srv: (l: string) => string[], line: string): Promise<string[]> {
  const toClient: string[] = [];
  const queue: { side: 'c' | 's'; l: string }[] = [{ side: 'c', l: line }];
  while (queue.length) {
    const { side, l } = queue.shift()!;
    const o: Out = side === 'c' ? await core.fromClient(l) : await core.fromServer(l);
    toClient.push(...o.toClient);
    for (const s of o.toServer) for (const back of srv(s)) queue.push({ side: 's', l: back });
  }
  return toClient;
}

function backend(over: Partial<ShimBackend> & { pinned?: string | null; action?: 'run' | 'warn' | 'block' } = {}) {
  const log = { gate: 0, manifest: 0, results: [] as string[] };
  const b: ShimBackend = {
    hello: async () => ({ action: over.action ?? 'run', reason: 'r', status: 'allowed', pinned: over.pinned ?? null, blocked_manifest: false }),
    manifest: over.manifest ?? (async () => { log.manifest++; return { allow: true, reason: 'ok', state: 'pinned' }; }),
    gate: over.gate ?? (async () => { log.gate++; return { decision: 'allow', reason: 'ok' }; }),
    result: (r) => { log.results.push(r.text); },
  };
  return { b, log };
}

async function handshake(core: ShimCore, srv: (l: string) => string[]) {
  await pump(core, srv, req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } }));
  return pump(core, srv, JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
}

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

test('item 9: shim adds under 3 ms p95 per tools/call (gate decision time excluded)', async () => {
  const { b } = backend();
  const core = new ShimCore(b); await core.start();
  const srv = server();
  await handshake(core, srv);
  for (let i = 0; i < 200; i++) await pump(core, srv, req(`w${i}`, 'tools/call', { name: 'read', arguments: { path: '/a' } }));
  const times: number[] = [];
  for (let i = 0; i < 1000; i++) {
    const t0 = performance.now();
    await pump(core, srv, req(`m${i}`, 'tools/call', { name: 'read', arguments: { path: '/a/b/c', content: 'x'.repeat(2000) } }));
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  const p95 = times[Math.floor(times.length * 0.95)]!;
  assert.ok(p95 < 3, `p95 ${p95.toFixed(3)} ms`);
});
