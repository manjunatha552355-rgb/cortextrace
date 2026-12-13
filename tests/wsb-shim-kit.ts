// Shared by tests/wsb-shim.test.ts and tests/perf/budgets.bench.ts: a scripted MCP server and shim drivers.
import { ShimCore, type ShimBackend, type Out } from '../src/supply/shim.ts';

export const TOOLS = [{ name: 'read', description: 'Reads a file.', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } }];
export const req = (id: number | string, method: string, params?: unknown) => JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });
export const res = (id: number | string, result: unknown) => JSON.stringify({ jsonrpc: '2.0', id, result });

/** A scripted in-memory MCP server: answers initialize and the three list calls. */
export function server(tools = TOOLS) {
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
export async function pump(core: ShimCore, srv: (l: string) => string[], line: string): Promise<string[]> {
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

export function backend(over: Partial<ShimBackend> & { pinned?: string | null; action?: 'run' | 'warn' | 'block' } = {}) {
  const log = { gate: 0, manifest: 0, results: [] as string[] };
  const b: ShimBackend = {
    hello: async () => ({ action: over.action ?? 'run', reason: 'r', status: 'allowed', pinned: over.pinned ?? null, blocked_manifest: false }),
    manifest: over.manifest ?? (async () => { log.manifest++; return { allow: true, reason: 'ok', state: 'pinned' }; }),
    gate: over.gate ?? (async () => { log.gate++; return { decision: 'allow', reason: 'ok' }; }),
    result: (r) => { log.results.push(r.text); },
  };
  return { b, log };
}

export async function handshake(core: ShimCore, srv: (l: string) => string[]) {
  await pump(core, srv, req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } }));
  return pump(core, srv, JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
}

