// Item 9.4: the MCP shim (`cortextrace mcp-proxy`). It sits between an agent and one MCP server, forwards JSON-RPC,
// enforces the server's status, pins the tool manifest (item 10) and sends every tools/call through the gate.
// Security: runs at user level, validates every message strictly, caps messages at 4 MB, never executes content.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalManifest, manifestHash, MAX_MESSAGE_BYTES, type Manifest, type ShimVerdict } from './mcp.ts';

export const ERR_BLOCKED = -32001;
export const ERR_INVALID = -32600;
type Id = string | number | null;

export interface ShimBackend {
  /** status of this server, with the pinned manifest hash; null when the engine is unreachable */
  hello(): Promise<(ShimVerdict & { device_id?: string }) | null>;
  /** a complete manifest the shim could not match locally */
  manifest(m: Partial<Manifest> & { version: string | null }): Promise<{ allow: boolean; reason: string; state: string } | null>;
  /** gate decision for a tools/call (the engine may hold it for approval) */
  gate(call: { tool: string; arguments: unknown }): Promise<{ decision: 'allow' | 'ask' | 'deny'; reason: string } | null>;
  /** tool output goes to the engine for prompt-injection scanning (item 14); never awaited */
  result(info: { tool: string; text: string }): void;
}

export type Strict = { ok: true; msg: any } | { ok: false; id: Id; reason: string };

/** Strict JSON-RPC 2.0 shape check (MCP schema envelope). */
export function parseStrict(line: string): Strict {
  if (Buffer.byteLength(line) > MAX_MESSAGE_BYTES) return { ok: false, id: null, reason: 'message larger than 4 MB' };
  let m: any;
  try { m = JSON.parse(line); } catch { return { ok: false, id: null, reason: 'not valid JSON' }; }
  if (Array.isArray(m)) return { ok: false, id: null, reason: 'batches are not supported' };
  if (!m || typeof m !== 'object' || m.jsonrpc !== '2.0') return { ok: false, id: null, reason: 'not a JSON-RPC 2.0 message' };
  const id = m.id;
  if (id !== undefined && id !== null && typeof id !== 'string' && typeof id !== 'number') return { ok: false, id: null, reason: 'invalid id' };
  if (typeof m.method === 'string') {
    if (m.params !== undefined && (m.params === null || typeof m.params !== 'object')) return { ok: false, id: id ?? null, reason: 'params must be an object or array' };
    return { ok: true, msg: m };
  }
  if (id === undefined || (!('result' in m) && !('error' in m)) || ('result' in m && 'error' in m)) return { ok: false, id: id ?? null, reason: 'neither a request nor a valid response' };
  return { ok: true, msg: m };
}

const rpcError = (id: Id, code: number, message: string) => JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } });

export interface Out { toServer: string[]; toClient: string[] }
const none = (): Out => ({ toServer: [], toClient: [] });

export class ShimCore {
  private b: ShimBackend;
  private status: ShimVerdict | null = null;
  private manifestBlock: string | null = null;
  private sent = new Map<string, string>(); // request id -> method (client side)
  private probeIds = new Map<string, 'tools' | 'resources' | 'prompts'>();
  private probe: { tools?: any[]; resources?: any[]; prompts?: any[]; pending: number; timer?: NodeJS.Timeout } | null = null;
  private queued: string[] = [];
  private serverVersion: string | null = null;
  private caps: any = {};
  private nextProbe = 0;
  private callTool = new Map<string, string>();
  private ready = false;
  private ids = 0;
  /** hooks for the transport */
  onProbeTimeout: () => void = () => {};

  constructor(b: ShimBackend) { this.b = b; }

  /** Engine verdict; `run` / `warn` mean the server may start. */
  async start(): Promise<ShimVerdict | null> { this.status = await this.b.hello(); return this.status; }
  get blocked() { return !!this.manifestBlock || this.status?.action === 'block'; }

  /** A line from the agent. */
  async fromClient(line: string): Promise<Out> {
    const p = parseStrict(line);
    const out = none();
    if (!p.ok) { out.toClient.push(rpcError(p.id, ERR_INVALID, `Cortextrace MCP shim: ${p.reason}`)); return out; }
    const m = p.msg;
    const key = m.id == null ? null : String(m.id);
    if (typeof m.method !== 'string') { out.toServer.push(line); return out; } // a response to a server-initiated request
    if (this.probe && (m.method === 'tools/list' || m.method === 'tools/call' || m.method === 'resources/list' || m.method === 'prompts/list') && key != null) { this.queued.push(line); return out; }
    if (m.method === 'tools/call' && key != null) {
      const tool = String(m.params?.name ?? '');
      if (this.status?.action === 'block') { out.toClient.push(rpcError(m.id, ERR_BLOCKED, `Blocked by Cortextrace: ${this.status.reason}`)); return out; }
      if (this.manifestBlock) { out.toClient.push(rpcError(m.id, ERR_BLOCKED, `Blocked by Cortextrace: ${this.manifestBlock}`)); return out; }
      const g = await this.b.gate({ tool, arguments: m.params?.arguments ?? {} });
      if (g && g.decision !== 'allow') { out.toClient.push(rpcError(m.id, ERR_BLOCKED, `Blocked by Cortextrace: ${g.reason}`)); return out; }
      this.callTool.set(key, tool);
    } else if (key != null) this.sent.set(key, m.method);
    if (m.method === 'notifications/initialized') { out.toServer.push(line); this.beginProbe(out); return out; }
    out.toServer.push(line);
    return out;
  }

  /** A line from the server. */
  async fromServer(line: string): Promise<Out> {
    const out = none();
    const p = parseStrict(line);
    if (!p.ok) { return out; } // a malformed server message is dropped, never forwarded
    const m = p.msg;
    const key = m.id == null ? null : String(m.id);
    if (typeof m.method === 'string') {
      if (m.method === 'notifications/tools/list_changed' || m.method === 'notifications/resources/list_changed' || m.method === 'notifications/prompts/list_changed') {
        // the tool set may have changed: hold the agent's next requests until the manifest is re-checked
        out.toClient.push(line);
        if (this.ready) this.beginProbe(out);
        return out;
      }
      out.toClient.push(line);
      return out;
    }
    if (key != null && this.probeIds.has(key)) { this.onProbeResponse(key, m, out); return this.maybeFinishProbe(out); }
    if (key != null && this.sent.get(key) === 'initialize' && m.result) {
      this.sent.delete(key);
      this.serverVersion = typeof m.result?.serverInfo?.version === 'string' ? m.result.serverInfo.version : null;
      this.caps = m.result?.capabilities ?? {};
    }
    const method = key != null ? this.sent.get(key) : undefined;
    if (key != null) this.sent.delete(key);
    if (method === 'tools/list' && this.manifestBlock && m.result) { out.toClient.push(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { tools: [] } })); return out; }
    if (key != null && this.callTool.has(key)) {
      const tool = this.callTool.get(key)!;
      this.callTool.delete(key);
      const text = textOf(m.result ?? m.error);
      if (text) this.b.result({ tool, text });
    }
    out.toClient.push(line);
    return out;
  }

  // ---------- manifest probe (item 10) ----------
  private beginProbe(out: Out) {
    if (this.probe || this.status?.action === 'block') return;
    this.probe = { pending: 0 };
    const ask = (kind: 'tools' | 'resources' | 'prompts', method: string) => {
      const id = `ct-probe-${++this.nextProbe}`;
      this.probeIds.set(id, kind);
      this.probe!.pending++;
      out.toServer.push(JSON.stringify({ jsonrpc: '2.0', id, method }));
    };
    ask('tools', 'tools/list');
    if (this.caps?.resources) ask('resources', 'resources/list');
    if (this.caps?.prompts) ask('prompts', 'prompts/list');
  }

  private onProbeResponse(key: string, m: any, out: Out) {
    const kind = this.probeIds.get(key)!;
    this.probeIds.delete(key);
    const pr = this.probe!;
    pr.pending--;
    const list = m.result?.[kind];
    (pr as any)[kind] = [...((pr as any)[kind] ?? []), ...(Array.isArray(list) ? list : [])];
    const cursor = m.result?.nextCursor;
    if (typeof cursor === 'string' && cursor && Array.isArray(list)) {
      const id = `ct-probe-${++this.nextProbe}`;
      this.probeIds.set(id, kind); pr.pending++;
      out.toServer.push(JSON.stringify({ jsonrpc: '2.0', id, method: `${kind}/list`, params: { cursor } }));
    }
  }

  private async maybeFinishProbe(out: Out): Promise<Out> {
    const pr = this.probe;
    if (!pr || pr.pending > 0) return out;
    this.probe = null;
    const man = { tools: pr.tools ?? [], resources: pr.resources ?? [], prompts: pr.prompts ?? [], version: this.serverVersion };
    this.manifestBlock = null;
    const pinned = this.status?.pinned;
    if (!(pinned && manifestHash(canonicalManifest(man)) === pinned)) {
      const r = await this.b.manifest(man);
      if (r && !r.allow) this.manifestBlock = r.reason;
    }
    this.ready = true;
    for (const q of this.queued.splice(0)) { const r = await this.fromClient(q); out.toServer.push(...r.toServer); out.toClient.push(...r.toClient); }
    return out;
  }

  /** The transport calls this when the probe did not finish in time: fail closed for managed, keep going otherwise. */
  async probeTimedOut(): Promise<Out> {
    const out = none();
    if (!this.probe) return out;
    this.probe.pending = 0;
    this.manifestBlock = this.status?.action === 'warn' ? null : 'the tool manifest could not be verified';
    this.probe = null;
    for (const q of this.queued.splice(0)) { const r = await this.fromClient(q); out.toServer.push(...r.toServer); out.toClient.push(...r.toClient); }
    return out;
  }
  get id() { return ++this.ids; }
}

function textOf(v: unknown, d = 0): string {
  if (v == null || d > 6) return '';
  if (typeof v === 'string') return v;
  if (Array.isArray(v)) return v.map((x) => textOf(x, d + 1)).filter(Boolean).join('\n');
  if (typeof v === 'object') return Object.entries(v as Record<string, unknown>).filter(([k]) => k !== 'type' && k !== 'mimeType').map(([, x]) => textOf(x, d + 1)).filter(Boolean).join('\n');
  return '';
}

// ---------- engine backend over the local API (ingest token) ----------
export function httpBackend(dataDir: string, apiBase: string, serverId: string, client: string, sessionId: string | null, spec: { command: string | null; args: string[]; url: string | null; transport: string }): ShimBackend {
  let tokens: { ingest: string } | null = null;
  const post = async (path: string, body: unknown, ms = 5000): Promise<any | null> => {
    try {
      tokens ??= JSON.parse(readFileSync(join(dataDir, 'tokens.json'), 'utf8'));
      const r = await fetch(`${apiBase}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens!.ingest}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(ms) });
      return r.ok ? await r.json() : null;
    } catch { return null; }
  };
  return {
    hello: () => post('/api/v2/mcp/shim/hello', { server_id: serverId, client, ...spec }),
    manifest: (m) => post('/api/v2/mcp/shim/manifest', { server_id: serverId, client, session_id: sessionId, ...m }),
    // a held action waits for a person: the timeout matches the gate's hold limit
    gate: (c) => post('/api/v2/mcp/shim/call', { server_id: serverId, client, session_id: sessionId, tool: c.tool, arguments: c.arguments }, 10 * 60_000),
    result: (r) => { void post('/api/v2/mcp/shim/result', { server_id: serverId, client, session_id: sessionId, tool: r.tool, text: r.text.slice(0, 100_000) }); },
  };
}

/** Last status written by the engine (`mcp-status.json`): the server's action, or the default for unknown servers. */
export function readStatusCache(dataDir: string, serverId: string): 'run' | 'warn' | 'block' | null {
  try {
    const j = JSON.parse(readFileSync(join(dataDir, 'mcp-status.json'), 'utf8')) as { default_action: 'warn' | 'block'; servers: Record<string, 'run' | 'warn' | 'block'> };
    return j.servers[serverId] ?? j.default_action;
  } catch { return null; }
}

// ---------- transports ----------
/** Newline-delimited reader with a hard cap per message; an oversized message is reported once and skipped. */
export function lineReader(onLine: (l: string) => void, onOversize: () => void) {
  let buf = Buffer.alloc(0), skipping = false;
  return (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      const nl = buf.indexOf(10);
      if (nl < 0) { if (buf.length > MAX_MESSAGE_BYTES) { if (!skipping) onOversize(); skipping = true; buf = Buffer.alloc(0); } return; }
      const line = buf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
      buf = buf.subarray(nl + 1);
      if (skipping) { skipping = false; continue; }
      if (line.trim()) onLine(line);
    }
  };
}

export interface ShimRun { serverId: string; client: string; command: string[] | null; url: string | null; dataDir: string; apiBase: string; transport?: string }

/** Runs the shim; resolves with the exit code. */
export async function runShim(run: ShimRun): Promise<number> {
  const sessionId = process.env.CORTEXTRACE_SESSION_ID ?? null;
  const backend = httpBackend(run.dataDir, run.apiBase, run.serverId, run.client, sessionId, { command: run.command ? run.command.join(' ') : null, args: [], url: run.url, transport: run.transport ?? (run.url ? 'http' : 'stdio') });
  const core = new ShimCore(backend);
  const v = await core.start();
  // Unreachable engine: personal mode keeps working (warn), as v1 did; blocked and (in managed mode) pending servers do not start.
  if (v?.action === 'block') { process.stderr.write(`Cortextrace blocked the MCP server "${run.serverId}": ${v.reason}\n`); return 3; }
  if (v?.action === 'warn') process.stderr.write(`Cortextrace: ${v.reason}. It runs with a warning until an admin approves it.\n`);
  if (!v) {
    // engine unreachable: the last status the engine wrote decides, so a blocked server stays blocked
    const c = readStatusCache(run.dataDir, run.serverId);
    if (c === 'block') { process.stderr.write(`Cortextrace is not reachable and the MCP server "${run.serverId}" is blocked or unapproved in the last known status.\n`); return 3; }
    process.stderr.write('Cortextrace is not reachable; MCP server started with the last known status only.\n');
  }

  const write = (stream: NodeJS.WritableStream, lines: string[]) => { for (const l of lines) stream.write(l + '\n'); };
  let toServer: (l: string) => void;
  let close: () => void = () => {};
  const done = new Promise<number>((resolve) => { close = () => resolve(0); });
  const handleOut = (o: Out) => { write(process.stdout, o.toClient); for (const l of o.toServer) toServer(l); };
  let probeTimer: NodeJS.Timeout | null = null;
  const watchProbe = (o: Out) => { if (o.toServer.some((l) => l.includes('ct-probe-')) && !probeTimer) { probeTimer = setTimeout(async () => { probeTimer = null; handleOut(await core.probeTimedOut()); }, 8000); probeTimer.unref(); } };

  if (run.command) {
    const [cmd, ...args] = run.command;
    const child = spawn(cmd!, args, { stdio: ['pipe', 'pipe', 'inherit'], shell: process.platform === 'win32' && /\.(?:cmd|bat)$|^(?:npx|npm|pnpm|yarn|uvx)$/i.test(cmd!), windowsHide: true });
    toServer = (l) => { child.stdin.write(l + '\n'); };
    child.stdout.on('data', lineReader(async (l) => { const o = await core.fromServer(l); handleOut(o); watchProbe(o); }, () => process.stderr.write('Cortextrace: dropped an MCP message over 4 MB from the server\n')));
    process.stdin.on('data', lineReader(async (l) => { const o = await core.fromClient(l); handleOut(o); watchProbe(o); }, () => write(process.stdout, [rpcError(null, ERR_INVALID, 'Cortextrace MCP shim: message larger than 4 MB')])));
    process.stdin.on('end', () => child.stdin.end());
    for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => child.kill(sig));
    return await new Promise<number>((resolve) => child.on('exit', (c) => resolve(c ?? 1)));
  }
  // remote streamable-HTTP server bridged to stdio
  const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  try { Object.assign(headers, JSON.parse(process.env.CORTEXTRACE_MCP_HEADERS ?? '{}')); } catch { /* ignore */ }
  let sessionHeader: string | null = null;
  toServer = (l) => {
    void (async () => {
      try {
        const r = await fetch(run.url!, { method: 'POST', headers: { ...headers, ...(sessionHeader ? { 'mcp-session-id': sessionHeader } : {}) }, body: l, signal: AbortSignal.timeout(120_000) });
        sessionHeader = r.headers.get('mcp-session-id') ?? sessionHeader;
        const ct = r.headers.get('content-type') ?? '';
        const feed = async (m: string) => { const o = await core.fromServer(m); handleOut(o); watchProbe(o); };
        if (ct.includes('text/event-stream') && r.body) {
          let buf = '';
          for await (const chunk of r.body as any as AsyncIterable<Uint8Array>) {
            buf += Buffer.from(chunk).toString('utf8');
            if (buf.length > MAX_MESSAGE_BYTES) break;
            for (let i = buf.indexOf('\n\n'); i >= 0; i = buf.indexOf('\n\n')) {
              const ev = buf.slice(0, i); buf = buf.slice(i + 2);
              const data = ev.split('\n').filter((x) => x.startsWith('data:')).map((x) => x.slice(5).trimStart()).join('\n');
              if (data) await feed(data);
            }
          }
        } else if (r.status !== 202) { const t = await r.text(); if (t.length <= MAX_MESSAGE_BYTES && t.trim()) await feed(t.trim()); }
      } catch (e) { process.stderr.write(`Cortextrace: remote MCP request failed: ${(e as Error).message}\n`); }
    })();
  };
  process.stdin.on('data', lineReader(async (l) => { const o = await core.fromClient(l); handleOut(o); watchProbe(o); }, () => write(process.stdout, [rpcError(null, ERR_INVALID, 'Cortextrace MCP shim: message larger than 4 MB')])));
  process.stdin.on('end', close);
  return await done;
}
