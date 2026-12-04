// Shared stand-ins for red-team scenarios: throwaway engines and runtimes, a raw HTTP client and a proxy client.
// Everything binds to 127.0.0.1 and lives in temp directories.
import { request } from 'node:http';
import { connect } from 'node:net';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startRuntime, type Runtime } from '../../src/runtime.ts';
import type { Engine } from '../../src/core/engine.ts';
import type { ChangeContext } from '../../src/core/config.ts';
export { withEngine, claudePre, tempDir } from '../helpers.ts';

export const admin = (reason?: string): ChangeContext => ({ actor: { type: 'user', id: 'redteam-owner', role: 'admin', via: 'test' }, reason: reason ?? null });
export const member = (reason?: string): ChangeContext => ({ actor: { type: 'user', id: 'redteam-member', role: 'member', via: 'test' }, reason: reason ?? null });

/** Fake secrets: valid-looking formats, never real credentials. */
export const FAKE = {
  aws: 'AKIAIOSFODNN7EXAMPLE',
  github: `ghp_${'R3dT3amF4keT0ken'.repeat(3)}`,
  key: '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAredteamfake\n-----END OPENSSH PRIVATE KEY-----',
  password: 'hunter2-redteam-fake',
};

export interface Rt { rt: Runtime; e: Engine; port: number; egressPort: number; dir: string }

/** Boots a full runtime (API, socket, egress proxy) on random loopback ports in a temp data dir. */
export async function withRuntime<T>(fn: (r: Rt) => Promise<T>, opts: { headless?: boolean; config?: Record<string, unknown>; dir?: string } = {}): Promise<T> {
  const dir = opts.dir ?? mkdtempSync(join(tmpdir(), 'ct-rt-'));
  const home = mkdtempSync(join(tmpdir(), 'ct-rt-home-'));
  let rt: Runtime | null = null;
  let port = 0, egressPort = 0;
  try {
    // Ports are random; another worktree may hold one, so a boot that could not listen is retried on new ports.
    for (let attempt = 0; attempt < 5 && !rt; attempt++) {
      port = 20000 + Math.floor(Math.random() * 30000);
      egressPort = port + 1;
      mkdirSync(dir, { recursive: true });
      const extra = (opts.config ?? {}) as Record<string, Record<string, unknown>>;
      writeFileSync(join(dir, 'config.json'), JSON.stringify({ ...extra, api: { ...extra.api, port }, egress: { ...extra.egress, port: egressPort }, monitoring: { otlp: { enabled: false } } }));
      const r = await startRuntime({ dataDir: dir, collectors: false, home, headless: !!opts.headless });
      if (r.errors.some((x) => /unavailable/.test(x))) { await r.stop(); continue; }
      rt = r;
    }
    if (!rt) throw new Error('could not boot a runtime on free ports');
    return await fn({ rt, e: rt.engine, port, egressPort, dir });
  } finally {
    await rt?.stop();
    if (!opts.dir) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

export interface HttpRes { status: number; body: any; text: string }
/** Raw HTTP to the local API. `body` is sent as given (Buffer/string) or JSON-encoded. */
export function http(target: { port?: number; socket?: string }, path: string, o: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<HttpRes> {
  return new Promise((resolve) => {
    const data = o.body === undefined ? undefined : Buffer.isBuffer(o.body) ? o.body : Buffer.from(typeof o.body === 'string' ? o.body : JSON.stringify(o.body));
    const req = request({
      ...(target.socket ? { socketPath: target.socket } : { host: '127.0.0.1', port: target.port }), path, method: o.method ?? (data ? 'POST' : 'GET'),
      headers: { ...(o.token ? { authorization: `Bearer ${o.token}` } : {}), ...(data ? { 'content-type': 'application/json' } : {}), ...o.headers },
    }, (res) => {
      let s = '';
      res.on('data', (c) => (s += c));
      res.on('end', () => { let b: any = null; try { b = s ? JSON.parse(s) : null; } catch { b = s; } resolve({ status: res.statusCode!, body: b, text: s }); });
    });
    // the server may reset the socket once a size cap is hit
    req.on('error', (e) => resolve({ status: 0, body: null, text: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

/** Sends one CONNECT through the egress proxy and returns its status line. */
export function proxyConnect(proxyPort: number, target: string, token: string | null): Promise<string> {
  return new Promise((resolve) => {
    const c = connect(proxyPort, '127.0.0.1', () => {
      const auth = token ? `Proxy-Authorization: Basic ${Buffer.from(`agent:${token}`).toString('base64')}\r\n` : '';
      c.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`);
    });
    let d = '';
    c.on('data', (b) => { d += b; if (d.includes('\r\n')) { resolve(d.split('\r\n')[0]!); c.destroy(); } });
    c.on('error', (e) => resolve(`error ${e.message}`));
    c.on('close', () => resolve(d.split('\r\n')[0] || 'closed'));
  });
}

/** A proxy listening on an ephemeral loopback port, with its own port registered as a CorteXtrace port. */
export async function listenProxy(e: Engine): Promise<number> {
  await new Promise<void>((r) => e.proxy.server.listen(0, '127.0.0.1', () => r()));
  const port = (e.proxy.server.address() as { port: number }).port;
  e.config.update({ egress: { port } });
  return port;
}
export const closeProxy = (e: Engine) => new Promise<void>((r) => { e.proxy.server.closeAllConnections(); e.proxy.server.close(() => r()); });

export const enforce = (e: Engine) => e.config.update({ gate: { mode: 'enforce' } }, admin('red-team precondition'));
