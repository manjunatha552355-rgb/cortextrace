// Fake vendor HTTP servers for WS-E contract tests. Connectors only accept https:// URLs; the test fetch rewrites the
// origin to a local plain-HTTP server and keeps the original host in `x-original-host`, so the documented request and
// response shapes are exercised end to end without TLS certificates or real tenants.
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Fetch } from '../src/integrations/net.ts';

export interface Seen { method: string; host: string; path: string; headers: Record<string, string | string[] | undefined>; body: string }
export type Route = (req: Seen) => { status?: number; json?: unknown; text?: string; headers?: Record<string, string> } | undefined;

export async function fakeVendor(route: Route) {
  const seen: Seen[] = [];
  const server: Server = createServer((req: IncomingMessage, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const s: Seen = { method: req.method ?? 'GET', host: String(req.headers['x-original-host'] ?? ''), path: req.url ?? '/', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') };
      seen.push(s);
      const r = route(s) ?? { status: 404, json: { error: 'no fake route' } };
      res.writeHead(r.status ?? 200, { 'content-type': r.text !== undefined ? 'text/plain' : 'application/json', ...r.headers });
      res.end(r.text ?? (r.json === undefined ? '' : JSON.stringify(r.json)));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as { port: number }).port;
  const fetch: Fetch = (url, init = {}) => {
    const u = new URL(url);
    if (u.protocol !== 'https:') throw new Error(`test fetch: connector used ${u.protocol}`);
    const headers = new Headers(init.headers);
    headers.set('x-original-host', u.host);
    return globalThis.fetch(`http://127.0.0.1:${port}${u.pathname}${u.search}`, { ...init, headers });
  };
  return { seen, fetch, port, close: () => new Promise<void>((r) => { server.close(() => r()); server.closeAllConnections(); }) };
}

export const TLS_KEY = readFileSync(join(import.meta.dirname, 'fixtures', 'tls', 'test-only-localhost.key'), 'utf8');
export const TLS_CERT = readFileSync(join(import.meta.dirname, 'fixtures', 'tls', 'test-only-localhost.crt'), 'utf8');

/** In-memory credential resolver for tests. */
export const creds = (m: Record<string, string>) => async (ref: string) => {
  const v = m[ref];
  if (v === undefined) throw new Error(`no test credential ${ref}`);
  return v;
};
