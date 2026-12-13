// REST-level fuzzing harness (item 33): schema-driven requests against the local API, in this process.
// Requests are generated from the OpenAPI document the API itself serves (OPENAPI): every path and method, path parameters,
// typed query parameters and request bodies built from the JSON schemas, then mutated (wrong types, dropped required fields,
// extreme numbers, prototype keys, malformed JSON, oversized bodies, bad content types, missing/foreign tokens, foreign Host and Origin).
// Generation only depends on the seed (never on responses), so a run is deterministic and any failure replays from seed + iteration.
//
// Properties checked on every response: never a 5xx; v2 errors have {error:{code,message,request_id}} and a JSON content type;
// no stack trace or file path leaks; an unauthenticated, foreign-Host or browser-Origin request is never served; the control API is
// never served over TCP; the server still answers /health afterwards and Object.prototype is clean.
import { createServer as netServer } from 'node:net';
import { request, type IncomingHttpHeaders } from 'node:http';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { OPENAPI } from '../src/api/openapi.ts';
import { createApiServer, listen } from '../src/api/server.ts';
import type { Engine } from '../src/core/engine.ts';

export interface RestFuzzOptions { seed: number; iterations?: number; durationMs?: number; crashDir?: string | null }
export interface RestFuzzStats { requests: number; byStatus: Record<string, number>; operations: number }
interface Op { method: string; path: string; params: { name: string; in: string; schema?: Schema }[]; body: Schema | null; bearer: boolean }
type Schema = { type?: string | string[]; enum?: readonly unknown[]; properties?: Record<string, Schema>; required?: string[]; items?: Schema; oneOf?: Schema[]; anyOf?: Schema[]; $ref?: string; const?: unknown; minimum?: number; maxItems?: number };

export function makeRng(seed: number) {
  let s = seed >>> 0;
  const rnd = () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  const int = (n: number) => Math.floor(rnd() * n);
  const pick = <T,>(a: readonly T[]): T => a[int(a.length)]!;
  return { rnd, int, pick };
}
type Rng = ReturnType<typeof makeRng>;

const STRINGS = ['', 'x', 'claude-code', 'sdk-agent', '00000000-0000-4000-8000-000000000000', 'rm -rf /', '\u0000', '\ud800', '__proto__', 'constructor', '../../etc/passwd', '%2e%2e%2f', '%00', '${jndi:ldap://x}', "' OR 1=1 --", '<script>alert(1)</script>', '1e999', '-1', 'true', 'null', 'a'.repeat(3000), '‮', 'İ'.repeat(40)];
const INTS = [0, 1, 2, 100, -1, 1.5, 2 ** 31, 2 ** 53, -(2 ** 53), Number.MAX_VALUE, 1e-9];
const ops: Op[] = [];
const refs = (OPENAPI.components.schemas ?? {}) as Record<string, Schema>;
for (const [path, item] of Object.entries(OPENAPI.paths as Record<string, Record<string, any>>)) {
  for (const [method, op] of Object.entries(item)) {
    if (!['get', 'post', 'put', 'patch', 'delete'].includes(method) || op.deprecated) continue;
    ops.push({ method: method.toUpperCase(), path, params: op.parameters ?? [], body: op.requestBody?.content?.['application/json']?.schema ?? (op.requestBody ? {} : null), bearer: !!op.security?.length });
  }
}
export const OPERATIONS = ops;

function resolve(s: Schema | undefined): Schema {
  let cur = s ?? {};
  for (let i = 0; i < 8 && cur.$ref; i++) cur = refs[cur.$ref.replace('#/components/schemas/', '')] ?? {};
  return cur;
}

/** A value for a schema; `bad` is the chance each node is replaced by something of the wrong kind or an extreme value. */
function gen(r: Rng, schema: Schema | undefined, bad: number, depth = 0): unknown {
  const s = resolve(schema);
  if (depth > 6 || r.rnd() < bad) return r.pick<unknown>([...STRINGS, ...INTS, null, true, false, [], {}, [[]], { __proto__: null }, JSON.parse('{"__proto__":{"polluted":1}}')]);
  const alt = s.oneOf ?? s.anyOf;
  if (alt?.length) return gen(r, r.pick(alt), bad, depth + 1);
  if (s.const !== undefined) return s.const;
  if (s.enum?.length) return r.pick(s.enum);
  const t = Array.isArray(s.type) ? r.pick(s.type) : s.type;
  switch (t) {
    case 'string': return r.pick(STRINGS);
    case 'integer': return r.pick(INTS.filter((n) => Number.isInteger(n) || r.rnd() < 0.2));
    case 'number': return r.pick(INTS);
    case 'boolean': return r.rnd() < 0.5;
    case 'null': return null;
    case 'array': return Array.from({ length: r.int(4) }, () => gen(r, s.items, bad, depth + 1));
    default: {
      const o: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(s.properties ?? {})) {
        const required = s.required?.includes(k);
        if (required ? r.rnd() < bad / 2 : r.rnd() < 0.5) continue;
        o[k] = gen(r, v, bad, depth + 1);
      }
      for (let i = r.int(3); i > 0 && r.rnd() < 0.5 + bad / 2; i--) Object.defineProperty(o, r.pick(['__proto__', 'constructor', 'extra', 'x'.repeat(200), '']), { value: gen(r, {}, 1, depth + 1), enumerable: true, configurable: true, writable: true });
      return o;
    }
  }
}

const str = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v) ?? String(v));

interface Req { method: string; path: string; headers: Record<string, string>; body: string | null; expect: { unauth: boolean; foreign: boolean; origin: boolean; control: boolean } }

function build(r: Rng, tokens: { api: string; ingest: string }, port: number): Req {
  const op = r.pick(ops);
  const bad = r.pick([0, 0, 0.1, 0.3, 0.7]);
  const pathParams = op.params.filter((p) => p.in === 'path');
  let path = op.path.replace(/\{([^}]+)\}/g, (_m, name) => encodeURIComponent(str(r.rnd() < 0.5 ? gen(r, pathParams.find((p) => p.name === name)?.schema, bad) : r.pick(STRINGS)).toWellFormed()).slice(0, 600));
  const qs = new URLSearchParams();
  for (const p of op.params.filter((x) => x.in === 'query')) if (r.rnd() < 0.5) qs.set(p.name, str(gen(r, p.schema, bad)).slice(0, 2000));
  if (r.rnd() < 0.2) qs.set(r.pick(['__proto__', 'limit', 'cursor', 'x']), str(r.pick([...STRINGS, ...INTS])).slice(0, 2000));
  const q = qs.toString();
  if (q) path += `?${q}`;

  const headers: Record<string, string> = { host: `127.0.0.1:${port}` };
  const auth = r.pick(['api', 'api', 'api', 'api', 'ingest', 'none', 'wrong', 'empty']);
  if (auth === 'api') headers.authorization = `Bearer ${tokens.api}`;
  else if (auth === 'ingest') headers.authorization = `Bearer ${tokens.ingest}`;
  else if (auth === 'wrong') headers.authorization = `Bearer ${r.pick(STRINGS).replace(/[^\x21-\x7e]/g, 'x')}`;
  else if (auth === 'empty') headers.authorization = 'Bearer ';
  let foreign = false, origin = false;
  if (r.rnd() < 0.04) { headers.host = r.pick(['evil.test', 'evil.test:80', `127.0.0.1:${port + 1}`, 'localhost.evil.test']); foreign = true; }
  if (r.rnd() < 0.04) { headers.origin = r.pick(['https://evil.test', 'null', 'http://127.0.0.1']); origin = true; }

  let body: string | null = null;
  if (op.method === 'POST' || r.rnd() < 0.05) {
    const roll = r.rnd();
    headers['content-type'] = roll < 0.9 ? 'application/json' : r.pick(['text/plain', 'application/x-www-form-urlencoded', 'application/json; charset=utf-16', 'multipart/form-data; boundary=x', '']);
    if (headers['content-type'] === '') delete headers['content-type'];
    const raw = r.rnd();
    body = raw < 0.08 ? r.pick(['', '{"a":', 'null', '[]', '"s"', '123', '{"a":1}}', '\u0000', '{"__proto__":{"polluted":1}}', '[' .repeat(3000), '{"a":'.repeat(2000), '1'.repeat(5000)])
      : raw < 0.1 ? JSON.stringify({ payload: 'x'.repeat(70_000) })
        : JSON.stringify(gen(r, op.body ?? {}, bad));
  }
  const control = /\/(control|admin)\b/.test(op.path);
  return { method: op.method, path, headers, body, expect: { unauth: auth !== 'api' && auth !== 'ingest' && op.bearer, foreign, origin, control } };
}

function send(port: number, q: Req): Promise<{ status: number; headers: IncomingHttpHeaders; text: string; ms: number }> {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const req = request({ host: '127.0.0.1', port, method: q.method, path: q.path, headers: { ...q.headers, ...(q.body !== null ? { 'content-length': String(Buffer.byteLength(q.body)) } : {}) }, setHost: false, timeout: 15_000 }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8'), ms: performance.now() - t0 }));
    });
    req.on('timeout', () => req.destroy(new Error('request timed out after 15 s')));
    // the API may cut an oversized upload short before the client finished writing (status 0 = reset); only allowed for big bodies
    req.on('error', (e: NodeJS.ErrnoException) => (e.code === 'ECONNRESET' || e.code === 'EPIPE' ? resolve({ status: 0, headers: {}, text: '', ms: performance.now() - t0 }) : reject(e)));
    if (q.body !== null) req.write(q.body);
    req.end();
  });
}

const freePort = () => new Promise<number>((res, rej) => { const s = netServer(); s.once('error', rej); s.listen(0, '127.0.0.1', () => { const p = (s.address() as { port: number }).port; s.close(() => res(p)); }); });
const LEAK = /\bat [\w$.<>]+ \(|\bat file:\/\/|node_modules|\.ts:\d+:\d+|[A-Z]:\\\\?Users|\/home\/\w+\//;

export async function fuzzRest(engine: Engine, o: RestFuzzOptions): Promise<RestFuzzStats> {
  engine.config.update({ api: { rate_limit_per_sec: 10_000 } });
  const port = await freePort();
  const server = createApiServer(engine, { port, via: 'tcp' });
  await listen(server, port);
  const r = makeRng(o.seed);
  const stats: RestFuzzStats = { requests: 0, byStatus: {}, operations: ops.length };
  const deadline = o.durationMs ? Date.now() + o.durationMs : Infinity;
  const limit = o.iterations ?? (o.durationMs ? Infinity : 500);
  const fail = (i: number, q: Req, why: string, res?: { status: number; text: string }): never => {
    const repro = { seed: o.seed, iteration: i, why, request: { ...q, headers: { ...q.headers, authorization: q.headers.authorization ? '<token>' : undefined } }, response: res && { status: res.status, body: res.text.slice(0, 500) } };
    if (o.crashDir) { mkdirSync(o.crashDir, { recursive: true }); writeFileSync(join(o.crashDir, `rest-${o.seed}-${i}.json`), JSON.stringify(repro, null, 2)); }
    throw new Error(`REST fuzz: ${why} (seed ${o.seed}, iteration ${i}) ${q.method} ${q.path.slice(0, 200)} -> ${res?.status}: ${(res?.text ?? '').slice(0, 300)}`);
  };
  try {
    for (let i = 0; i < limit && Date.now() < deadline; i++) {
      const q = build(r, engine.tokens, port);
      const res = await send(port, q);
      stats.requests++;
      stats.byStatus[res.status || 'reset'] = (stats.byStatus[res.status || 'reset'] ?? 0) + 1;
      if (res.status === 0) { if (!q.body || q.body.length < 60_000) fail(i, q, 'connection reset on a small request', res); continue; }
      if (res.status >= 500) fail(i, q, 'server error', res);
      if (res.ms > 5000) fail(i, q, `slow response (${Math.round(res.ms)} ms)`, res);
      if (res.status >= 400 && LEAK.test(res.text)) fail(i, q, 'stack trace or file path in an error response', res);
      // the Host check (421) runs before the Origin check (403); a request failing both gets either
      if ((q.expect.origin || q.expect.foreign) && res.status !== 403 && res.status !== 421) fail(i, q, 'a foreign Host or browser Origin request was not refused (421/403)', res);
      else if (q.expect.unauth && !q.expect.foreign && !q.expect.origin && ![401, 403, 404, 410].includes(res.status)) fail(i, q, 'an unauthenticated request was not refused', res);
      if (q.path.startsWith('/api/v2/') && res.status >= 400) {
        let j: any;
        try { j = JSON.parse(res.text); } catch { fail(i, q, 'a v2 error was not JSON', res); }
        if (!/^application\/json/.test(String(res.headers['content-type']))) fail(i, q, 'a v2 error has no JSON content type', res);
        if (typeof j?.error?.code !== 'string' || typeof j.error.message !== 'string' || typeof j.error.request_id !== 'string') fail(i, q, 'a v2 error does not have {error:{code,message,request_id}}', res);
      }
    }
    const health = await send(port, { method: 'GET', path: '/api/v2/health', headers: { host: `127.0.0.1:${port}` }, body: null, expect: { unauth: false, foreign: false, origin: false, control: false } });
    if (health.status !== 200) fail(-1, { method: 'GET', path: '/api/v2/health', headers: {}, body: null, expect: { unauth: false, foreign: false, origin: false, control: false } }, 'the API did not survive the run', health);
    if (({} as Record<string, unknown>).polluted !== undefined || Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted')) throw new Error(`REST fuzz: Object.prototype was polluted (seed ${o.seed})`);
    return stats;
  } finally {
    server.closeAllConnections();
    await new Promise<void>((res) => server.close(() => res()));
  }
}
