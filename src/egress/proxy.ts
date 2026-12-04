import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse, type OutgoingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { connect, isIP, type Socket } from 'node:net';
import { TLSSocket } from 'node:tls';
import { lookup } from 'node:dns/promises';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';
import { splitTarget, canonicalHost, isLoopbackAddress } from './egress.ts';
import type { OutboundHit, SessionRedactor } from './outbound.ts';

export interface ProxySession { session_id: string; agent_type: string; token: string; created_at: number; intercept: boolean; /** pid of the `cortextrace run` wrapper: the root of the session's process tree (broker caller check) */ root_pid: number | null }
export interface ProxyVerdict { allowed: boolean; reason: string }

export interface ProxyDeps {
  /** decides one destination for a session (allowlist + gate policies) */
  decide: (s: ProxySession, host: string, port: number, url: string | null) => Promise<ProxyVerdict>;
  onBlocked: (s: ProxySession, host: string, port: number, reason: string) => void;
  onResolved: (host: string, ips: string[]) => void;
  /** our own listeners (API, OTLP, proxy): agents may not reach them through the proxy */
  selfPorts: () => number[];
  /** item 8: redaction for this session and host; null = forward untouched */
  outbound?: (s: ProxySession, host: string) => { redactor: SessionRedactor; reversible: boolean; oversize: 'block' | 'pass' } | null;
  onRedaction?: (s: ProxySession, host: string, hits: OutboundHit[], direction: 'request' | 'response') => void;
  /** item 7: synchronous correlation verdict before anything is forwarded (method/bytes null for an opaque tunnel) */
  inspect?: (s: ProxySession, host: string, port: number, method: string | null, bytes: number | null) => { block: boolean; reason: string };
  /** item 8: leaf certificate when this session intercepts this host (cortextrace run --intercept), else null */
  intercept?: (s: ProxySession, host: string) => Promise<{ key: string; cert: string } | null>;
}

/** Bodies are decoded and redacted up to this size; beyond it `redaction.oversize` decides (item 8 edge case). */
export const MAX_BODY = 10 * 1024 * 1024;
const BINARY = /^(?:image|audio|video|font)\/|octet-stream|zip|protobuf|grpc|x-tar|pdf/i;
const DECODE: Record<string, (b: Buffer) => Buffer> = {
  gzip: (b) => gunzipSync(b, { maxOutputLength: MAX_BODY }), 'x-gzip': (b) => gunzipSync(b, { maxOutputLength: MAX_BODY }),
  deflate: (b) => inflateSync(b, { maxOutputLength: MAX_BODY }), br: (b) => brotliDecompressSync(b, { maxOutputLength: MAX_BODY }),
};
const HOP = ['proxy-authorization', 'proxy-connection', 'connection', 'keep-alive', 'transfer-encoding', 'te', 'trailer', 'upgrade'];

const forbid = (socket: Socket, status: string, body: string, extra = '') => {
  if (!socket.writable) return;
  socket.end(`HTTP/1.1 ${status}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n${extra}\r\n${body}\r\n`);
};
const refuse = (res: ServerResponse, status: number, msg: string) => {
  if (!res.headersSent) res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
  res.end(msg);
};

/**
 * Loopback egress proxy (items 15, 7, 8). Agents launched with `cortextrace run` get HTTP(S)_PROXY with a per-session
 * credential, which is how each connection is attributed to its session and agent. HTTPS is tunnelled with CONNECT and
 * decided on the requested host with no TLS interception by default (certificate-pinning agents keep working). Plain
 * HTTP requests, and HTTPS to allowlisted LLM hosts for sessions started with `--intercept`, are decoded, redacted,
 * correlated and forwarded; placeholders in responses are restored in reversible mode.
 */
export class EgressProxy {
  readonly server: Server;
  private mitm: Server;
  private ctx = new WeakMap<object, { s: ProxySession; host: string; port: number }>();
  private sessions = new Map<string, ProxySession>();
  private sockets = new Map<string, Set<Socket>>();
  private d: ProxyDeps;

  constructor(d: ProxyDeps) {
    this.d = d;
    this.server = createServer((req, res) => void this.onRequest(req, res));
    this.server.on('connect', (req, socket, head) => void this.onConnect(req, socket as Socket, head));
    this.server.on('clientError', (_e, socket) => socket.destroy());
    // Decrypted requests from intercepted tunnels are parsed by a second, never-listening HTTP server.
    this.mitm = createServer((req, res) => void this.onInner(req, res));
    this.mitm.on('clientError', (_e, socket) => socket.destroy());
  }

  openSession(sessionId: string, agentType: string, intercept = false, rootPid: number | null = null): ProxySession {
    const s: ProxySession = { session_id: sessionId, agent_type: agentType, token: randomBytes(32).toString('hex'), created_at: Date.now(), intercept, root_pid: rootPid };
    this.sessions.set(s.token, s);
    return s;
  }

  /** Revokes the session's credential and cuts its open tunnels (kill switch, session end). */
  closeSession(sessionId: string) {
    for (const [t, s] of this.sessions) if (s.session_id === sessionId) this.sessions.delete(t);
    for (const sock of this.sockets.get(sessionId) ?? []) sock.destroy();
    this.sockets.delete(sessionId);
  }

  activeSessions() { return [...this.sessions.values()].map(({ token: _t, ...s }) => s); }

  /** Constant-time check of a session credential (proxy and broker callers). */
  sessionFor(token: string): ProxySession | null {
    for (const [t, s] of this.sessions) {
      const a = Buffer.from(t), b = Buffer.from(token);
      if (a.length === b.length && timingSafeEqual(a, b)) return s;
    }
    return null;
  }

  private auth(req: IncomingMessage): ProxySession | null {
    const h = req.headers['proxy-authorization'] ?? '';
    if (!h.startsWith('Basic ')) return null;
    const decoded = Buffer.from(h.slice(6), 'base64').toString('utf8');
    return this.sessionFor(decoded.slice(decoded.indexOf(':') + 1));
  }

  /** Our own listeners, by name or by address. Checked again on the resolved address, so no spelling of loopback gets through. */
  private isSelf(host: string, port: number) {
    return (host === 'localhost' || isLoopbackAddress(host)) && this.d.selfPorts().includes(port);
  }

  private track(s: ProxySession, sock: Socket) {
    const set = this.sockets.get(s.session_id) ?? new Set();
    set.add(sock);
    this.sockets.set(s.session_id, set);
    sock.once('close', () => set.delete(sock));
  }

  private async resolve(host: string): Promise<string> {
    if (isIP(host)) return host;
    const addrs = await lookup(host, { all: true });
    this.d.onResolved(host, addrs.map((a) => a.address));
    // ponytail: first IPv4 address, else the first one; no happy-eyeballs fallback across addresses
    return (addrs.find((a) => a.family === 4) ?? addrs[0]!).address;
  }

  private async onConnect(req: IncomingMessage, socket: Socket, head: Buffer) {
    socket.on('error', () => socket.destroy());
    const s = this.auth(req);
    if (!s) return forbid(socket, '407 Proxy Authentication Required', 'Cortextrace egress proxy: missing or invalid session credential', 'Proxy-Authenticate: Basic realm="cortextrace"\r\n');
    const t = splitTarget(req.url ?? '');
    const host = canonicalHost(t.host);
    const p = t.port ?? 443;
    if (!host) return forbid(socket, '400 Bad Request', 'bad CONNECT target');
    if (this.isSelf(host, p)) return forbid(socket, '403 Forbidden', 'Cortextrace: agents may not reach Cortextrace itself through the proxy');
    const v = await this.d.decide(s, host, p, null);
    if (!v.allowed) { this.d.onBlocked(s, host, p, v.reason); return forbid(socket, '403 Forbidden', `Blocked by Cortextrace: ${v.reason}. Use "Request access" in Cortextrace.`); }
    const leaf = s.intercept && p === 443 ? await this.d.intercept?.(s, host).catch(() => null) ?? null : null;
    if (leaf) return this.interceptTunnel(s, host, p, socket, head, leaf);
    // Opaque tunnel: correlation decides on what is known before it opens (host, session, no method or size).
    const c = this.d.inspect?.(s, host, p, null, null);
    if (c?.block) { this.d.onBlocked(s, host, p, c.reason); return forbid(socket, '403 Forbidden', `Blocked by Cortextrace: ${c.reason}`); }
    let addr: string;
    try { addr = await this.resolve(host); } catch { return forbid(socket, '502 Bad Gateway', `cannot resolve ${host}`); }
    if (this.isSelf(addr, p)) return forbid(socket, '403 Forbidden', 'Cortextrace: agents may not reach Cortextrace itself through the proxy');
    this.track(s, socket);
    const up = connect(p, addr, () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) up.write(head);
      up.pipe(socket);
      socket.pipe(up);
    });
    this.track(s, up);
    up.on('error', () => { forbid(socket, '502 Bad Gateway', 'upstream connection failed'); socket.destroy(); });
    socket.on('close', () => up.destroy());
  }

  /** TLS terminated with a leaf from the local CA (allowlisted LLM hosts only); requests go through the body pipeline. */
  private interceptTunnel(s: ProxySession, host: string, port: number, socket: Socket, head: Buffer, leaf: { key: string; cert: string }) {
    this.track(s, socket);
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length) socket.unshift(head);
    const tls = new TLSSocket(socket, { isServer: true, key: leaf.key, cert: leaf.cert, ALPNProtocols: ['http/1.1'] });
    tls.on('error', () => socket.destroy());
    this.ctx.set(tls, { s, host, port });
    this.mitm.emit('connection', tls);
  }

  private onInner(req: IncomingMessage, res: ServerResponse) {
    const c = this.ctx.get(req.socket);
    if (!c) return refuse(res, 400, 'no tunnel context');
    void this.forward(c.s, req, res, { https: true, host: c.host, port: c.port, path: req.url ?? '/' });
  }

  private async onRequest(req: IncomingMessage, res: ServerResponse) {
    const s = this.auth(req);
    if (!s) { res.writeHead(407, { 'proxy-authenticate': 'Basic realm="cortextrace"', 'content-type': 'text/plain' }); return res.end('missing or invalid session credential'); }
    let url: URL;
    try { url = new URL(req.url ?? ''); } catch { res.writeHead(400); return res.end('absolute URL required'); }
    if (url.protocol !== 'http:') { res.writeHead(400); return res.end('only http:// is proxied directly; use CONNECT for https'); }
    const port = Number(url.port || 80);
    const host = canonicalHost(url.hostname.replace(/^\[|\]$/g, ''));
    if (this.isSelf(host, port)) { res.writeHead(403); return res.end('Cortextrace: agents may not reach Cortextrace itself through the proxy'); }
    const v = await this.d.decide(s, host, port, url.toString());
    if (!v.allowed) { this.d.onBlocked(s, host, port, v.reason); res.writeHead(403, { 'content-type': 'text/plain' }); return res.end(`Blocked by Cortextrace: ${v.reason}. Use "Request access" in Cortextrace.`); }
    if (req.socket) this.track(s, req.socket);
    await this.forward(s, req, res, { https: false, host, port, path: `${url.pathname}${url.search}` });
  }

  /**
   * Body pipeline: decode (gzip/deflate/br, 10 MB cap) -> redact (block mode refuses) -> correlate (block at threshold)
   * -> forward. Bodies over 10 MB: identity bodies are redacted per chunk with a carry-over buffer, compressed ones follow
   * `redaction.oversize`. Responses are re-hydrated in reversible mode (also when streamed).
   */
  private async forward(s: ProxySession, req: IncomingMessage, res: ServerResponse, t: { https: boolean; host: string; port: number; path: string }) {
    const out = this.d.outbound?.(s, t.host) ?? null;
    const enc = String(req.headers['content-encoding'] ?? 'identity').toLowerCase().trim();
    const ctype = String(req.headers['content-type'] ?? '');
    const redactable = !!out && !BINARY.test(ctype) && (enc === 'identity' || enc in DECODE);
    // 1. read up to MAX_BODY
    const chunks: Buffer[] = [];
    let size = 0;
    let overflow = false;
    const iter = req[Symbol.asyncIterator]();
    try {
      for (;;) {
        const n = await iter.next();
        if (n.done) break;
        chunks.push(n.value as Buffer);
        size += (n.value as Buffer).length;
        if (size > MAX_BODY) { overflow = true; break; }
      }
    } catch { return refuse(res, 400, 'request body aborted'); }
    let body: Buffer = Buffer.concat(chunks);
    const headers: OutgoingHttpHeaders = { ...req.headers, host: t.port === (t.https ? 443 : 80) ? t.host : `${t.host}:${t.port}` };
    for (const h of HOP) delete headers[h];
    let streamBlocked = false;
    let streaming: { redactor: ReturnType<SessionRedactor['stream']>; decoder: StringDecoder } | null = null;
    if (redactable && out) {
      if (overflow && enc !== 'identity') {
        if (out.oversize === 'block') return refuse(res, 413, 'Blocked by Cortextrace: compressed body over 10 MB cannot be checked for secrets (redaction.oversize=block)');
      } else if (overflow) {
        // stream mode: per chunk with carry-over; a block-mode hit aborts the upstream request
        streaming = { redactor: out.redactor.stream((h, blocked) => { this.d.onRedaction?.(s, t.host, h, 'request'); if (blocked) streamBlocked = true; }), decoder: new StringDecoder('utf8') };
      } else {
        try { if (enc !== 'identity') body = DECODE[enc]!(body); } catch { return refuse(res, 413, 'Blocked by Cortextrace: body could not be decoded within 10 MB'); }
        const r = out.redactor.redact(body.toString('utf8'));
        if (r.hits.length) this.d.onRedaction?.(s, t.host, r.hits, 'request');
        if (r.blocked) return refuse(res, 403, `Blocked by Cortextrace: the request contains ${[...new Set(r.hits.filter((h) => h.mode === 'block').map((h) => h.type))].join(', ')} (detector in block mode)`);
        if (r.hits.length || enc !== 'identity') { body = Buffer.from(r.text, 'utf8'); delete headers['content-encoding']; }
      }
    }
    // 2. correlation, now that method and size are known
    const c = this.d.inspect?.(s, t.host, t.port, req.method ?? null, overflow ? null : body.length);
    if (c?.block) { this.d.onBlocked(s, t.host, t.port, c.reason); return refuse(res, 403, `Blocked by Cortextrace: ${c.reason}`); }
    // 3. upstream
    let addr: string;
    try { addr = await this.resolve(t.host); } catch { return refuse(res, 502, `cannot resolve ${t.host}`); }
    if (this.isSelf(addr, t.port)) return refuse(res, 403, 'Cortextrace: agents may not reach Cortextrace itself through the proxy');
    if (streaming || (overflow && !redactable) || (overflow && out?.oversize === 'pass')) delete headers['content-length'];
    else headers['content-length'] = String(body.length);
    if (out?.reversible) headers['accept-encoding'] = 'identity'; // placeholders must be visible in the response
    const opts = { host: addr, port: t.port, path: t.path, method: req.method, headers };
    const up = (t.https ? httpsRequest({ ...opts, servername: t.host }) : httpRequest(opts));
    up.on('response', (ur) => {
      const rh = { ...ur.headers };
      const text = !BINARY.test(String(rh['content-type'] ?? '')) && !rh['content-encoding'];
      if (out?.reversible && text) {
        delete rh['content-length'];
        res.writeHead(ur.statusCode ?? 502, rh);
        const hy = out.redactor.rehydrateStream();
        const dec = new StringDecoder('utf8');
        ur.on('data', (b: Buffer) => res.write(hy.push(dec.write(b))));
        ur.on('end', () => res.end(hy.push(dec.end()) + hy.end()));
        ur.on('error', () => res.destroy());
      } else {
        res.writeHead(ur.statusCode ?? 502, rh);
        ur.pipe(res);
      }
    });
    up.on('error', () => refuse(res, 502, 'upstream request failed'));
    if (!overflow) return up.end(body);
    // overflow: what was read, then the rest of the stream
    // a block-mode hit in a streamed body aborts the upstream request before the chunk carrying it is written
    const blockedNow = () => { up.destroy(); refuse(res, 403, 'Blocked by Cortextrace: the streamed request contains a value in block mode'); };
    const send = (b: Buffer) => {
      if (!streaming) { up.write(b); return true; }
      const text = streaming.redactor.push(streaming.decoder.write(b));
      if (streamBlocked) { blockedNow(); return false; }
      if (text) up.write(text);
      return true;
    };
    if (!send(body)) return;
    try {
      for (;;) { const n = await iter.next(); if (n.done) break; if (!send(n.value as Buffer)) return; }
    } catch { up.destroy(); return; }
    if (streaming) {
      const tail = streaming.redactor.push(streaming.decoder.end()) + streaming.redactor.end();
      if (streamBlocked) return blockedNow();
      up.write(tail);
    }
    up.end();
  }
}
