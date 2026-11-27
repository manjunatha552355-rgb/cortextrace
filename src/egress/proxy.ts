import { createServer, request as httpRequest, type IncomingMessage, type Server } from 'node:http';
import { connect, isIP, type Socket } from 'node:net';
import { lookup } from 'node:dns/promises';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { splitTarget, canonicalHost, isLoopbackAddress } from './egress.ts';

export interface ProxySession { session_id: string; agent_type: string; token: string; created_at: number }
export interface ProxyVerdict { allowed: boolean; reason: string }

export interface ProxyDeps {
  /** decides one destination for a session (allowlist + gate policies) */
  decide: (s: ProxySession, host: string, port: number, url: string | null) => Promise<ProxyVerdict>;
  onBlocked: (s: ProxySession, host: string, port: number, reason: string) => void;
  onResolved: (host: string, ips: string[]) => void;
  /** our own listeners (API, OTLP, proxy): agents may not reach them through the proxy */
  selfPorts: () => number[];
}

const forbid = (socket: Socket, status: string, body: string, extra = '') => {
  if (!socket.writable) return;
  socket.end(`HTTP/1.1 ${status}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n${extra}\r\n${body}\r\n`);
};

/**
 * Loopback egress proxy (item 15). Agents launched with `cortextrace run` get HTTP(S)_PROXY with a per-session
 * credential, which is how each connection is attributed to its session and agent. HTTPS is tunnelled with CONNECT and
 * decided on the requested host (what the client puts in SNI), with no TLS interception: certificate-pinning agents keep
 * working. Plain HTTP requests are decided on their absolute URL and forwarded.
 */
export class EgressProxy {
  readonly server: Server;
  private sessions = new Map<string, ProxySession>();
  private sockets = new Map<string, Set<Socket>>();
  private d: ProxyDeps;

  constructor(d: ProxyDeps) {
    this.d = d;
    this.server = createServer((req, res) => void this.onRequest(req, res));
    this.server.on('connect', (req, socket, head) => void this.onConnect(req, socket as Socket, head));
    this.server.on('clientError', (_e, socket) => socket.destroy());
  }

  openSession(sessionId: string, agentType: string): ProxySession {
    const s: ProxySession = { session_id: sessionId, agent_type: agentType, token: randomBytes(32).toString('hex'), created_at: Date.now() };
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

  private auth(req: IncomingMessage): ProxySession | null {
    const h = req.headers['proxy-authorization'] ?? '';
    if (!h.startsWith('Basic ')) return null;
    const decoded = Buffer.from(h.slice(6), 'base64').toString('utf8');
    const token = decoded.slice(decoded.indexOf(':') + 1);
    for (const [t, s] of this.sessions) {
      const a = Buffer.from(t), b = Buffer.from(token);
      if (a.length === b.length && timingSafeEqual(a, b)) return s;
    }
    return null;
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

  private async onRequest(req: IncomingMessage, res: import('node:http').ServerResponse) {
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
    let addr: string;
    try { addr = await this.resolve(host); } catch { res.writeHead(502); return res.end(`cannot resolve ${host}`); }
    if (this.isSelf(addr, port)) { res.writeHead(403); return res.end('Cortextrace: agents may not reach Cortextrace itself through the proxy'); }
    const headers = { ...req.headers };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];
    const up = httpRequest({ host: addr, port, path: `${url.pathname}${url.search}`, method: req.method, headers: { ...headers, host: url.host } }, (ur) => {
      res.writeHead(ur.statusCode ?? 502, ur.headers);
      ur.pipe(res);
    });
    if (req.socket) this.track(s, req.socket);
    up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end('upstream request failed'); });
    req.pipe(up);
  }
}
