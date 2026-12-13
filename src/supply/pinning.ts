// Item 12 security: registry, OSV and threat-feed fetches go only to pinned hosts, over HTTPS, with normal certificate
// validation always on plus an SPKI (public key) pin check on the verified chain. A pin mismatch, a plain-http URL, an
// unpinned host or a redirect to one all throw: the caller treats the lookup as unavailable (fail closed).
import { request } from 'node:https';
import { checkServerIdentity, type DetailedPeerCertificate, type PeerCertificate } from 'node:tls';
import { X509Certificate, createHash } from 'node:crypto';

export type PinMap = Record<string, string[]>;
export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Built-in pins: `sha256/<base64 SPKI hash>` of a CA certificate in the verified chain (intermediate first, root as
 * backup), so routine leaf renewals do not break lookups. Captured 2026-11 from the live hosts; how to refresh them
 * is in docs/SUPPLY_CHAIN.md.
 */
export const DEFAULT_PINS: PinMap = {
  'registry.npmjs.org': ['sha256/kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=', 'sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c='],
  'api.npmjs.org': ['sha256/kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=', 'sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c='],
  'pypi.org': ['sha256/biIcgxJw7HM1TbdJxioNUtXUL4DAGP3v1bLiXlQJxHw=', 'sha256/cGuxAXyFXFkWm61cF4HPWX8S0srS9j0aSqN0k4AP+4A='],
  'api.osv.dev': ['sha256/OdSlmQD9NWJh4EbcOHBxkhygPwNSwA9Q91eounfbcoE=', 'sha256/hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc='],
  'urlhaus.abuse.ch': ['sha256/5MB5SbxMyIMh/l2doCTsyiYuPz8FIANpZ7Ewx516rV0=', 'sha256/rn+WLLnmp9v3uDP7GPqbcaiRdd+UnCMrap73yz3yu/w=', 'sha256/cGuxAXyFXFkWm61cF4HPWX8S0srS9j0aSqN0k4AP+4A='],
};

export const PIN_FORMAT = /^sha256\/[A-Za-z0-9+/]{43}=$/;
const MAX_BODY = 64 * 1024 * 1024;
const MAX_REDIRECTS = 3;

export class PinError extends Error {
  host: string;
  kind: 'mismatch' | 'unpinned' | 'insecure' | 'redirect';
  constructor(kind: PinError['kind'], host: string, msg: string) { super(msg); this.name = 'PinError'; this.kind = kind; this.host = host; }
}

export const spkiPin = (raw: Buffer) => `sha256/${createHash('sha256').update(new X509Certificate(raw).publicKey.export({ type: 'spki', format: 'der' })).digest('base64')}`;

/** SPKI pins of every certificate in a verified peer chain (leaf first). */
export function chainPins(cert: PeerCertificate): string[] {
  const out: string[] = [], seen = new Set<string>();
  for (let c: DetailedPeerCertificate | undefined = cert as DetailedPeerCertificate; c?.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate) { seen.add(c.fingerprint256); out.push(spkiPin(c.raw)); }
  return out;
}

export interface PinnedOptions {
  pins: () => PinMap;
  /** a mismatch (not an unpinned host or plain http): the caller raises the alert */
  onMismatch?: (host: string, got: string[]) => void;
  /** tests only: extra trusted CA certificate PEM (a local self-signed server); validation stays on */
  ca?: string;
}

function once(url: URL, init: RequestInit, o: PinnedOptions): Promise<{ status: number; headers: Headers; body: Buffer }> {
  const host = url.hostname.toLowerCase();
  const expected = o.pins()[host];
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => { headers[k] = v; });
    const body = init.body == null ? null : typeof init.body === 'string' ? init.body : String(init.body);
    if (body != null) headers['content-length'] = String(Buffer.byteLength(body));
    const req = request({
      protocol: 'https:', hostname: url.hostname, port: url.port || 443, path: url.pathname + url.search, method: init.method ?? 'GET', headers,
      agent: false, rejectUnauthorized: true, ...(o.ca ? { ca: o.ca } : {}),
      // runs after chain validation and before any request bytes are sent
      checkServerIdentity: (h, cert) => {
        const bad = checkServerIdentity(h, cert);
        if (bad) return bad;
        const got = chainPins(cert);
        if (expected!.some((p) => got.includes(p))) return undefined;
        o.onMismatch?.(host, got);
        return new PinError('mismatch', host, `certificate for ${host} matches none of its pinned public keys`);
      },
    }, (res) => {
      const chunks: Buffer[] = []; let n = 0;
      res.on('data', (c: Buffer) => { n += c.length; if (n > MAX_BODY) req.destroy(new Error('response too large')); else chunks.push(c); });
      res.on('end', () => {
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) if (v != null) h.set(k, Array.isArray(v) ? v.join(', ') : v);
        resolve({ status: res.statusCode ?? 0, headers: h, body: Buffer.concat(chunks) });
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    init.signal?.addEventListener('abort', () => req.destroy(new Error('aborted')), { once: true });
    if (init.signal?.aborted) req.destroy(new Error('aborted'));
    req.end(body);
  });
}

/** A fetch that only talks to pinned hosts. Redirects are followed manually and each hop must be pinned too. */
export function pinnedFetch(o: PinnedOptions): Fetcher {
  return async (input, init = {}) => {
    let url = new URL(input);
    let method = init.method ?? 'GET', body = init.body;
    for (let hop = 0; ; hop++) {
      const host = url.hostname.toLowerCase();
      if (url.protocol !== 'https:') throw new PinError('insecure', host, `refusing ${url.protocol.replace(':', '')} URL: registry lookups must use https`);
      if (!o.pins()[host]?.length) throw new PinError(hop ? 'redirect' : 'unpinned', host, `${host} is not in packages.registry_pins`);
      const r = await once(url, { ...init, method, body }, o);
      if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
        if (hop >= MAX_REDIRECTS) throw new PinError('redirect', host, 'too many redirects');
        url = new URL(r.headers.get('location')!, url);
        if (r.status === 303 || ((r.status === 301 || r.status === 302) && method === 'POST')) { method = 'GET'; body = undefined; }
        continue;
      }
      const noBody = r.status === 204 || r.status === 205 || r.status === 304;
      return new Response(noBody ? null : new Uint8Array(r.body), { status: r.status, headers: r.headers });
    }
  };
}
