import { randomUUID } from 'node:crypto';
import { isIP, BlockList } from 'node:net';
import type { Store } from '../storage/db.ts';

/** Default destinations per agent type (item 15). Imported into rules when switching an agent to enforce. */
export const EGRESS_TEMPLATES: Record<string, string[]> = {
  '*': ['registry.npmjs.org:443', 'pypi.org:443', 'files.pythonhosted.org:443', 'github.com:443', '*.github.com:443', '*.githubusercontent.com:443'],
  'claude-code': ['api.anthropic.com:443', '*.anthropic.com:443', 'statsig.anthropic.com:443'],
  cursor: ['*.cursor.sh:443', '*.cursor.com:443', 'api2.cursor.sh:443'],
  codex: ['api.openai.com:443', 'chatgpt.com:443', '*.openai.com:443'],
  'gemini-cli': ['generativelanguage.googleapis.com:443', '*.googleapis.com:443'],
};

/** Well-known DNS-over-HTTPS resolvers: an agent using them bypasses DNS-based visibility and is flagged (egress.block_doh). */
export const DOH_HOSTS = ['dns.google', 'dns.google.com', 'cloudflare-dns.com', 'one.one.one.one', 'mozilla.cloudflare-dns.com', 'dns.quad9.net', 'doh.opendns.com', 'dns.nextdns.io', 'doh.cleanbrowsing.org', 'dns.adguard-dns.com'];
const DOH_IPS = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112'];

export interface EgressRule {
  rule_id: string; scope: string; host_pattern: string | null; cidr: string | null; port: number | null; protocol: string;
  action: 'allow' | 'deny'; expires_at: number | null; source: 'template' | 'learned' | 'approval' | 'manual'; created_at: number; created_by: string;
}
export interface EgressVerdict { allowed: boolean; mode: 'learn' | 'enforce'; reason: string; rule_id: string | null; doh: boolean }

export const hostGlob = (pattern: string, host: string) => {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p === h || p === '*') return true;
  if (p.startsWith('*.')) return h.endsWith(p.slice(1)) && h.length > p.length - 1;
  return false;
};

/** One spelling per host: lower case, no trailing dot(s). `Evil.Example.` and `evil.example` are the same destination. */
export const canonicalHost = (h: string) => h.trim().toLowerCase().replace(/\.+$/, '');

/** "host:port" with the host canonicalised (gate network targets). */
export function canonicalTarget(t: string) {
  const { host, port } = splitTarget(t.trim());
  const h = canonicalHost(host);
  return port == null ? h : `${h.includes(':') ? `[${h}]` : h}:${port}`;
}

/** True for addresses that land on this machine (127/8, ::1, v4-mapped loopback, unspecified). */
export function isLoopbackAddress(ip: string) {
  const a = ip.toLowerCase().replace(/^\[|\]$/g, '');
  const v4 = a.startsWith('::ffff:') ? a.slice(7) : a;
  return /^127\./.test(v4) || v4 === '0.0.0.0' || a === '::1' || a === '::' || /^0*:(0*:)*0*1$/.test(a);
}

/** Parses "host:port" / "[v6]:port" / "host". */
export function splitTarget(t: string): { host: string; port: number | null } {
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(t);
  if (v6) return { host: v6[1]!, port: v6[2] ? Number(v6[2]) : null };
  const m = /^(.*?)(?::(\d+))?$/.exec(t)!;
  return { host: m[1]!, port: m[2] ? Number(m[2]) : null };
}

export class EgressPolicy {
  private store: Store;
  /** IP -> hostnames we resolved for allowed connections: a raw-IP connection to an allowed host still matches. */
  private dnsCache = new Map<string, Set<string>>();

  constructor(store: Store) { this.store = store; }

  rules(scope?: string): EgressRule[] {
    const now = Date.now();
    const rows = (scope
      ? this.store.db.prepare('SELECT * FROM egress_rules WHERE scope IN (?, ?) ORDER BY created_at').all(scope, '*')
      : this.store.db.prepare('SELECT * FROM egress_rules ORDER BY scope, created_at').all()) as unknown as EgressRule[];
    return rows.filter((r) => r.expires_at == null || r.expires_at > now);
  }

  addRule(r: Omit<EgressRule, 'rule_id' | 'created_at' | 'protocol'> & { protocol?: string }): EgressRule {
    if (!r.host_pattern && !r.cidr) throw new Error('a rule needs a host pattern or a CIDR');
    if (r.host_pattern && !/^(\*\.)?[a-z0-9.-]+$/i.test(r.host_pattern)) throw new Error('host pattern must be a host name, optionally starting with *.');
    if (r.cidr && !parseCidr(r.cidr)) throw new Error('invalid CIDR');
    const row: EgressRule = { protocol: 'tcp', ...r, rule_id: randomUUID(), created_at: Date.now() };
    this.store.db.prepare('INSERT INTO egress_rules (rule_id,scope,host_pattern,cidr,port,protocol,action,expires_at,source,created_at,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run(row.rule_id, row.scope, row.host_pattern, row.cidr, row.port, row.protocol, row.action, row.expires_at, row.source, row.created_at, row.created_by);
    return row;
  }

  removeRule(id: string) { this.store.db.prepare('DELETE FROM egress_rules WHERE rule_id = ?').run(id); }

  noteResolved(host: string, ips: string[]) {
    for (const ip of ips) {
      const s = this.dnsCache.get(ip) ?? new Set();
      s.add(host.toLowerCase());
      this.dnsCache.set(ip, s);
      if (this.dnsCache.size > 20_000) this.dnsCache.clear();
    }
  }

  isDoh(host: string) { const h = canonicalHost(host); return DOH_HOSTS.includes(h) || DOH_IPS.includes(h); }

  /** Allowlist match for one destination. Deny rules win over allow rules. */
  match(agentType: string, rawHost: string, port: number): EgressRule | null {
    const host = canonicalHost(rawHost);
    const names = isIP(host) ? [host, ...(this.dnsCache.get(host) ?? [])] : [host];
    let allow: EgressRule | null = null;
    for (const r of this.rules(agentType)) {
      if (r.port != null && r.port !== port) continue;
      const hit = (r.host_pattern && names.some((n) => hostGlob(r.host_pattern!, n))) || (r.cidr && isIP(host) && inCidr(host, r.cidr));
      if (!hit) continue;
      if (r.action === 'deny') return r;
      allow ??= r;
    }
    return allow;
  }

  check(agentType: string, rawHost: string, port: number, mode: 'learn' | 'enforce', blockDoh: boolean): EgressVerdict {
    const host = canonicalHost(rawHost);
    const doh = this.isDoh(host);
    if (mode === 'learn') {
      this.learn(agentType, host, port);
      const deny = this.match(agentType, host, port);
      if (deny?.action === 'deny') return { allowed: false, mode, reason: `denied by rule ${deny.rule_id}`, rule_id: deny.rule_id, doh };
      return { allowed: true, mode, reason: doh ? 'learning mode (DNS-over-HTTPS resolver flagged)' : 'learning mode', rule_id: null, doh };
    }
    if (doh && blockDoh) return { allowed: false, mode, reason: 'DNS-over-HTTPS resolvers are blocked (egress.block_doh)', rule_id: null, doh };
    const r = this.match(agentType, host, port);
    if (r?.action === 'allow') return { allowed: true, mode, reason: `allowed by ${r.source} rule ${r.host_pattern ?? r.cidr}`, rule_id: r.rule_id, doh };
    return { allowed: false, mode, reason: r ? `denied by rule ${r.rule_id}` : `${host}:${port} is not on the allowlist for ${agentType}`, rule_id: r?.rule_id ?? null, doh };
  }

  private learn(agentType: string, host: string, port: number) {
    const now = Date.now();
    this.store.db.prepare(`INSERT INTO egress_learned (agent_type,host,port,first_seen,last_seen,count) VALUES (?,?,?,?,?,1)
      ON CONFLICT(agent_type,host,port) DO UPDATE SET last_seen = excluded.last_seen, count = count + 1`).run(agentType, host.toLowerCase(), port, now, now);
  }

  learned(agentType?: string, since = 0) {
    return (agentType
      ? this.store.db.prepare('SELECT * FROM egress_learned WHERE agent_type = ? AND last_seen >= ? ORDER BY count DESC').all(agentType, since)
      : this.store.db.prepare('SELECT * FROM egress_learned WHERE last_seen >= ? ORDER BY agent_type, count DESC').all(since)) as { agent_type: string; host: string; port: number; first_seen: number; last_seen: number; count: number }[];
  }

  /** The allowlist learning mode proposes: exactly the destinations observed for the agent (item 15 acceptance). */
  proposal(agentType: string, since = 0): { host: string; port: number }[] {
    return this.learned(agentType, since).map((l) => ({ host: l.host, port: l.port }));
  }
}

function parseCidr(c: string): { net: string; bits: number; type: 'ipv4' | 'ipv6' } | null {
  const [net, b] = c.split('/');
  const v = isIP(net ?? '');
  const bits = Number(b);
  if (!v || !Number.isInteger(bits) || bits < 0 || bits > (v === 4 ? 32 : 128)) return null;
  return { net: net!, bits, type: v === 4 ? 'ipv4' : 'ipv6' };
}

function inCidr(ip: string, cidr: string) {
  const c = parseCidr(cidr);
  if (!c) return false;
  const bl = new BlockList();
  bl.addSubnet(c.net, c.bits, c.type);
  return bl.check(ip, isIP(ip) === 4 ? 'ipv4' : 'ipv6');
}
