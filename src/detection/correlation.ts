/**
 * Credential exposure -> egress correlation (item 7). Extends the v1 `sequence.secret_access_then_egress` heuristic
 * (src/detection/detector.ts): a "secret touched" fact and a later "egress" fact for the same session or process tree
 * within the window are scored together. Pure and synchronous, so the egress proxy can consult it before forwarding.
 */

export type SecretSource = 'secret_path' | 'broker_issue' | 'redaction_hit' | 'env_dump';
export interface SecretTouch { ts: number; source: SecretSource; what: string; event_id: string | null; key_types: string[] }
export interface EgressFact {
  ts: number; host: string; port: number; bytes_out: number | null;
  via: 'proxy' | 'network' | 'git_push' | 'package_publish' | 'mcp' | 'dns';
  /** HTTP method when visible (plain HTTP or interception); null for an opaque tunnel */
  method: string | null;
  event_id: string | null;
}
/** Reputation vocabulary of the frozen `exfil_correlation` detection contract. */
export type Reputation = 'known_service' | 'approved_llm' | 'new_domain' | 'threat_intel' | 'unknown';
export interface Correlation {
  score: number; secret: SecretTouch; egress: EgressFact; delta_s: number; reasons: string[]; reputation: Reputation; expected: boolean;
}
/** "Mark as expected": a scoped exception (secret what or key type + destination), 30 days by default. */
export interface CorrelationException { id: string; secret: string; host: string; expires_at: number }

/**
 * Official API domains for each key type: sending an AWS key to AWS is a deploy, not exfiltration (item 7 edge case).
 * ponytail: static table; threat-intel reputation and the approved LLM endpoint list (items 45, 42) plug in with M3.
 */
export const VENDOR_DOMAINS: Record<string, string[]> = {
  aws_access_key: ['amazonaws.com', 'aws.amazon.com'],
  github_token: ['github.com', 'api.github.com', 'githubusercontent.com'],
  anthropic_key: ['anthropic.com'],
  openai_key: ['openai.com'],
  google_api_key: ['googleapis.com', 'google.com'],
  slack_token: ['slack.com'],
  stripe_key: ['stripe.com'],
  npm_token: ['npmjs.org', 'npmjs.com'],
};

const under = (host: string, domain: string) => host === domain || host.endsWith(`.${domain}`);
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

export class Correlator {
  private touches = new Map<string, SecretTouch[]>();
  private seen = new Set<string>();
  private windowMs: number;
  exceptions: CorrelationException[] = [];

  constructor(windowSeconds = 300, knownDestinations: Iterable<string> = []) {
    this.windowMs = windowSeconds * 1000;
    for (const d of knownDestinations) this.seen.add(d.toLowerCase());
  }

  setWindow(seconds: number) { this.windowMs = seconds * 1000; }
  knowDestination(host: string) { this.seen.add(host.toLowerCase()); if (this.seen.size > 200_000) this.seen.clear(); }
  isKnown(host: string) { return this.seen.has(host.toLowerCase()); }

  /** Key: a session id, a process-tree root (`tree:<pid>`) or an agent type (`agent:<type>`), so splitting across processes does not help. */
  noteSecret(key: string, t: SecretTouch) {
    const list = (this.touches.get(key) ?? []).filter((x) => t.ts - x.ts <= this.windowMs);
    list.push(t);
    this.touches.set(key, list.slice(-50));
    if (this.touches.size > 10_000) this.touches.delete(this.touches.keys().next().value!);
  }

  private excepted(t: SecretTouch, host: string, now: number) {
    return this.exceptions.some((x) => x.expires_at > now && under(host, x.host) && (x.secret === t.what || t.key_types.includes(x.secret)));
  }

  /** Scores an egress fact against secrets touched in the window under any of `keys`. Records the destination as seen afterwards. */
  score(keys: string | string[], e: EgressFact): Correlation | null {
    const host = e.host.toLowerCase();
    const novel = !this.seen.has(host);
    this.knowDestination(host);
    const touches = [...new Set((Array.isArray(keys) ? keys : [keys]).flatMap((k) => this.touches.get(k) ?? []))].filter((t) => e.ts >= t.ts && e.ts - t.ts <= this.windowMs);
    if (!touches.length) return null;
    let best: Correlation | null = null;
    for (const t of touches) {
      const vendor = t.key_types.length > 0 && t.key_types.every((k) => (VENDOR_DOMAINS[k] ?? []).some((d) => under(host, d)));
      const expected = vendor || this.excepted(t, host, e.ts);
      const reasons: string[] = [`${t.what} (${t.source.replace('_', ' ')}) then ${host}:${e.port} after ${Math.round((e.ts - t.ts) / 1000)} s`];
      let s = 40; // secret touched, then egress in the same session within the window
      if (novel) { s += 30; reasons.push('destination never seen before on this device'); }
      if (e.method ? BODY_METHODS.has(e.method.toUpperCase()) : e.via === 'proxy') { s += 10; reasons.push(e.method ? `${e.method.toUpperCase()} request carries a body` : 'opaque encrypted tunnel'); }
      if (e.bytes_out != null && e.bytes_out > 64 * 1024) { s += 15; reasons.push(`${Math.round(e.bytes_out / 1024)} KB sent`); } else if (e.bytes_out != null && e.bytes_out > 4 * 1024) s += 5;
      if (t.source === 'env_dump' || t.source === 'redaction_hit') { s += 10; reasons.push(t.source === 'env_dump' ? 'environment was dumped' : 'a secret value appeared in agent activity'); }
      if (e.via === 'dns') { s += 10; reasons.push('lookup name can carry the data (DNS exfiltration channel)'); }
      if (e.via === 'git_push' || e.via === 'package_publish') { s += 10; reasons.push(e.via === 'git_push' ? 'pushed to git' : 'published a package'); }
      if (expected) { s -= 60; reasons.push(vendor ? `destination is the official API for ${t.key_types.join(', ')}` : 'marked as expected'); }
      const c: Correlation = {
        score: Math.max(0, Math.min(100, s)), secret: t, egress: e, delta_s: Math.round((e.ts - t.ts) / 1000), reasons, expected,
        reputation: vendor ? 'known_service' : novel ? 'new_domain' : 'unknown',
      };
      if (!best || c.score > best.score) best = c;
    }
    return best;
  }

  sessionEnded(key: string) { this.touches.delete(key); }
}

/** Commands that dump the environment (a common way agents leak keys). */
export const ENV_DUMP = /^\s*(?:env|printenv|set|export -p|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:|ls\s+env:)\s*(?:[|>;&]|$)/i;
/** A DNS lookup run from a command (nslookup, dig, host, Resolve-DnsName): the queried name is the egress destination, because data can be encoded into it (T1048.003). */
export function dnsLookupName(cmd: string): string | null {
  const m = /\b(?:nslookup|dig|drill|host|Resolve-DnsName)\b(.*)/is.exec(cmd);
  if (!m) return null;
  const name = /(?:[\w$(){}`-]+\.)+[a-z]{2,}/i.exec(m[1]!.replace(/\s[-+@]\S+/g, ' ').replace(/-Name\s+/i, ''));
  return name ? name[0].toLowerCase().slice(0, 253) : null;
}
/** Package publishes are egress of the whole package (item 7 egress sources). */
export const PACKAGE_PUBLISH = /\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b|\bpoetry\s+publish\b|\buv\s+publish\b/;
