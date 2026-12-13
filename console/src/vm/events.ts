// View models for events, alerts and the developer's sessions: one-line summaries, the three-line alert pattern
// (what happened, why it is risky, what to do next) and per-session roll-ups. No raw payload is trusted for markup.
import type { AgentEvent, Severity } from '../types.ts';

export const SEV_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
export const sevRank = (s: Severity) => SEV_ORDER.length - 1 - SEV_ORDER.indexOf(s);

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
const clip = (s: string, n = 140) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** One line for the table, from the payload fields the event types share (command, target, path, host, tool). */
export function summarize(e: AgentEvent): string {
  const p = e.payload;
  const bits = [str(p.command), str(p.target), str(p.path), str(p.host) ?? str(p.url), str(p.tool_name) ?? str(p.tool), str(p.summary), str(p.message)].filter((x): x is string => !!x);
  return clip(bits[0] ?? e.event_type.replace(/_/g, ' '));
}
export interface AlertLines {
  what: string; why: string; evidence: { label: string; href: string }[];
  next: { id: 'device' | 'session' | 'event'; href: string }[];
}
export function alertLines(e: AgentEvent): AlertLines {
  const p = e.payload;
  const why = [str(p.explanation) ?? str(p.reason), e.attack.length ? `ATT&CK ${e.attack.join(', ')}` : null, (e.security_labels ?? []).length ? e.security_labels.join(', ') : null].filter((x): x is string => !!x);
  const rules = Array.isArray(p.rule_ids) ? p.rule_ids.filter((r): r is string => typeof r === 'string') : [];
  return {
    what: `${e.event_type.replace(/_/g, ' ')}: ${summarize(e)}`,
    why: why.join(' | '),
    evidence: [{ label: e.event_id, href: `/events?id=${encodeURIComponent(e.event_id)}` }, ...rules.map((r) => ({ label: r, href: `/policies?q=${encodeURIComponent(r)}` }))],
    next: [
      ...(e.device_id ? [{ id: 'device' as const, href: `/devices/${encodeURIComponent(e.device_id)}` }] : []),
      ...(e.session_id ? [{ id: 'session' as const, href: `/events?session=${encodeURIComponent(e.session_id)}` }] : []),
      { id: 'event' as const, href: `/events?id=${encodeURIComponent(e.event_id)}` },
    ],
  };
}

export interface SessionRow { session_id: string; agent_type: string; events: number; blocked: number; last: number; max: Severity }
/** Roll events up per session (the developer's "my sessions"), most recent first. */
export function sessionsOf(events: AgentEvent[]): SessionRow[] {
  const m = new Map<string, SessionRow>();
  for (const e of events) {
    if (!e.session_id) continue;
    const r = m.get(e.session_id) ?? { session_id: e.session_id, agent_type: e.agent_type, events: 0, blocked: 0, last: 0, max: 'INFO' as Severity };
    r.events++;
    if (e.decision === 'deny') r.blocked++;
    r.last = Math.max(r.last, e.timestamp);
    if (sevRank(e.severity) > sevRank(r.max)) r.max = e.severity;
    m.set(e.session_id, r);
  }
  return [...m.values()].sort((a, b) => b.last - a.last);
}
export const blockedEvents = (events: AgentEvent[]) => events.filter((e) => e.decision === 'deny');

export const RANGES = { '1h': 3_600_000, '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000 } as const;
export type RangeId = keyof typeof RANGES;
