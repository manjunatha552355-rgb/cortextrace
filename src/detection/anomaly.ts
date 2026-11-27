/**
 * Item 37: behaviour-based anomaly detection per agent type, per user and per repo.
 *
 * Every model is explainable (no black-box score):
 *  - count-based rarity: has this user's agent ever used this binary / file area / destination / tool in 30 days, and
 *    how many of the team's agents (same agent type, other users) have
 *  - seasonal volume: actions per hour against the median and MAD of the same hour of week
 *  - sequence: trigrams of coarse action kinds per session, never seen for this user or the team
 *  - secret access frequency: credential findings per day against the last 30 days
 * Cold start: a scope alerts only after `anomaly.min_days` days and `anomaly.min_sessions` sessions; before that,
 * anomalies are logged as INFO. Poisoning resistance: observations are learned only when a session closes (idle 30 min
 * or day rollover) and never from sessions with a HIGH or CRITICAL finding, and each scope learns at most
 * `anomaly.max_new_values_per_day` new values per feature per day.
 */
import type { AgentEvent, Detection, Severity } from '../core/schema.ts';
import type { Store } from '../storage/db.ts';
import { binaryOf } from './detector.ts';

export const CATEGORICAL = ['binary', 'file_area', 'destination', 'tool'] as const;
type Categorical = (typeof CATEGORICAL)[number];
export const FEATURES = [...CATEGORICAL, 'volume', 'sequence', 'secret_access'] as const;
export type Feature = (typeof FEATURES)[number];

const DAY = 86400_000;
const HOUR = 3600_000;
const WINDOW = 30 * DAY;
const IDLE = 30 * 60_000;
const MAX_VALUES = 3000;

interface ValueStat { n: number; last: number }
/** Persisted per scope and feature (table behaviour_baselines). */
export interface ScopeStats {
  first_ts: number;
  sessions: number;
  values: Record<Categorical, Record<string, ValueStat>>;
  /** hour of week (0-167) -> counts of the last weeks, oldest first */
  hours: Record<string, number[]>;
  sequence: Record<string, ValueStat>;
  /** credential findings per day, last 30 days */
  secret_daily: number[];
  /** new values learned per feature today (poisoning cap) */
  learned_today: { day: number; counts: Record<string, number> };
}

interface Pending {
  scopes: string[];
  last: number;
  tainted: boolean;
  tokens: Map<string, number>; // `${feature}\u0000${value}` -> last ts
  trigrams: Map<string, number>;
  kinds: string[];
  secrets: number;
}

export interface AnomalyConfig { enabled: boolean; min_days: number; min_sessions: number; sensitivity: 'low' | 'medium' | 'high'; max_new_values_per_day: number }

export type AnomalyMake = (ruleId: string, name: string, severity: Severity, reason: string, evidence: string[], details: { feature: string; observed: number; expected_low: number; expected_high: number; rarity: number }) => void;

const emptyStats = (ts: number): ScopeStats => ({
  first_ts: ts, sessions: 0, values: { binary: {}, file_area: {}, destination: {}, tool: {} }, hours: {}, sequence: {}, secret_daily: [], learned_today: { day: 0, counts: {} },
});

const hourOfWeek = (ts: number) => { const d = new Date(ts); return String(d.getUTCDay() * 24 + d.getUTCHours()); };
const median = (xs: number[]) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2; };
const mad = (xs: number[]) => { const m = median(xs); return median(xs.map((x) => Math.abs(x - m))); };

/** Coarse kind of an action, for sequence trigrams. */
export function actionKind(e: AgentEvent, secret: boolean): string | null {
  if (secret) return 'secret';
  switch (e.event_type) {
    case 'file_read': case 'directory_access': return 'read';
    case 'file_modified': case 'file_created': return 'write';
    case 'file_deleted': return 'delete';
    case 'command_execution': return 'cmd';
    case 'network_connection_metadata': return 'net';
    case 'mcp_call': return 'mcp';
    case 'tool_call': return 'tool';
    case 'prompt_observed': return 'prompt';
    default: return null;
  }
}

/** File area: the first two directories inside the workspace, or the first three outside it (home shown as ~). */
export function fileArea(path: string, workspace: string | null, home: string): string {
  const norm = (p: string) => p.replace(/\\/g, '/').replace(/\/+$/, '');
  const p = norm(path), ws = workspace ? norm(workspace) : null, h = norm(home);
  if (ws && p.toLowerCase().startsWith(`${ws.toLowerCase()}/`)) {
    const parts = p.slice(ws.length + 1).split('/');
    return parts.length <= 1 ? '.' : parts.slice(0, Math.min(2, parts.length - 1)).join('/');
  }
  const rel = h && p.toLowerCase().startsWith(`${h.toLowerCase()}/`) ? `~/${p.slice(h.length + 1)}` : p;
  const parts = rel.split('/');
  return parts.slice(0, Math.min(3, parts.length - 1)).join('/') || rel;
}

export function featuresOf(e: AgentEvent, home: string): [Categorical, string][] {
  const p = e.payload as Record<string, any>;
  switch (e.event_type) {
    case 'command_execution': { const b = typeof p.command === 'string' ? binaryOf(p.command) : ''; return b ? [['binary', b]] : []; }
    case 'file_read': case 'file_modified': case 'file_created': case 'file_deleted': case 'directory_access':
      return typeof p.path === 'string' && p.path ? [['file_area', fileArea(p.path, e.workspace, home)]] : [];
    case 'network_connection_metadata': {
      if (p.loopback) return [];
      const host = String(p.host ?? p.remote_ip ?? '').toLowerCase();
      return host ? [['destination', host]] : [];
    }
    case 'mcp_call': return [['tool', `${p.mcp_server ?? '?'}/${p.mcp_tool ?? p.tool_name ?? '?'}`.toLowerCase()]];
    case 'tool_call': return typeof p.tool_name === 'string' ? [['tool', p.tool_name.toLowerCase()]] : [];
    default: return [];
  }
}

const SENS = { low: { k: 8, floor: 4 }, medium: { k: 5, floor: 3 }, high: { k: 3, floor: 2 } } as const;

export class BehaviourModel {
  private cache = new Map<string, ScopeStats>();
  private dirty = new Set<string>();
  private pending = new Map<string, Pending>();
  private alerted = new Map<string, number>(); // dedup key -> day
  private hourCount = new Map<string, { hour: number; n: number; fired: boolean }>();
  private feedback = new Map<string, number>();
  private day = 0;
  private store: Store;
  private cfg: () => AnomalyConfig;
  private home: string;

  constructor(store: Store, cfg: () => AnomalyConfig, home: string) {
    this.store = store;
    this.cfg = cfg;
    this.home = home;
    for (const r of store.db.prepare('SELECT scope, feature, value, weight FROM anomaly_feedback').all() as { scope: string; feature: string; value: string; weight: number }[]) {
      this.feedback.set(`${r.scope}\u0000${r.feature}\u0000${r.value}`, r.weight);
    }
  }

  static scopes(e: AgentEvent, user: string) {
    return { user: `user:${user}|${e.agent_type}`, agent: `agent:${e.agent_type}`, repo: e.workspace ? `repo:${e.workspace.replace(/\\/g, '/').toLowerCase()}` : null };
  }

  stats(scope: string): ScopeStats | null {
    let s = this.cache.get(scope);
    if (s) return s;
    const rows = this.store.db.prepare('SELECT feature, stats_json FROM behaviour_baselines WHERE scope = ?').all(scope) as { feature: string; stats_json: string }[];
    if (!rows.length) return null;
    s = emptyStats(0);
    for (const r of rows) {
      const v = JSON.parse(r.stats_json);
      if (r.feature === 'meta') { s.first_ts = v.first_ts; s.sessions = v.sessions; s.learned_today = v.learned_today ?? s.learned_today; }
      else if ((CATEGORICAL as readonly string[]).includes(r.feature)) s.values[r.feature as Categorical] = v;
      else if (r.feature === 'volume') s.hours = v;
      else if (r.feature === 'sequence') s.sequence = v;
      else if (r.feature === 'secret_access') s.secret_daily = v;
    }
    this.cache.set(scope, s);
    if (this.cache.size > 5000) this.cache.delete(this.cache.keys().next().value!);
    return s;
  }

  private warm(s: ScopeStats | null, ts: number) {
    const c = this.cfg();
    return !!s && ts - s.first_ts >= c.min_days * DAY && s.sessions >= c.min_sessions;
  }

  /**
   * Scores one event against the learned baselines, then queues it for training. `secret` is true when the event had a
   * credential finding, `tainted` when it had a HIGH or CRITICAL one (its whole session is then excluded from training).
   */
  observe(e: AgentEvent, user: string, secret: boolean, tainted: boolean, make: AnomalyMake) {
    const c = this.cfg();
    if (!c.enabled) return;
    const ts = e.timestamp;
    const day = Math.floor(ts / DAY);
    if (day !== this.day) { if (this.day) this.commitAll(ts, true); this.day = day; }
    const sc = BehaviourModel.scopes(e, user);
    const us = this.stats(sc.user), ag = this.stats(sc.agent);
    const warm = this.warm(us, ts);
    const sens = SENS[c.sensitivity];
    const sev = (peers: number): Severity => (!warm ? 'INFO' : peers === 0 ? (c.sensitivity === 'high' ? 'HIGH' : 'MEDIUM') : c.sensitivity === 'low' ? 'INFO' : 'LOW');
    const once = (key: string) => { if (this.alerted.get(key) === day) return false; this.alerted.set(key, day); if (this.alerted.size > 50_000) this.alerted.clear(); return true; };
    const session = e.session_id ?? `agent:${e.agent_id}`;
    const pend = this.pendingFor(session, [sc.user, sc.agent, ...(sc.repo ? [sc.repo] : [])], ts);
    if (tainted) pend.tainted = true;

    // 1. categorical rarity
    for (const [feature, value] of featuresOf(e, this.home)) {
      const mine = us?.values[feature][value]?.n ?? 0;
      if (mine === 0 && !this.isExpected(sc.user, feature, value) && once(`${sc.user}|${feature}|${value}`)) {
        const team = Math.max(0, (ag?.values[feature][value]?.n ?? 0) - mine);
        const total = Object.values(us?.values[feature] ?? {}).reduce((a, v) => a + v.n, 0);
        make(`anomaly.${feature}`, `Unusual ${LABEL[feature]} for this agent`, sev(team),
          `This ${e.agent_type} agent has never used ${LABEL[feature]} "${value}" for ${user} in 30 days; your team's ${e.agent_type} agents used it ${team} times.${warm ? '' : ' (baseline still learning: logged as INFO)'}`,
          [`${feature}: ${value}`, `scope: ${sc.user}`, `team uses: ${team}`], { feature, observed: 0, expected_low: 1, expected_high: total, rarity: 1 });
      }
      pend.tokens.set(`${feature}\u0000${value}`, ts);
    }

    // 2. seasonal volume (actions per hour vs the same hour of week)
    const hour = Math.floor(ts / HOUR);
    const hc = this.hourCount.get(sc.user);
    const cur = hc && hc.hour === hour ? hc : { hour, n: 0, fired: false };
    if (cur !== hc) { if (hc) this.learnHour(sc.user, hc); this.hourCount.set(sc.user, cur); }
    cur.n++;
    if (!cur.fired && us) {
      const hist = us.hours[hourOfWeek(ts)] ?? [];
      const med = median(hist);
      const high = Math.max(med + sens.k * Math.max(1.4826 * mad(hist), 1), 3 * med, 20 * sens.floor / 3);
      if (cur.n > high) {
        cur.fired = true;
        make('anomaly.volume', 'Activity volume far above this hour\'s normal', warm ? 'MEDIUM' : 'INFO',
          `${cur.n} actions this hour; the same hour of the week usually sees ${med} (median of ${hist.length} weeks).`,
          [`hour of week: ${hourOfWeek(ts)}`, `scope: ${sc.user}`], { feature: 'volume', observed: cur.n, expected_low: 0, expected_high: Math.round(high), rarity: Math.min(1, Math.max(0, 1 - med / cur.n)) });
      }
    }

    // 3. sequence trigrams
    const kind = actionKind(e, secret);
    if (kind) {
      pend.kinds.push(kind);
      if (pend.kinds.length > 3) pend.kinds.shift();
      if (pend.kinds.length === 3) {
        const tri = pend.kinds.join('>');
        const mine = us?.sequence[tri]?.n ?? 0;
        if (mine === 0 && !this.isExpected(sc.user, 'sequence', tri) && once(`${sc.user}|sequence|${tri}`)) {
          const team = Math.max(0, (ag?.sequence[tri]?.n ?? 0) - mine);
          make('anomaly.sequence', 'Unusual chain of actions', sev(team),
            `The action chain ${tri.replace(/>/g, ' → ')} has not been seen for this agent and user in 30 days; the team's agents did it ${team} times.`,
            [`sequence: ${tri}`, `scope: ${sc.user}`, `team uses: ${team}`], { feature: 'sequence', observed: 0, expected_low: 1, expected_high: Object.keys(us?.sequence ?? {}).length, rarity: 1 });
        }
        pend.trigrams.set(tri, ts);
      }
    }

    // 4. secret access frequency
    if (secret) {
      pend.secrets++;
      const hist = us?.secret_daily ?? [];
      const todays = this.secretsToday(sc.user, day) + 1;
      this.secretToday.set(sc.user, { day, n: todays });
      const high = Math.max(sens.floor, median(hist) + sens.k * Math.max(1.4826 * mad(hist), 1));
      if (todays > high && once(`${sc.user}|secret_access`)) {
        make('anomaly.secret_access', 'Credential access far above normal', warm ? 'MEDIUM' : 'INFO',
          `${todays} credential accesses today; this agent and user usually have ${median(hist)} per day.`,
          [`scope: ${sc.user}`], { feature: 'secret_access', observed: todays, expected_low: 0, expected_high: Math.round(high), rarity: 1 });
      }
    }
  }

  private secretToday = new Map<string, { day: number; n: number }>();
  private secretsToday(scope: string, day: number) { const s = this.secretToday.get(scope); return s && s.day === day ? s.n : 0; }

  private pendingFor(session: string, scopes: string[], ts: number): Pending {
    let p = this.pending.get(session);
    if (p && ts - p.last > IDLE) { this.commit(p, ts); this.pending.delete(session); p = undefined; }
    if (!p) {
      p = { scopes, last: ts, tainted: false, tokens: new Map(), trigrams: new Map(), kinds: [], secrets: 0 };
      this.pending.set(session, p);
      // idle sessions are committed lazily; bound memory
      if (this.pending.size > 2000) for (const [k, v] of this.pending) if (ts - v.last > IDLE) { this.commit(v, ts); this.pending.delete(k); }
    }
    p.last = ts;
    return p;
  }

  private learnHour(scope: string, hc: { hour: number; n: number }) {
    const s = this.ensure(scope, hc.hour * HOUR);
    const how = hourOfWeek(hc.hour * HOUR);
    const hist = s.hours[how] ?? [];
    // capped shift: one hour can raise the learned history by at most 3x its median plus 10
    const med = median(hist);
    hist.push(hist.length ? Math.min(hc.n, 3 * med + 10) : hc.n);
    while (hist.length > 5) hist.shift();
    s.hours[how] = hist;
    this.dirty.add(scope);
  }

  private ensure(scope: string, ts: number): ScopeStats {
    let s = this.stats(scope);
    if (!s) { s = emptyStats(ts); this.cache.set(scope, s); }
    return s;
  }

  private commit(p: Pending, now: number) {
    if (p.tainted) return; // sessions with HIGH findings never train the baseline
    const day = Math.floor(now / DAY);
    const cap = this.cfg().max_new_values_per_day;
    for (const scope of p.scopes) {
      const s = this.ensure(scope, p.last);
      if (s.learned_today.day !== day) s.learned_today = { day, counts: {} };
      s.sessions++;
      const learn = (feature: string, bag: Record<string, ValueStat>, value: string, ts: number) => {
        const v = bag[value];
        if (v) { v.n++; v.last = Math.max(v.last, ts); return; }
        const used = s.learned_today.counts[feature] ?? 0;
        if (used >= cap && scope.startsWith('user:')) return;
        s.learned_today.counts[feature] = used + 1;
        bag[value] = { n: 1, last: ts };
      };
      for (const [k, ts] of p.tokens) { const [f, v] = k.split('\u0000') as [Categorical, string]; learn(f, s.values[f], v, ts); }
      for (const [tri, ts] of p.trigrams) learn('sequence', s.sequence, tri, ts);
      this.dirty.add(scope);
    }
  }

  /** Day rollover: learn every closed session, roll the secret history and the 30-day window, persist. */
  commitAll(now: number, rollover = false) {
    for (const [k, p] of this.pending) {
      if (rollover || now - p.last > IDLE) { this.commit(p, now); this.pending.delete(k); }
    }
    if (rollover) {
      for (const scope of new Set([...this.dirty, ...this.secretToday.keys()])) {
        const s = this.cache.get(scope) ?? (this.secretToday.has(scope) ? this.ensure(scope, now) : null);
        if (!s) continue;
        // active days without credential findings count as zero
        if (scope.startsWith('user:')) { s.secret_daily.push(this.secretToday.get(scope)?.n ?? 0); while (s.secret_daily.length > 30) s.secret_daily.shift(); }
        for (const bag of [...Object.values(s.values), s.sequence]) prune(bag, now);
        this.dirty.add(scope);
      }
      this.secretToday.clear();
    }
    this.persist();
  }

  persist() {
    if (!this.dirty.size) return;
    const st = this.store.db.prepare('INSERT INTO behaviour_baselines (scope, feature, stats_json, updated_at) VALUES (?,?,?,?) ON CONFLICT(scope, feature) DO UPDATE SET stats_json = excluded.stats_json, updated_at = excluded.updated_at');
    const now = Date.now();
    this.store.tx(() => {
      for (const scope of this.dirty) {
        const s = this.cache.get(scope);
        if (!s) continue;
        st.run(scope, 'meta', JSON.stringify({ first_ts: s.first_ts, sessions: s.sessions, learned_today: s.learned_today }), now);
        for (const f of CATEGORICAL) st.run(scope, f, JSON.stringify(s.values[f]), now);
        st.run(scope, 'volume', JSON.stringify(s.hours), now);
        st.run(scope, 'sequence', JSON.stringify(s.sequence), now);
        st.run(scope, 'secret_access', JSON.stringify(s.secret_daily), now);
      }
    });
    this.dirty.clear();
  }

  private isExpected(scope: string, feature: string, value: string) { return (this.feedback.get(`${scope}\u0000${feature}\u0000${value}`) ?? 1) < 1; }

  /** "Mark expected" (item 37 feedback): halves the weight of the pattern for that scope; below 1 it no longer alerts. */
  markExpected(scope: string, feature: string, value: string, by: string) {
    const key = `${scope}\u0000${feature}\u0000${value}`;
    const w = (this.feedback.get(key) ?? 1) / 2;
    this.feedback.set(key, w);
    this.store.db.prepare('INSERT INTO anomaly_feedback (scope, feature, value, weight, updated_at, updated_by) VALUES (?,?,?,?,?,?) ON CONFLICT(scope, feature, value) DO UPDATE SET weight = excluded.weight, updated_at = excluded.updated_at, updated_by = excluded.updated_by')
      .run(scope, feature, value, w, Date.now(), by);
    return w;
  }

  /** GET /api/v2/baselines?scope=: summaries (top values and counts), never raw events. */
  summary(scope: string) {
    const s = this.stats(scope);
    if (!s) return null;
    const top = (bag: Record<string, ValueStat>) => Object.entries(bag).sort((a, b) => b[1].n - a[1].n).slice(0, 25).map(([value, v]) => ({ value, count: v.n, last_seen: v.last }));
    return {
      scope, first_seen: s.first_ts, sessions: s.sessions, warm: this.warm(s, Date.now()),
      features: Object.fromEntries([...CATEGORICAL.map((f) => [f, top(s.values[f])]), ['sequence', top(s.sequence)]]),
      volume_by_hour_of_week: Object.fromEntries(Object.entries(s.hours).map(([h, xs]) => [h, median(xs)])),
      secret_access_daily: s.secret_daily,
    };
  }

  listScopes(prefix = '') {
    return (this.store.db.prepare(`SELECT scope, MAX(updated_at) updated_at FROM behaviour_baselines WHERE scope LIKE ? GROUP BY scope ORDER BY scope LIMIT 500`).all(`${prefix}%`) as { scope: string; updated_at: number }[]);
  }
}

function prune(bag: Record<string, ValueStat>, now: number) {
  for (const [k, v] of Object.entries(bag)) if (now - v.last > WINDOW) delete bag[k];
  const keys = Object.keys(bag);
  if (keys.length > MAX_VALUES) for (const k of keys.sort((a, b) => bag[a]!.last - bag[b]!.last).slice(0, keys.length - MAX_VALUES)) delete bag[k];
}

const LABEL: Record<Categorical, string> = { binary: 'the binary', file_area: 'the file area', destination: 'the destination', tool: 'the tool' };

/** Anomaly findings travel as security_detection with detection_type "anomaly" and typed details (contract 1). */
export type AnomalyDetection = Detection & { detection_type: 'anomaly'; details: { feature: string; observed: number; expected_low: number; expected_high: number; rarity: number } };
