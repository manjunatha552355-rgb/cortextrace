// Home dashboard led by the live posture score (item 52). Personal mode: one device, no fleet tiles. The score is the
// local estimate from posture.ts (same rules as the fleet score); history is kept per user in localStorage.
import { useEffect, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { useQuery, fmtAgo, agentName, SEVERITIES, seriesColor } from '../lib.ts';
import { openRow, Card, Stat, SeverityLabel, PostureRing, Time, Skeleton, StateView, t, deltaSince, recordSnapshot, signed, waitTime, SEVERITY, type PostureSnapshot } from '../ui.tsx';
import { StackedColumns } from '../charts.tsx';
import { useLocalPosture } from './use-posture.ts';

const TILES = ['incidents', 'approvals', 'sessions', 'blocked'] as const;
type TileId = (typeof TILES)[number];
const LAYOUT_KEY = 'ct.home.layout', HISTORY_KEY = 'ct.posture.history';
const load = <T,>(k: string, d: T): T => { try { return JSON.parse(localStorage.getItem(k) ?? '') as T; } catch { return d; } };
const DAY = 86400_000;

function useLayout() {
  const [l, setL] = useState<{ order: TileId[]; hidden: TileId[] }>(() => { const x = load(LAYOUT_KEY, { order: [...TILES], hidden: [] as TileId[] }); return { order: [...x.order.filter((i) => TILES.includes(i)), ...TILES.filter((i) => !x.order.includes(i))], hidden: x.hidden.filter((i) => TILES.includes(i)) }; });
  useEffect(() => { localStorage.setItem(LAYOUT_KEY, JSON.stringify(l)); }, [l]);
  return [l, setL] as const;
}

function TrendLine({ history }: { history: PostureSnapshot[] }) {
  if (history.length < 2) return <div className="muted">{t('home.trend_short')}</div>;
  const w = 480, h = 110, t0 = history[0]!.at, t1 = history[history.length - 1]!.at;
  const pts = history.map((p) => `${((p.at - t0) / Math.max(1, t1 - t0)) * (w - 20) + 10},${h - 10 - (p.score / 100) * (h - 20)}`).join(' ');
  return (
    <figure style={{ margin: 0 }}>
      <svg viewBox={`0 0 ${w} ${h}`} className="trend" role="img" aria-label={t('home.trend_label', { count: history.length, from: history[0]!.score, to: history[history.length - 1]!.score })}>
        {[50, 70, 90].map((y) => <line key={y} x1="10" x2={w - 10} y1={h - 10 - (y / 100) * (h - 20)} y2={h - 10 - (y / 100) * (h - 20)} stroke="var(--grid)" strokeDasharray="3 3" />)}
        <polyline points={pts} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinejoin="round" />
        {history.map((p, i) => <circle key={i} cx={((p.at - t0) / Math.max(1, t1 - t0)) * (w - 20) + 10} cy={h - 10 - (p.score / 100) * (h - 20)} r="2.5" fill="var(--accent)" />)}
      </svg>
      <figcaption className="muted" style={{ fontSize: 12 }}>{t('home.trend_caption', { from: new Date(t0).toLocaleDateString(), to: new Date(t1).toLocaleDateString() })}</figcaption>
    </figure>
  );
}

export function HomePage({ nav }: PageProps) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 60_000); return () => clearInterval(i); }, []);
  const ov = useQuery<any>('overview', { from: now - 30 * DAY, to: now + 1000 }, { interval: 60_000 });
  const alerts = useQuery<any[]>('alerts', { status: 'open', from: now - 90 * DAY }, { interval: 10_000 });
  const pending = useQuery<any[]>('gate.pending', null, { interval: 5000 });
  const decisions = useQuery<{ items: any[] }>('gate.decisions', { decision: 'deny', limit: 500 }, { interval: 30_000 });
  const agents = useQuery<any[]>('agents', null, { interval: 30_000 });
  const [layout, setLayout] = useLayout();
  const [editing, setEditing] = useState(false);
  const [history, setHistory] = useState<PostureSnapshot[]>(() => load(HISTORY_KEY, []));

  const { posture, error: postureError, refetch: refetchPosture } = useLocalPosture();
  useEffect(() => {
    if (!posture) return;
    setHistory((h) => { const n = recordSnapshot(h, posture.score); if (n !== h) localStorage.setItem(HISTORY_KEY, JSON.stringify(n)); return n; });
  }, [posture?.score]); // eslint-disable-line react-hooks/exhaustive-deps

  if (postureError && !posture) return <StateView state={{ kind: 'error', message: postureError, support_id: `local-${now.toString(36)}`, onRetry: refetchPosture }}>{null}</StateView>;
  if (!posture) return <Skeleton rows={6} />;

  const d1 = deltaSince(history, posture.score, DAY), d7 = deltaSince(history, posture.score, 7 * DAY);
  const empty = ov.data && ov.data.kpis.events === 0 && !(agents.data?.length);
  // open incidents: alerts grouped by incident, each counted at its top severity
  const incidents = [...(alerts.data ?? []).reduce((m, a) => { const c = m.get(a.incident_id); if (!c || SEVERITIES.indexOf(a.severity) > SEVERITIES.indexOf(c)) m.set(a.incident_id, a.severity); return m; }, new Map<string, string>()).values()];
  const bySev = (s: string) => incidents.filter((x) => x === s).length;
  const oldest = (pending.data ?? []).reduce((m, a) => Math.min(m, a.created_at), Infinity);
  const blocked24 = (decisions.data?.items ?? []).filter((x) => x.ts >= now - DAY).length;
  const tileBody: Record<TileId, () => ReactNode> = {
    incidents: () => <Stat label={t('home.tiles.incidents')} value={incidents.length} hint={<>{(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => <span key={s} style={{ marginRight: 8, whiteSpace: 'nowrap', display: 'inline-block' }}>{SEVERITY[s].label} {bySev(s)}</span>)}</>} onClick={() => nav('threats')} />,
    approvals: () => <Stat label={t('home.tiles.approvals')} value={(pending.data ?? []).length} hint={pending.data?.length ? t('home.oldest_wait', { wait: waitTime(now - oldest) }) : t('home.none_waiting')} onClick={() => nav('approvals')} />,
    sessions: () => <Stat label={t('home.tiles.sessions')} value={ov.data?.kpis.active_sessions ?? '—'} hint={ov.data ? t('home.active_agents', { count: ov.data.kpis.active_agents }) : undefined} onClick={() => nav('sessions')} />,
    blocked: () => <Stat label={t('home.tiles.blocked')} value={decisions.error ? '—' : blocked24} hint={t('home.denied_by_gate')} onClick={() => nav('decisions')} />,
  };
  const tileQuery: Record<TileId, { error: string | null }> = { incidents: alerts, approvals: pending, sessions: ov, blocked: decisions };
  const sevData = (ov.data?.severity_series ?? []).map((d: any) => ({ ...d, series: SEVERITIES[d.series as number] }));
  const move = (id: TileId, dir: -1 | 1) => setLayout((l) => { const i = l.order.indexOf(id), j = i + dir; if (j < 0 || j >= l.order.length) return l; const o = [...l.order]; [o[i], o[j]] = [o[j]!, o[i]!]; return { ...l, order: o }; });
  const crit = (alerts.data ?? []).filter((a) => a.severity === 'CRITICAL' || a.severity === 'HIGH').sort((a, b) => b.last_ts - a.last_ts).slice(0, 5);
  const newAgents = (agents.data ?? []).filter((a) => a.first_seen >= now - 7 * DAY).slice(0, 5);

  return (
    <div className="grid" style={{ gap: 14 }}>
      {empty && (
        <Card><div style={{ display: 'flex', gap: 14, alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ flex: 1 }}><strong>{t('home.empty_title')}</strong><div className="dim">{t('home.empty_body')}</div></div>
          <button className="btn primary" onClick={() => nav('health')}>{t('home.open_health')}</button>
        </div></Card>
      )}
      <Card>
        <div className="home-head">
          <PostureRing score={posture.score} />
          <div className="home-delta">
            <h2 style={{ margin: 0, fontSize: 15 }}>{t('home.posture')}</h2>
            <div>{d1 == null ? t('home.no_history') : t('home.since_yesterday', { delta: signed(d1) })}<span aria-hidden="true"> {d1 == null ? '' : d1 > 0 ? '↑' : d1 < 0 ? '↓' : '→'}</span></div>
            <div className="dim">{d7 == null ? t('home.no_history') : t('home.since_week', { delta: signed(d7) })}</div>
            <div className="muted" style={{ fontSize: 12 }}>{t('home.local_estimate', { version: posture.weights_version })}</div>
          </div>
          <section aria-label={t('home.top_actions')} style={{ flex: 1, minWidth: 280 }}>
            <h3 style={{ margin: '0 0 4px', fontSize: 13 }}>{t('home.top_actions')}</h3>
            {posture.factors.length === 0 ? <div className="dim">{t('home.no_actions')}</div> : posture.factors.slice(0, 5).map((f) => (
              <div key={f.id} className="action-row"><span>{f.label}</span><span className="lost">−{f.lost}</span><button className="btn sm" onClick={() => nav(f.fix.target, f.fix.params)}>{f.fix.label}</button></div>
            ))}
          </section>
        </div>
      </Card>

      <div className="toolbar no-print" style={{ marginBottom: 0 }}>
        <button className="btn sm" aria-expanded={editing} onClick={() => setEditing(!editing)}>{t('home.customise')}</button>
        {editing && <span className="tile-edit">{layout.order.map((id) => (
          <span key={id} className="chip">
            <label><input type="checkbox" checked={!layout.hidden.includes(id)} onChange={(e) => setLayout((l) => ({ ...l, hidden: e.target.checked ? l.hidden.filter((x) => x !== id) : [...l.hidden, id] }))} /> {t(`home.tiles.${id}`)}</label>
            <button className="btn ghost sm" aria-label={`${t('home.move_up')}: ${t(`home.tiles.${id}`)}`} onClick={() => move(id, -1)}>↑</button>
            <button className="btn ghost sm" aria-label={`${t('home.move_down')}: ${t(`home.tiles.${id}`)}`} onClick={() => move(id, 1)}>↓</button>
          </span>
        ))}</span>}
      </div>
      <div className="stats">
        {layout.order.filter((id) => !layout.hidden.includes(id)).map((id) => (
          <div key={id}>{tileQuery[id].error ? <div className="stat" role="alert"><div className="label">{t(`home.tiles.${id}`)}</div><div className="dim">{t('home.tile_error')}</div></div> : tileBody[id]()}</div>
        ))}
      </div>

      <div className="grid cols-2">
        <Card title={t('home.chart.detections')} sub={t('home.last_30')}>
          {ov.error ? <div className="dim" role="alert">{t('home.tile_error')}</div> : !ov.data ? <Skeleton rows={3} /> : (
            <StackedColumns data={sevData} from={ov.data.range.from} to={ov.data.range.to} bucketMs={ov.data.range.bucket_ms} height={150} order={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']} color={(k) => SEVERITY[k as 'HIGH']?.color ?? seriesColor(k, 'severity')} />
          )}
        </Card>
        <Card title={t('home.chart.trend')} sub={t('home.up_to_90')}><TrendLine history={history} /></Card>
      </div>

      <div className="grid cols-2">
        <Card title={t('home.latest_alerts')} flush>
          {!crit.length ? <div className="empty"><p className="state-title">{t('home.no_alerts')}</p></div> : (
            <table className="table"><caption className="sr-only">{t('home.latest_alerts')}</caption><thead><tr><th>{t('home.col.severity')}</th><th>{t('home.col.alert')}</th><th>{t('home.col.when')}</th></tr></thead>
              <tbody>{crit.map((a) => <tr key={a.alert_id} {...openRow(() => nav('threats'))}><td><SeverityLabel s={a.severity} /></td><td className="ellipsis">{a.title}</td><td className="dim"><Time ts={a.last_ts} /></td></tr>)}</tbody></table>
          )}
        </Card>
        <Card title={t('home.new_agents')} flush>
          {!newAgents.length ? <div className="empty"><p className="state-title">{t('home.nothing_new')}</p></div> : (
            <table className="table"><caption className="sr-only">{t('home.new_agents')}</caption><thead><tr><th>{t('home.col.agent')}</th><th>{t('home.col.first_seen')}</th><th>{t('home.col.trust')}</th></tr></thead>
              <tbody>{newAgents.map((a) => <tr key={a.agent_id} {...openRow(() => nav('agents'))}><td>{agentName(a.agent_type)}</td><td className="dim">{fmtAgo(a.first_seen)}</td><td>{a.trust}</td></tr>)}</tbody></table>
          )}
        </Card>
      </div>
    </div>
  );
}
