import { useEffect, useMemo, useRef, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime, fmtDuration, fmtTimeMs, fmtNum, TYPE_LABEL, DIM_LABEL, agentName, seriesColor, type EventRow } from '../lib.ts';
import { useUrlChoice, useUrlParam } from '../ui/use-url-param.ts';
import { openRow, Card, Stat, SevBadge, RiskMeter, AgentChip, Drawer, Empty, SearchInput, Segmented, Switch, EventInspector, mutate, AttackChainView, ReplayPlayer, Skeleton, t, queryGate } from '../ui.tsx';
import { KillControls } from './gate.tsx';
import { SessionExtras } from './advanced.tsx';
import type { Detection } from '../../core/schema.ts';

export function AgentsPage({ nav }: PageProps) {
  const aq = useQuery<any[]>('agents', null, { interval: 5000 });
  const { data: agents, refetch } = aq;
  const { data: sys } = useQuery<any>('system', null, { interval: 5000 });
  const [filter, setFilter] = useState<'all' | 'running' | 'installed' | 'history'>('all');
  const [selected, setSelected] = useState<any | null>(null);
  const { data: idents } = useQuery<any[]>('identity.list', {}, { interval: 15_000 });
  const identOf = (type: string) => (idents ?? []).find((i) => i.agent_type === type) ?? null;
  if (!agents) return queryGate(aq);
  const rows = agents.filter((a) => filter === 'all' || (filter === 'running' ? a.running : filter === 'installed' ? a.installed : a.last_seen > 0));
  const roots = (type: string) => (sys?.tracked_roots ?? []).filter((r: any) => r.adapter_id === type);

  return (
    <>
      <div className="stats" style={{ marginBottom: 14 }}>
        <Stat label={t('pg.agents.running_now')} value={agents.filter((a) => a.running).length} />
        <Stat label={t('pg.agents.installed')} value={agents.filter((a) => a.installed).length} />
        <Stat label={t('pg.agents.observed_historically')} value={agents.filter((a) => a.last_seen > 0).length} />
        <Stat label={t('pg.agents.untrusted')} value={agents.filter((a) => a.trust === 'untrusted').length} />
      </div>
      <div className="toolbar">
        <Segmented label={t('pg.agents.agent_filter')} value={filter} onChange={setFilter} options={[{ id: 'all', label: t('pg.agents.all') }, { id: 'running', label: t('pg.agents.running_2') }, { id: 'installed', label: t('pg.agents.installed_2') }, { id: 'history', label: t('pg.agents.observed') }]} />
        <div className="grow" />
        <button className="btn" onClick={async () => { await invoke('maintenance.rediscover'); await refetch(); }}>{t('pg.agents.rescan_installed_agents')}</button>
      </div>
      <div className="card">
        {rows.length === 0 ? <Empty title={t('pg.agents.no_agents_match')}>{t('pg.agents.installed_agents_are_discovered_from')}<p><button className="btn sm primary" onClick={() => setFilter('all')}>{t('cta.show_all')}</button></p></Empty> : (
          <table className="table">
            <thead><tr><th>{t('pg.agents.agent')}</th><th>{t('pg.agents.status')}</th><th>{t('pg.agents.runtime')}</th><th>{t('pg.agents.version')}</th><th>{t('pg.agents.identity')}</th><th>{t('pg.agents.processes')}</th><th>{t('pg.agents.sessions')}</th><th>{t('pg.agents.last_activity')}</th><th style={{ width: 140 }}>{t('pg.agents.risk_24h')}</th><th>{t('pg.agents.trust')}</th></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.agent_id} {...openRow(() => setSelected(a))} aria-selected={selected?.agent_id === a.agent_id}>
                  <td><AgentChip type={a.agent_type} />{a.meta?.sdk && <span className="badge" style={{ marginLeft: 6 }} title={t('pg.agents.sdk_title', { version: a.version ? `, ${a.version}` : '' })}>{t('pg.agents.sdk_badge')}</span>}</td>
                  <td>{a.running ? <span className="chip"><span className="dot" />{t('pg.agents.running')}</span> : a.installed ? <span className="dim">{t('pg.agents.installed')}</span> : <span className="muted">{t('pg.agents.not_running')}</span>}</td>
                  <td className="dim">{a.runtime}</td>
                  <td className="mono dim">{a.version ?? '—'}</td>
                  <td><IdentityBadge ident={identOf(a.agent_type)} /></td>
                  <td className="num">{roots(a.agent_type).map((r: any) => r.pid).join(', ') || '—'}</td>
                  <td className="num">{a.session_count}</td>
                  <td className="dim">{a.last_seen ? fmtAgo(a.last_seen) : '—'}</td>
                  <td><RiskMeter score={a.risk_score} /></td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <select className="input" value={a.trust} aria-label={t('pg.agents.trust_for', { name: a.display_name })} onChange={async (e) => { await mutate('agent.trust', { agent_id: a.agent_id, trust: e.target.value }); await refetch(); }}>
                      <option value="unknown">{t('pg.agents.unreviewed')}</option><option value="trusted">{t('pg.agents.trusted')}</option><option value="untrusted">{t('pg.agents.untrusted')}</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {selected && <AgentDrawer agent={selected} ident={identOf(selected.agent_type)} roots={roots(selected.agent_type)} onClose={() => setSelected(null)} nav={nav} />}
    </>
  );
}

/** Item 13: verified badge for signed agents, warning for anything else (colour, icon and text). */
export function IdentityBadge({ ident }: { ident: any | null }) {
  if (!ident) return <span className="muted" title={t('pg.agents.not_verified_yet_identity_is_checked')}>{t('pg.agents.not_checked')}</span>;
  const ok = ident.signature_status === 'valid';
  const label = ok ? t('pg.agents.verified') : ident.signature_status === 'unsigned' ? t('pg.agents.unsigned') : ident.signature_status === 'broken' ? t('pg.agents.signature_broken') : t('pg.agents.unexpected_publisher');
  return <span className={`badge ${ok ? '' : 'untrusted'}`} title={ident.detail}><span aria-hidden="true">{ok ? '✓' : '!'}</span> {label}</span>;
}

function IdentityPanel({ agent, ident }: { agent: any; ident: any | null }) {
  const { data: history } = useQuery<any[]>('identity.list', { agent_type: agent.agent_type });
  const { data: exceptions, refetch } = useQuery<any[]>('identity.exceptions', null);
  const [reason, setReason] = useState('');
  const [days, setDays] = useState(7);
  const [msg, setMsg] = useState<string | null>(null);
  const mine = (exceptions ?? []).filter((x) => x.agent_type === agent.agent_type);
  const act = async (fn: () => Promise<unknown>) => { try { await fn(); setMsg(null); } catch (e) { setMsg(String((e as Error).message)); } await refetch(); };
  return (
    <>
      <div className="section-title">{t('pg.agents.identity')}</div>
      <dl className="kv">
        <dt>{t('pg.agents.status')}</dt><dd><IdentityBadge ident={ident} /></dd>
        <dt>{t('pg.agents.publisher')}</dt><dd>{ident?.publisher ?? '—'}</dd>
        <dt>{t('pg.agents.certificate')}</dt><dd className="mono">{ident?.cert_sha256 ?? '—'}</dd>
        <dt>{t('pg.agents.binary_sha_256')}</dt><dd className="mono ellipsis" title={ident?.binary_sha256 ?? ''}>{ident?.binary_sha256 ?? '—'}</dd>
        <dt>{t('pg.agents.detail')}</dt><dd>{ident?.detail ?? '—'}</dd>
        <dt>{t('pg.agents.first_seen_on')}</dt><dd className="mono">{history?.at(-1)?.first_seen_device ?? '—'}</dd>
      </dl>
      {history && history.length > 1 && <details><summary>{t('pg.agents.version_history', { n: history.length })}</summary>
        <table className="table"><tbody>{history.map((h) => <tr key={h.binary_sha256}><td className="mono">{h.version ?? '—'}</td><td>{h.signature_status}</td><td className="mono ellipsis" style={{ maxWidth: 160 }}>{h.binary_sha256.slice(0, 16)}</td><td className="dim">{fmtAgo(h.last_verified)}</td></tr>)}</tbody></table></details>}
      {ident && ident.signature_status !== 'valid' && (
        <div className="grid" style={{ gap: 6, marginTop: 8 }}>
          <div className="dim">{t('pg.agents.exceptions_let_this_agent_run_while')}</div>
          <input className="input" aria-label={t('pg.agents.exception_reason')} placeholder={t('pg.agents.reason_required')} value={reason} onChange={(e) => setReason(e.target.value)} />
          <div className="toolbar"><select className="input" aria-label={t('pg.agents.expiry')} value={days} onChange={(e) => setDays(Number(e.target.value))}>{[1, 7, 30, 90].map((d) => <option key={d} value={d}>{d === 1 ? t('pg.agents.day') : t('pg.agents.days', { n: d })}</option>)}</select>
            <button className="btn sm" disabled={!reason.trim()} onClick={() => void act(async () => { await invoke('identity.exception_request', { agent_type: agent.agent_type, reason, days }); setReason(''); })}>{t('pg.agents.request_exception')}</button></div>
          {msg && <div className="banner warn" role="alert" style={{ margin: 0 }}>{msg}</div>}
        </div>
      )}
      {mine.map((x) => (
        <div key={x.exception_id} className="explain-factor"><span>{x.status} {t('pg.agents.expires')} {fmtDateTime(x.expires_at)}</span><span className="dim">{x.reason}</span>
          {x.status === 'pending' && <span><button className="btn sm" onClick={() => void act(() => invoke('identity.exception_decide', { exception_id: x.exception_id, approve: true }))}>{t('pg.agents.approve')}</button> <button className="btn sm ghost" onClick={() => void act(() => invoke('identity.exception_decide', { exception_id: x.exception_id, approve: false }))}>{t('pg.agents.deny')}</button></span>}</div>
      ))}
    </>
  );
}

function AgentDrawer({ agent, ident, roots, onClose, nav }: { agent: any; ident: any | null; roots: any[]; onClose: () => void; nav: PageProps['nav'] }) {
  const { data: sessions } = useQuery<any[]>('sessions', { agent_id: agent.agent_id, limit: 50 });
  const { data: dets } = useQuery<Detection[]>('detections', { agent_id: agent.agent_id, limit: 20, min_severity: 'LOW' });
  return (
    <Drawer title={agent.display_name} onClose={onClose} actions={<button className="btn sm" onClick={() => nav('graph', { agent_id: agent.agent_id })}>{t('pg.agents.view_graph')}</button>}>
      <dl className="kv">
        <dt>{t('pg.agents.agent_id')}</dt><dd className="mono">{agent.agent_id}</dd>
        <dt>{t('pg.agents.runtime')}</dt><dd>{agent.runtime}</dd>
        <dt>{t('pg.agents.executable')}</dt><dd className="mono">{agent.executable ?? '—'}</dd>
        <dt>{t('pg.agents.first_seen')}</dt><dd>{agent.last_seen ? fmtDateTime(agent.first_seen) : '—'}</dd>
        <dt>{t('pg.agents.install_paths')}</dt><dd className="mono">{(agent.meta.install_paths ?? []).join('\n') || '—'}</dd>
        <dt>{t('pg.agents.capabilities')}</dt><dd style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>{(agent.meta.capabilities ?? []).map((c: string) => <span key={c} className="badge">{c}</span>)}</dd>
      </dl>
      <IdentityPanel agent={agent} ident={ident} />
      <div className="section-title">{t('pg.agents.live_processes')}</div>
      {roots.length ? roots.map((r) => (
        <div key={r.pid} className="dim" style={{ marginBottom: 4 }}><span className="mono">{t('ui.pid', { pid: r.pid })}</span> · {r.name} · {t('pg.agents.child_processes', { n: r.descendants })} {r.cwd && <>· <span className="mono">{r.cwd}</span></>}</div>
      )) : <div className="muted">{t('pg.agents.not_running')}</div>}
      <div className="section-title">{t('pg.agents.recent_sessions')}</div>
      <table className="table">
        <tbody>
          {(sessions ?? []).slice(0, 15).map((s) => (
            <tr key={s.session_id} {...openRow(() => nav('sessions', { id: s.session_id }))}>
              <td className="mono ellipsis" style={{ maxWidth: 200 }}>{s.session_id}</td><td className="dim">{fmtAgo(s.last_activity)}</td><td className="num">{s.event_count}</td><td style={{ width: 110 }}><RiskMeter score={s.risk_score} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="section-title">{t('pg.agents.recent_detections')}</div>
      {(dets ?? []).map((d) => (
        <div key={d.detection_id} className="explain-factor"><span><SevBadge s={d.severity} /> {d.rule_name}</span><span className="muted">{fmtAgo(d.timestamp)}</span><span className="mono muted ellipsis" style={{ gridColumn: '1 / -1' }}>{d.evidence[0]}</span></div>
      ))}
      {dets?.length === 0 && <div className="muted">{t('pg.agents.none')}</div>}
    </Drawer>
  );
}

export function SessionsPage({ nav, from, route }: PageProps) {
  const [activeP, setActiveP] = useUrlParam('active');
  const activeOnly = activeP === '1';
  const setActiveOnly = (v: boolean) => setActiveP(v ? '1' : '');
  const [search, setSearch] = useUrlParam('search');
  const [sort, setSort] = useUrlChoice<'activity' | 'risk' | 'events'>('sort', ['activity', 'risk', 'events'], 'activity');
  const { data } = useQuery<any[]>('sessions', { active_since: from, limit: 2000 }, { interval: 5000 });
  const rows = useMemo(() => {
    const q = search.toLowerCase();
    const r = (data ?? []).filter((s) => (!activeOnly || (!s.ended_at && Date.now() - s.last_activity < 15 * 60_000))
      && (!route.params.agent_type || s.agent_type === route.params.agent_type)
      && (!q || s.session_id.toLowerCase().includes(q) || (s.workspace ?? '').toLowerCase().includes(q) || agentName(s.agent_type).toLowerCase().includes(q)));
    return r.sort((a, b) => sort === 'risk' ? b.risk_score - a.risk_score : sort === 'events' ? b.event_count - a.event_count : b.last_activity - a.last_activity);
  }, [data, activeOnly, search, sort, route.params.agent_type]);

  return (
    <>
      <div className="toolbar">
        <SearchInput value={search} onChange={setSearch} placeholder={t('pg.agents.session_workspace_or_agent')} />
        <label className="chip"><Switch checked={activeOnly} onChange={setActiveOnly} label={t('pg.agents.active_only')} />{t('pg.agents.active_only')}</label>
        <div className="grow" />
        <span className="muted">{t('pg.agents.sort')}</span>
        <Segmented label={t('pg.agents.sort')} value={sort} onChange={setSort} options={[{ id: 'activity', label: t('pg.agents.recent') }, { id: 'risk', label: t('pg.agents.risk_2') }, { id: 'events', label: t('pg.agents.events_2') }]} />
      </div>
      <div className="card" style={{ overflow: 'auto', maxHeight: 'calc(100vh - 150px)' }}>
        {rows.length === 0 ? <Empty title={t('pg.agents.no_sessions_in_range')}><p><button className="btn sm primary" onClick={() => nav('settings', { tab: 'integrations' })}>{t('cta.connect_agent')}</button></p></Empty> : (
          <table className="table">
            <thead><tr><th>{t('pg.agents.agent')}</th><th>{t('pg.agents.session')}</th><th>{t('pg.agents.workspace')}</th><th>{t('pg.agents.started')}</th><th>{t('pg.agents.duration')}</th><th>{t('pg.agents.events')}</th><th>{t('pg.agents.status')}</th><th style={{ width: 150 }}>{t('pg.agents.risk')}</th></tr></thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.session_id} {...openRow(() => nav('sessions', { id: s.session_id }))}>
                  <td><AgentChip type={s.agent_type} /></td>
                  <td className="mono ellipsis" style={{ maxWidth: 220 }} title={s.session_id}>{s.session_id}</td>
                  <td className="mono ellipsis dim" style={{ maxWidth: 260 }} title={s.workspace ?? ''}>{s.workspace ?? '—'}</td>
                  <td className="dim">{fmtDateTime(s.started_at)}</td>
                  <td className="num dim">{fmtDuration((s.ended_at ?? s.last_activity) - s.started_at)}</td>
                  <td className="num">{fmtNum(s.event_count)}</td>
                  <td>{s.ended_at ? <span className="muted">{t('pg.agents.ended')}</span> : Date.now() - s.last_activity < 15 * 60_000 ? <span className="chip"><span className="dot" />{t('pg.agents.active')}</span> : <span className="dim">{t('pg.agents.idle')}</span>}</td>
                  <td><RiskMeter score={s.risk_score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

const TYPE_GROUPS: Record<string, string[]> = {
  commands: ['command_execution', 'process_started'],
  files: ['file_read', 'file_modified', 'file_created', 'file_deleted', 'directory_access'],
  tools: ['tool_call', 'tool_result', 'mcp_call', 'mcp_server_activity'],
  network: ['network_connection_metadata'],
  security: ['security_detection', 'policy_violation', 'approval_requested', 'approval_denied', 'approval_granted'],
};

export function SessionDetailPage({ route, nav }: PageProps) {
  const id = route.params.id!;
  const sq = useQuery<{ session: any; detections: Detection[] }>('session', { id }, { interval: 5000 });
  const data = sq.data;
  const { data: events } = useQuery<EventRow[]>('events', { session_id: id, order: 'asc', limit: 5000 }, { interval: 5000 });
  const [replay, setReplay] = useState(route.params.replay === '1');
  if (!data) return queryGate(sq);
  if (!data.session) return <Empty title={t('pg.agents.session_not_found')}>{t('pg.agents.it_may_have_been_removed')}<p><button className="btn sm primary" onClick={() => nav('sessions')}>{t('cta.back_sessions')}</button></p></Empty>;
  const s = data.session;
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="stats">
        <Stat label={t('pg.agents.agent')} value={<span style={{ fontSize: 16 }}><AgentChip type={s.agent_type} /></span>} hint={s.pid ? `pid ${s.pid}` : undefined} />
        <Stat label={t('pg.agents.started')} value={<span style={{ fontSize: 16 }}>{fmtDateTime(s.started_at)}</span>} hint={s.ended_at ? `ended ${fmtAgo(s.ended_at)}` : `active ${fmtAgo(s.last_activity)}`} />
        <Stat label={t('pg.agents.duration')} value={fmtDuration((s.ended_at ?? s.last_activity) - s.started_at)} />
        <Stat label={t('pg.agents.events')} value={fmtNum(s.event_count)} />
        <Stat label={t('pg.agents.detections')} value={data.detections.filter((d) => d.severity !== 'INFO').length} />
        <Stat label={t('pg.agents.risk_score')} value={Math.round(s.risk_score)} hint={s.risk?.level} tone={s.risk?.level && s.risk.level !== 'none' ? s.risk.level.toUpperCase() : undefined} />
      </div>
      <div className="grid cols-3" style={{ alignItems: 'start' }}>
        <Card title={t('pg.agents.timeline')} sub={<span className="mono">{id}</span>} className="span-2"
          right={<><KillControls session={s} /><button className="btn sm" onClick={() => nav('graph', { session_id: id })}>{t('pg.agents.graph')}</button><button className="btn sm" onClick={() => void invoke('export.events', { query: { session_id: id }, format: 'jsonl' })}>{t('pg.agents.export')}</button></>}>
          {s.workspace && <div className="dim mono" style={{ marginBottom: 10 }}>{s.workspace}</div>}
          <Timeline events={events ?? []} nav={nav} />
        </Card>
        <RiskExplanation risk={s.risk} detections={data.detections} />
      </div>
      <Card title={t('chain.title')} sub={t('chain.sub')} right={<button className="btn sm" aria-pressed={replay} onClick={() => setReplay(!replay)}>{replay ? t('chain.title') : t('replay.title')}</button>}>
        {!events ? <Skeleton rows={3} /> : replay ? <ReplayPlayer events={events as any} onOpenEvent={(e) => nav('timeline', { event_id: e })} /> : <AttackChainView events={events as any} onOpenEvent={(e) => nav('timeline', { event_id: e })} title={t('pg.agents.chain_of_session', { title: t('chain.title'), id })} />}
      </Card>
      <SessionExtras session={s} />
    </div>
  );
}

export function RiskExplanation({ risk, detections }: { risk: any; detections: Detection[] }) {
  const [open, setOpen] = useState<Detection | null>(null);
  if (!risk?.factors) return <Card title={t('pg.agents.risk_explanation')}><div className="muted">{t('pg.agents.no_risk_factors_observed_nothing')}</div></Card>;
  const dims = Object.entries(risk.dimensions as Record<string, number>).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  return (
    <Card title={t('pg.agents.risk_explanation')} sub={`score ${risk.score} · ${risk.level}`}>
      <div className="dim" style={{ fontSize: 12, marginBottom: 10 }}>{risk.formula}</div>
      <div className="section-title" style={{ marginTop: 0 }}>{t('pg.agents.dimensions')}</div>
      {dims.map(([d, v]) => <div key={d} style={{ display: 'grid', gridTemplateColumns: '110px 1fr', gap: 8, alignItems: 'center', marginBottom: 4 }}><span className="dim">{DIM_LABEL[d] ?? d}</span><RiskMeter score={v} /></div>)}
      <div className="section-title">{t('pg.agents.contributing_factors')}</div>
      {risk.factors.map((f: any) => {
        const det = detections.find((d) => d.detection_id === f.detection_id);
        return (
          <div key={f.detection_id} className="explain-factor" role="button" tabIndex={0} onClick={() => det && setOpen(det)} onKeyDown={(e) => e.key === 'Enter' && det && setOpen(det)} style={{ cursor: 'default' }}>
            <span style={{ display: 'flex', gap: 6, alignItems: 'center', minWidth: 0 }}><SevBadge s={f.severity} /><span className="ellipsis">{f.rule_name}</span></span>
            <span className="num" title={t('pg.agents.points_contributed_before_rank_decay')}>+{f.points}</span>
            <span className="muted" style={{ gridColumn: '1 / -1', fontSize: 11.5 }}>{t('pg.agents.factor_line', { kind: f.classification.replace('_', ' '), pct: Math.round(f.confidence * 100), dimension: DIM_LABEL[f.dimension] ?? f.dimension })}{f.multiplier && ` · ${t('pg.agents.factor_data', { label: f.data_label, n: f.multiplier })}`}</span>
            {f.evidence?.[0] && <span className="mono muted ellipsis" style={{ gridColumn: '1 / -1' }} title={f.evidence[0]}>{f.evidence[0]}</span>}
          </div>
        );
      })}
      {open && <DetectionDrawer d={open} onClose={() => setOpen(null)} />}
    </Card>
  );
}

export function DetectionDrawer({ d, onClose, extra }: { d: Detection; onClose: () => void; extra?: React.ReactNode }) {
  const { data: ev } = useQuery<EventRow | null>('event', { id: d.event_id });
  return (
    <Drawer title={d.rule_name} onClose={onClose}>
      <dl className="kv">
        <dt>{t('pg.agents.severity')}</dt><dd><SevBadge s={d.severity} /> <span className="muted">{t('pg.agents.confidence', { n: Math.round(d.confidence * 100) })}</span></dd>
        <dt>{t('pg.agents.classification')}</dt><dd>{d.classification === 'observation' ? t('pg.agents.observation_fact_not_a_finding') : d.classification === 'policy_violation' ? t('pg.agents.confirmed_policy_violation') : t('pg.agents.suspicious_indicator_requires_review')}</dd>
        <dt>{t('pg.agents.reason')}</dt><dd>{d.reason}</dd>
        <dt>{t('pg.agents.recommended_action')}</dt><dd>{d.recommended_action}</dd>
        <dt>{t('pg.agents.rule')}</dt><dd className="mono">{d.rule_id}</dd>
        <dt>{t('pg.agents.risk_dimension')}</dt><dd>{DIM_LABEL[d.dimension]}</dd>
        <dt>{t('pg.agents.agent')}</dt><dd><AgentChip type={d.agent_type} /></dd>
        <dt>{t('pg.agents.time')}</dt><dd>{fmtDateTime(d.timestamp)}</dd>
        <dt>{t('pg.agents.detection_id')}</dt><dd className="mono">{d.detection_id}</dd>
      </dl>
      <div className="section-title">{t('pg.agents.evidence')}</div>
      {d.evidence.map((e, i) => <pre key={i} className="json" style={{ marginBottom: 6 }}>{e}</pre>)}
      {d.related_event_ids.length > 0 && <><div className="section-title">{t('pg.agents.related_events')}</div><div className="mono dim">{d.related_event_ids.join('\n')}</div></>}
      <div className="section-title">{t('pg.agents.triggering_event')}</div>
      {ev ? <pre className="json">{JSON.stringify(ev, null, 2)}</pre> : <div className="muted">{t('pg.agents.event_no_longer_retained')}</div>}
      {extra}
    </Drawer>
  );
}

export function Timeline({ events, nav }: { events: EventRow[]; nav: PageProps['nav'] }) {
  const [group, setGroup] = useState('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [inspect, setInspect] = useState<EventRow | null>(null);
  const [cursor, setCursor] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => {
    const q = search.toLowerCase();
    return events.filter((e) => (group === 'all' || TYPE_GROUPS[group]!.includes(e.event_type)) && (!q || (e.summary ?? '').toLowerCase().includes(q) || e.event_type.includes(q)));
  }, [events, group, search]);
  const byId = useMemo(() => new Map(events.map((e) => [e.event_id, e])), [events]);
  const callIds = useMemo(() => new Set(events.filter((e) => e.event_type !== 'tool_result' && e.correlation_id).map((e) => e.correlation_id)), [events]);
  // Children (tool results, detections) indent under the call or event they correlate to.
  const depth = (e: EventRow) => (e.correlation_id && (byId.has(e.correlation_id) || (e.event_type === 'tool_result' && callIds.has(e.correlation_id))) ? 1 : 0);

  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => setCursor((c) => {
      const next = (c ?? -1) + 1;
      if (next >= filtered.length - 1) { setPlaying(false); return filtered.length - 1; }
      return next;
    }), 350);
    return () => clearInterval(t);
  }, [playing, filtered.length]);
  useEffect(() => {
    if (cursor == null || !listRef.current) return;
    listRef.current.querySelector(`[data-idx="${cursor}"]`)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }, [cursor]);

  const shown = filtered.slice(0, 2000);
  return (
    <>
      <div className="toolbar">
        <Segmented label={t('pg.agents.event_group')} value={group} onChange={setGroup} options={[{ id: 'all', label: t('pg.agents.all') }, { id: 'commands', label: t('pg.agents.commands') }, { id: 'files', label: t('pg.agents.files') }, { id: 'tools', label: t('pg.agents.tools') }, { id: 'network', label: t('pg.agents.network') }, { id: 'security', label: t('pg.agents.security') }]} />
        <SearchInput value={search} onChange={setSearch} placeholder={t('pg.agents.search_timeline')} />
      </div>
      <div className="replay" style={{ marginBottom: 10 }}>
        <button className="btn sm" onClick={() => { if (cursor == null || cursor >= filtered.length - 1) setCursor(-1); setPlaying(!playing); }}>{playing ? t('pg.agents.pause_replay') : t('pg.agents.replay')}</button>
        <input type="range" min={0} max={Math.max(0, filtered.length - 1)} value={cursor ?? filtered.length - 1} onChange={(e) => { setPlaying(false); setCursor(Number(e.target.value)); }} aria-label={t('pg.agents.replay_position')} />
        <span className="muted num" style={{ minWidth: 140, textAlign: 'right' }}>{cursor != null && filtered[cursor] ? fmtTimeMs(filtered[cursor]!.timestamp) : `${filtered.length} events`}</span>
        {cursor != null && <button className="btn ghost sm" onClick={() => { setCursor(null); setPlaying(false); }}>{t('pg.agents.show_all')}</button>}
      </div>
      <div className="tl" ref={listRef} style={{ maxHeight: 'calc(100vh - 360px)', overflow: 'auto', paddingRight: 4 }}>
        {shown.length === 0 && <Empty title={t('pg.agents.no_events')}><p><button className="btn sm primary" onClick={() => { setGroup('all'); setSearch(''); }}>{t('cta.show_all')}</button></p></Empty>}
        {shown.map((e, i) => {
          const isOpen = expanded.has(e.event_id);
          const alert = e.event_type === 'security_detection' || e.event_type === 'policy_violation';
          const d = depth(e);
          const color = alert ? `var(--sev-${e.severity.toLowerCase()})` : seriesColor(Object.keys(TYPE_GROUPS).find((g) => TYPE_GROUPS[g]!.includes(e.event_type)) ?? 'other', 'group');
          return (
            <div key={e.event_id} className="tl-row" data-idx={i}>
              <span className="time">{fmtTimeMs(e.timestamp)}</span>
              <span className="tl-rail"><span className="tl-node" style={{ background: color }} /></span>
              <div style={{ paddingLeft: d * 22 }}>
                <button className={`tl-card ${alert ? 'alert' : ''} ${cursor != null && i > cursor ? 'future' : ''}`} aria-expanded={isOpen}
                  onClick={() => setExpanded((x) => { const n = new Set(x); if (n.has(e.event_id)) n.delete(e.event_id); else n.add(e.event_id); return n; })}>
                  <div className="tl-head">
                    <span className="type">{TYPE_LABEL[e.event_type] ?? e.event_type}</span>
                    {e.severity !== 'INFO' && <SevBadge s={e.severity} />}
                    {e.security_labels?.includes('untrusted_input') && <span className="badge untrusted"><span aria-hidden="true">!</span> {t('pg.agents.untrusted_input')}</span>}
                    {e.security_labels?.filter((l) => l.startsWith('package:')).map((l) => <span key={l} className={`badge pkg-${l.slice(8)}`}><span aria-hidden="true">{l === 'package:block' ? '×' : '!'}</span> {t('pg.agents.package', { state: l.slice(8) })}</span>)}
                    <span className="sum mono ellipsis">{e.summary}</span>
                    <span className="muted" style={{ marginLeft: 'auto', whiteSpace: 'nowrap', fontSize: 11.5 }}>{e.duration_ms != null ? `${fmtDuration(e.duration_ms)} · ` : ''}{e.source}{e.fidelity === 'inferred' ? ' (inferred)' : ''}</span>
                  </div>
                  {isOpen && (
                    <div style={{ marginTop: 8 }} onClick={(ev) => ev.stopPropagation()}>
                      <pre className="json">{JSON.stringify(e.payload, null, 2)}</pre>
                      <div style={{ display: 'flex', gap: 6, marginTop: 6 }}>
                        <button className="btn sm" onClick={() => setInspect(e)}>{t('pg.agents.inspect_raw_event')}</button>
                        {e.correlation_id && byId.get(e.correlation_id) && <button className="btn sm" onClick={() => setInspect(byId.get(e.correlation_id!)!)}>{t('pg.agents.open_parent_event')}</button>}
                      </div>
                    </div>
                  )}
                </button>
              </div>
            </div>
          );
        })}
        {filtered.length > shown.length && <div className="muted" style={{ padding: 10 }}>{t('pg.agents.showing_first', { shown: shown.length, total: filtered.length })}</div>}
      </div>
      {inspect && <EventInspector event={inspect} onClose={() => setInspect(null)} onOpenSession={(sid) => nav('sessions', { id: sid })} onFilterCorrelation={(c) => nav('timeline', { correlation_id: c })} />}
    </>
  );
}
