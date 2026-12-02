// Live activity feed (item 53): virtualised stream filtered by agent, severity and text, with pause that keeps
// buffering ("124 new events"), auto-pause on scroll, group by session, a shareable URL, saved views, CSV and JSON
// export, a rate cap with a sampling notice, and a side panel with the actions an analyst needs.
import { useEffect, useMemo, useRef, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { useQuery, useStream, agentName, fmtTimeMs, TYPE_LABEL, SEVERITIES, sevRank, type EventRow } from '../lib.ts';
import { SevBadge, AgentChip, EventInspector, VirtualList, SearchInput, Segmented, Empty, ipcMessage } from '../ui.tsx';
import { LiveIndicator, SavedViews, StateView, Skeleton, useConfirm, toCsv, toJson, saveFile, stamp, t, type SavedView, type StringKey } from '../ui.tsx';
import { invoke } from '../lib.ts';
import type { Severity } from '../../core/schema.ts';

const LIVE_CAP = 5000;
/** At most this many rows are rendered per stream batch (about one second); the rest are counted, not drawn. */
const BATCH_CAP = 200;
const VIEWS_KEY = 'ct.live.views';
const DECISION_TEXT: Record<string, StringKey | ''> = { allow: 'live.decision.allow', deny: 'live.decision.deny', ask: 'live.decision.ask', none: '' };
const loadViews = (): SavedView[] => { try { return JSON.parse(localStorage.getItem(VIEWS_KEY) ?? '[]'); } catch { return []; } };

interface Row { key: string; e: EventRow; count: number; sev: Severity }

export function LivePage({ nav, route }: PageProps) {
  const [events, setEvents] = useState<EventRow[]>([]);
  const [paused, setPaused] = useState(false);
  const [autoPaused, setAutoPaused] = useState(false);
  const buffer = useRef<EventRow[]>([]);
  const [buffered, setBuffered] = useState(0);
  const [sampled, setSampled] = useState(0);
  const [search, setSearch] = useState(route.params.search ?? '');
  const [minSev, setMinSev] = useState<Severity>((SEVERITIES as string[]).includes(route.params.sev ?? '') ? (route.params.sev as Severity) : 'INFO');
  const [agent, setAgent] = useState(route.params.agent ?? 'all');
  const [group, setGroup] = useState(route.params.group === '1');
  const [selected, setSelected] = useState<EventRow | null>(null);
  const [rate, setRate] = useState<number[]>([]);
  const [views, setViews] = useState<SavedView[]>(loadViews);
  const [msg, setMsg] = useState<string | null>(null);
  const confirm = useConfirm();
  const initial = useQuery<EventRow[]>('events', { limit: 300 });
  const base = events.length ? events : initial.data ?? [];
  const isPaused = paused || autoPaused;

  // the filters are the page URL (replaceState: no history entry per keystroke), so a view can be shared
  useEffect(() => {
    const q = new URLSearchParams();
    if (search) q.set('search', search);
    if (agent !== 'all') q.set('agent', agent);
    if (minSev !== 'INFO') q.set('sev', minSev);
    if (group) q.set('group', '1');
    history.replaceState(null, '', `#/live${q.size ? `?${q}` : ''}`);
  }, [search, agent, minSev, group]);

  useStream((b) => {
    setRate((r) => [...r.slice(-59), b.events.length]);
    const fresh = [...b.events].reverse();
    const kept = fresh.slice(0, BATCH_CAP);
    if (fresh.length > BATCH_CAP) setSampled((n) => n + fresh.length - BATCH_CAP);
    if (isPaused) { buffer.current = [...kept, ...buffer.current].slice(0, LIVE_CAP); setBuffered(buffer.current.length); return; }
    setEvents((prev) => [...kept, ...(prev.length ? prev : initial.data ?? [])].slice(0, LIVE_CAP));
  });
  const resume = () => {
    setPaused(false); setAutoPaused(false);
    if (buffer.current.length) { const add = buffer.current; buffer.current = []; setBuffered(0); setEvents((prev) => [...add, ...(prev.length ? prev : initial.data ?? [])].slice(0, LIVE_CAP)); }
  };

  const agents = useMemo(() => [...new Set(base.map((e) => e.agent_type))], [base]);
  const filtered = useMemo(() => {
    const q = search.toLowerCase();
    const seen = new Set<string>(); // the stream can repeat events already in the first page: one row per event id
    return base.filter((e) => !seen.has(e.event_id) && (seen.add(e.event_id), true)).filter((e) => sevRank(e.severity) >= sevRank(minSev) && (agent === 'all' || e.agent_type === agent)
      && (!q || (e.summary ?? '').toLowerCase().includes(q) || e.event_type.includes(q) || (e.session_id ?? '').includes(q) || (e.user_id ?? '').toLowerCase().includes(q)));
  }, [base, search, minSev, agent]);
  const rows: Row[] = useMemo(() => {
    if (!group) return filtered.map((e) => ({ key: e.event_id, e, count: 1, sev: e.severity }));
    const m = new Map<string, Row>();
    for (const e of filtered) {
      const k = e.session_id ?? `none:${e.event_id}`;
      const r = m.get(k);
      if (r) { r.count++; if (sevRank(e.severity) > sevRank(r.sev)) r.sev = e.severity; } else m.set(k, { key: k, e, count: 1, sev: e.severity });
    }
    return [...m.values()];
  }, [filtered, group]);

  const exportRows = async (fmt: 'csv' | 'json') => {
    const cols = [
      { header: 'time', value: (e: EventRow) => new Date(e.timestamp).toISOString() }, { header: 'severity', value: (e: EventRow) => e.severity }, { header: 'agent', value: (e: EventRow) => e.agent_type },
      { header: 'user', value: (e: EventRow) => e.user_id }, { header: 'event_type', value: (e: EventRow) => e.event_type }, { header: 'summary', value: (e: EventRow) => e.summary },
      { header: 'decision', value: (e: EventRow) => e.decision }, { header: 'risk', value: (e: EventRow) => Math.round(e.risk_score) }, { header: 'session', value: (e: EventRow) => e.session_id },
    ];
    await saveFile(`live-feed-${stamp()}.${fmt}`, fmt === 'csv' ? toCsv(filtered, cols) : toJson(filtered.map((e) => ({ event_id: e.event_id, timestamp: e.timestamp, severity: e.severity, agent_type: e.agent_type, user_id: e.user_id, event_type: e.event_type, summary: e.summary, decision: e.decision, risk_score: e.risk_score, session_id: e.session_id }))), fmt === 'csv' ? 'text/csv' : 'application/json');
  };
  const kill = async (e: EventRow) => {
    if (!e.session_id) return;
    const reason = await confirm.ask({ title: t('incident.kill_title'), impact: [t('incident.kill_impact1', { id: e.session_id })], typedConfirmation: 'KILL', reasonRequired: true, confirmLabel: t('incident.kill'), destructive: true });
    if (reason == null) return;
    try { await invoke('session.kill', { session_id: e.session_id, reason, confirm: true }); setMsg(t('incident.killed')); setSelected(null); } catch (err) { setMsg(ipcMessage(err)); }
  };
  const host = selected ? String((selected.payload as any)?.host ?? '') : '';
  const saveView = async (v: Omit<SavedView, 'id'>) => { const n = [...views, { ...v, id: `v${Date.now()}` }]; setViews(n); localStorage.setItem(VIEWS_KEY, JSON.stringify(n)); };
  const removeView = async (id: string) => { const n = views.filter((v) => v.id !== id); setViews(n); localStorage.setItem(VIEWS_KEY, JSON.stringify(n)); };
  const applyView = (v: SavedView | undefined) => { if (!v) return; setSearch(v.query); setAgent(v.filters.agent?.[0] ?? 'all'); setMinSev(v.filters.severity?.[v.filters.severity.length - 1] ?? 'INFO'); };

  if (initial.error && !initial.data) return <StateView state={{ kind: 'error', message: initial.error, support_id: `local-${Date.now().toString(36)}`, onRetry: () => { void initial.refetch(); } }}>{null}</StateView>;
  if (!initial.data && !events.length) return <Skeleton rows={8} />;

  return (
    <>
      <div className="toolbar" role="search" aria-label={t('live.filter_feed')}>
        <LiveIndicator connected paused={isPaused} buffered={buffered} onTogglePause={() => (isPaused ? resume() : setPaused(true))} />
        <SearchInput value={search} onChange={setSearch} placeholder={t('live.filter_ph')} />
        <select className="input" value={agent} onChange={(e) => setAgent(e.target.value)} aria-label={t('live.agent_filter')}>
          <option value="all">{t('live.all_agents')}</option>
          {agents.map((a) => <option key={a} value={a}>{agentName(a)}</option>)}
        </select>
        <Segmented label={t('live.min_sev')} value={minSev} onChange={setMinSev} options={SEVERITIES.map((s) => ({ id: s, label: s === 'INFO' ? t('live.all') : `${t(`severity.${s}`)}+` }))} />
        <button className="btn sm" aria-pressed={group} onClick={() => setGroup(!group)}>{t('live.group')}</button>
        <SavedViews sv={{ list: views, save: saveView, remove: removeView }} current={null} onApply={applyView} capture={() => ({ query: search, filters: { ...(agent !== 'all' ? { agent: [agent] } : {}), ...(minSev !== 'INFO' ? { severity: [minSev] } : {}) }, sort: null })} />
        <div className="grow" />
        <span className="muted num">{rate.length ? t('live.rate', { rate: Math.round((rate.reduce((a, c) => a + c, 0) / rate.length) * 2) }) : ''} · {rows.length.toLocaleString()} {group ? t('live.sessions') : t('live.shown')}</span>
        <button className="btn sm" onClick={() => void exportRows('csv')}>{t('list.export_csv')}</button>
        <button className="btn sm" onClick={() => void exportRows('json')}>{t('list.export_json')}</button>
      </div>
      {sampled > 0 && <div className="banner" role="status">{t('live.sampled', { count: sampled.toLocaleString(), cap: BATCH_CAP })}</div>}
      {msg && <div className="banner" role="status">{msg}</div>}
      <div className="card" style={{ height: 'calc(100vh - 170px)', overflow: 'hidden' }} onScrollCapture={(ev) => {
        const el = ev.target as HTMLElement;
        if (!el.classList?.contains('vlist') || paused) return;
        // scrolling down pauses the feed so rows stop moving under the pointer; back at the top it resumes
        if (el.scrollTop > 60 && !autoPaused) setAutoPaused(true); else if (el.scrollTop <= 60 && autoPaused) resume();
      }}>
        {rows.length === 0 ? (
          <Empty title={search || agent !== 'all' || minSev !== 'INFO' ? t('live.no_match') : t('live.waiting')}>
            {search || agent !== 'all' || minSev !== 'INFO' ? <button className="btn" onClick={() => { setSearch(''); setAgent('all'); setMinSev('INFO'); }}>{t('state.empty.clear_filters')}</button> : t('live.waiting_hint')}
          </Empty>
        ) : (
          <VirtualList items={rows} height="100%" columns="96px 96px 140px 90px 130px minmax(0,1fr) 90px 56px" getKey={(r) => r.key}
            selectedKey={selected && (group ? selected.session_id : selected.event_id)} onSelect={(r) => setSelected(r.e)}
            header={<><span>{t('live.col.time')}</span><span>{t('home.col.severity')}</span><span>{t('home.col.agent')}</span><span>{t('live.col.user')}</span><span>{t('live.col.type')}</span><span>{t('live.col.summary')}</span><span>{t('live.col.decision')}</span><span>{t('live.col.risk')}</span></>}
            row={(r) => (
              <>
                <span className="num muted">{fmtTimeMs(r.e.timestamp)}</span>
                <span>{r.sev !== 'INFO' ? <SevBadge s={r.sev} /> : <span className="muted">{t('severity.INFO')}</span>}</span>
                <span className="ellipsis"><AgentChip type={r.e.agent_type} /></span>
                <span className="ellipsis muted">{r.e.user_id ?? '—'}</span>
                <span className="ellipsis">{TYPE_LABEL[r.e.event_type] ?? r.e.event_type}</span>
                <span className="ellipsis mono" title={r.e.summary ?? ''}>{group ? <strong>{t('live.events', { count: r.count })}</strong> : null} {r.e.summary}</span>
                <span>{DECISION_TEXT[r.e.decision] ? <span className="badge">{t(DECISION_TEXT[r.e.decision] as StringKey)}</span> : <span className="muted">—</span>}</span>
                <span className="num">{Math.round(r.e.risk_score)}</span>
              </>
            )} />
        )}
      </div>
      {selected && (
        <EventInspector event={selected} onClose={() => setSelected(null)} onOpenSession={(id) => nav('sessions', { id })} onFilterCorrelation={(c) => nav('timeline', { correlation_id: c })}
          extra={<div className="toolbar" style={{ margin: '0 0 12px' }}>
            {selected.session_id && <button className="btn sm" onClick={() => nav('sessions', { id: selected.session_id!, replay: '1' })}>{t('live.open_replay')}</button>}
            {selected.session_id && <button className="btn sm danger" onClick={() => void kill(selected)}>{t('incident.kill')}</button>}
            {host && <button className="btn sm" onClick={() => nav('network-control', { host })}>{t('live.block_dest')}</button>}
            <button className="btn sm" onClick={() => nav('gate-policies')}>{t('live.create_exception')}</button>
          </div>} />
      )}
      {confirm.dialog}
    </>
  );
}
