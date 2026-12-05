// Events (live query) and Alerts and incidents. Events page by cursor with server-side filters (GET /v2/events), or
// through POST /v2/query when free text or a session is searched. Alerts are the events at MEDIUM and above shown in the
// three-line pattern. Incidents have no route on this server yet and say so. Live updates come from GET /v2/stream (live.ts) and fall back to polling.
import { useState } from 'react';
import { Drawer, SeverityLabel } from '../../../src/renderer/ui/components.tsx';
import { ct } from '../strings.ts';
import { get, pageOf, post } from '../api.ts';
import { useAsync } from '../hooks.ts';
import { useLive, type LiveState } from '../live.ts';
import { navigate, params, useLocation, useParam } from '../router.ts';
import { RANGES, SEV_ORDER, alertLines, sevRank, summarize, type RangeId } from '../vm/events.ts';
import { ApiFailure, classify } from '../vm/errors.ts';
import type { AgentEvent, Page, QueryResponse, Severity } from '../types.ts';
import { Banner, Field, PageHeader, StateView, TabPanel, Tabs, Time, failureState } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

export function eventCols(): Col<AgentEvent>[] {
  return [
    { id: 'time', header: ct('events.col.time'), cell: (e) => <Time ts={e.timestamp} />, sort: (e) => e.timestamp, exp: (e) => new Date(e.timestamp).toISOString() },
    { id: 'severity', header: ct('events.col.severity'), primary: true, cell: (e) => <SeverityLabel s={e.severity} />, sort: (e) => sevRank(e.severity), exp: (e) => e.severity, search: (e) => e.severity },
    { id: 'agent', header: ct('events.col.agent'), cell: (e) => e.agent_type, sort: (e) => e.agent_type },
    { id: 'type', header: ct('events.col.type'), cell: (e) => e.event_type, sort: (e) => e.event_type },
    { id: 'device', header: ct('events.col.device'), cell: (e) => <span className="mono ellipsis">{e.device_id ?? ''}</span>, sort: (e) => e.device_id },
    { id: 'user', header: ct('events.col.user'), cell: (e) => e.user_id ?? '', sort: (e) => e.user_id },
    { id: 'decision', header: ct('events.col.decision'), cell: (e) => e.decision, sort: (e) => e.decision },
    { id: 'risk', header: ct('events.col.risk'), cell: (e) => <span className="num">{Math.round(e.risk_score)}</span>, sort: (e) => e.risk_score },
    { id: 'summary', header: ct('events.col.summary'), cell: (e) => <span className="ellipsis">{summarize(e)}</span>, exp: (e) => summarize(e), search: (e) => `${summarize(e)} ${e.event_id} ${e.session_id ?? ''}` },
  ];
}

export function AlertLinesView({ e }: { e: AgentEvent }) {
  const a = alertLines(e);
  return (
    <div className="alert-lines">
      <div className="line"><h3>{ct('alerts.what')}</h3><p><SeverityLabel s={e.severity} /> {a.what}</p></div>
      <div className="line"><h3>{ct('alerts.why')}</h3><p>{a.why || ct('alerts.why_none')}</p>
        <ul className="evidence" aria-label={ct('alerts.evidence')}>{a.evidence.map((x) => <li key={x.label}><a href={`/console${x.href}`} onClick={(ev) => { ev.preventDefault(); navigate(x.href); }}>{x.label}</a></li>)}</ul></div>
      <div className="line"><h3>{ct('alerts.next')}</h3>
        <div className="row-actions">{a.next.map((n) => <button key={n.id} className="btn" onClick={() => navigate(n.href)}>{ct(`alerts.next.${n.id}`)}</button>)}</div></div>
    </div>
  );
}

function EventDrawer({ e, onClose }: { e: AgentEvent; onClose: () => void }) {
  return (
    <Drawer title={ct('events.detail')} onClose={onClose}>
      <AlertLinesView e={e} />
      <h3 className="section-title">{ct('detail.json')}</h3>
      <pre className="json">{JSON.stringify(e, null, 2)}</pre>
    </Drawer>
  );
}

/** Live when the stream is open; otherwise the screen refreshes every 15 seconds and says so. Says nothing while connecting. */
function LiveChip({ state }: { state: LiveState }) {
  if (state === 'connecting') return null;
  return state === 'live'
    ? <p className="chip live-on" role="status"><span className="dot-on" aria-hidden />{ct('events.live')}</p>
    : <p className="chip live-off" role="status"><span className="dot-off" aria-hidden />{ct('events.live_poll')}</p>;
}

export function Events() {
  const loc = useLocation();
  const sp = params(loc.search);
  // every filter is a URL parameter (item 53): the page URL is the shareable view
  const [rangeP, setRange] = useParam('range', '24h');
  const range: RangeId = rangeP in RANGES ? (rangeP as RangeId) : '24h';
  const [sev, setSev] = useParam('sev');
  const [agent, setAgent] = useParam('agent');
  const [device, setDevice] = useParam('device');
  const [user, setUser] = useParam('user');
  const [type, setType] = useParam('type');
  const [text, setText] = useParam('q');
  const session = sp.get('session') ?? '';
  const [confirmLarge, setConfirmLarge] = useState(false);
  const [tooLarge, setTooLarge] = useState(false);
  const [open, setOpen] = useState<AgentEvent | null>(null);
  const eventId = sp.get('id');
  const live = useLive('events');
  const one = useAsync(() => (eventId ? get<AgentEvent>(`/v2/events/${encodeURIComponent(eventId)}`) : Promise.resolve(null)), [eventId]);
  const useQuery = text.trim() !== '' || session !== '';
  const load = async (cursor: string | null): Promise<Page<AgentEvent>> => {
    const now = Date.now();
    if (!useQuery) return pageOf<AgentEvent>('/v2/events', { from: now - RANGES[range], to: now, min_severity: sev, agent, device, user, type, limit: 100 })(cursor);
    try {
      const r = await post<QueryResponse>('/v2/query', {
        from: now - RANGES[range], to: now, confirm_large: confirmLarge, limit: 100, ...(cursor ? { cursor } : {}),
        filters: { ...(text.trim() ? { search: text.trim() } : {}), ...(session ? { session_ids: [session] } : {}), ...(sev ? { min_severity: sev } : {}), ...(agent ? { agent_types: [agent] } : {}), ...(device ? { device_ids: [device] } : {}), ...(user ? { user_ids: [user] } : {}), ...(type ? { event_types: [type] } : {}) },
      });
      setTooLarge(false);
      return { items: r.items as AgentEvent[], next_cursor: r.next_cursor };
    } catch (e) {
      if (e instanceof ApiFailure && e.code === 'query_too_large') setTooLarge(true);
      throw e;
    }
  };
  const detail = open ?? one.data;
  return (
    <>
      <PageHeader title={ct('events.title')} />
      <LiveChip state={live.state} />
      <form className="filters" onSubmit={(e) => e.preventDefault()} aria-label={ct('list.filters')}>
        <Field label={ct('events.f.range')}>{(id) => <select id={id} className="input" value={range} onChange={(e) => setRange(e.target.value as RangeId)}>{(Object.keys(RANGES) as RangeId[]).map((r) => <option key={r} value={r}>{ct(`events.range.${r}`)}</option>)}</select>}</Field>
        <Field label={ct('events.f.severity')}>{(id) => <select id={id} className="input" value={sev} onChange={(e) => setSev(e.target.value)}><option value="">{ct('list.filter_all')}</option>{SEV_ORDER.map((s) => <option key={s} value={s}>{ct(`severity.${s}`)}</option>)}</select>}</Field>
        <Field label={ct('events.f.agent')}>{(id) => <input id={id} className="input" value={agent} maxLength={64} onChange={(e) => setAgent(e.target.value)} />}</Field>
        <Field label={ct('events.f.device')}>{(id) => <input id={id} className="input" value={device} maxLength={128} onChange={(e) => setDevice(e.target.value)} />}</Field>
        <Field label={ct('events.f.user')}>{(id) => <input id={id} className="input" value={user} maxLength={200} onChange={(e) => setUser(e.target.value)} />}</Field>
        <Field label={ct('events.f.type')}>{(id) => <input id={id} className="input" value={type} maxLength={64} onChange={(e) => setType(e.target.value)} />}</Field>
        <Field label={ct('events.f.text')}>{(id) => <input id={id} className="input" value={text} maxLength={200} onChange={(e) => { setText(e.target.value); setConfirmLarge(false); }} />}</Field>
        {session && <Field label={ct('events.f.session')}>{(id) => <input id={id} className="input" readOnly value={session} />}</Field>}
      </form>
      {tooLarge && <div className="notice notice-warn" role="alert"><p>{ct('events.too_large')}</p><button className="btn" onClick={() => setConfirmLarge(true)}>{ct('events.run_anyway')}</button></div>}
      <DataList<AgentEvent> name="events" label={ct('events.title')} columns={eventCols()} getKey={(e) => e.event_id} role="analyst"
        deps={[range, sev, agent, device, user, type, text, session, confirmLarge]} refresh={live.tick} load={load} onOpen={setOpen}
        empty={{ title: ct('events.empty.title'), cta: { label: ct('events.empty.cta'), onClick: () => navigate('/events', true) } }} />
      {detail && <EventDrawer e={detail} onClose={() => { setOpen(null); if (eventId) navigate('/events', true); }} />}
    </>
  );
}

export function Alerts() {
  const loc = useLocation();
  const sp = params(loc.search);
  const tab = sp.get('tab') === 'incidents' ? 'incidents' : 'alerts';
  const [sevP, setSev] = useParam('sev', 'HIGH');
  const sev = (['MEDIUM', 'HIGH', 'CRITICAL'].includes(sevP) ? sevP : 'HIGH') as Severity;
  const [open, setOpen] = useState<AgentEvent | null>(null);
  const live = useLive('alerts');
  const tabs = [{ id: 'alerts' as const, label: ct('alerts.tab.alerts') }, { id: 'incidents' as const, label: ct('alerts.tab.incidents') }];
  const cols: Col<AgentEvent>[] = [
    { id: 'time', header: ct('events.col.time'), cell: (e) => <Time ts={e.timestamp} />, sort: (e) => e.timestamp, exp: (e) => new Date(e.timestamp).toISOString() },
    { id: 'severity', header: ct('events.col.severity'), primary: true, cell: (e) => <SeverityLabel s={e.severity} />, sort: (e) => sevRank(e.severity), exp: (e) => e.severity, search: (e) => e.severity },
    { id: 'what', header: ct('alerts.what'), cell: (e) => <span className="ellipsis">{alertLines(e).what}</span>, exp: (e) => alertLines(e).what },
    { id: 'why', header: ct('alerts.why'), cell: (e) => <span className="ellipsis">{alertLines(e).why || ct('alerts.why_none')}</span>, exp: (e) => alertLines(e).why },
    { id: 'device', header: ct('events.col.device'), cell: (e) => <span className="mono ellipsis">{e.device_id ?? ''}</span>, sort: (e) => e.device_id },
  ];
  return (
    <>
      <PageHeader title={ct('alerts.title')} />
      <Tabs tabs={tabs} active={tab} onChange={(t) => navigate(`/alerts?tab=${t}`, true)} />
      <TabPanel id={tab}>
        {tab === 'incidents' ? <StateView state={{ kind: 'unavailable', what: 'unavail.incidents' }}>{null}</StateView> : (
          <>
            <LiveChip state={live.state} />
            <Field label={ct('events.f.severity')}>{(id) => <select id={id} className="input" value={sev} onChange={(e) => setSev(e.target.value)}>{(['MEDIUM', 'HIGH', 'CRITICAL'] as const).map((s) => <option key={s} value={s}>{ct(`severity.${s}`)}</option>)}</select>}</Field>
            <DataList<AgentEvent> name="alerts" label={ct('alerts.tab.alerts')} columns={cols} getKey={(e) => e.event_id} role="analyst" deps={[sev]} refresh={live.tick}
              load={pageOf<AgentEvent>('/v2/events', { min_severity: sev, from: Date.now() - 7 * 86_400_000, limit: 100 })} onOpen={setOpen}
              empty={{ title: ct('alerts.empty.title'), cta: { label: ct('alerts.empty.cta'), onClick: () => navigate('/events') } }} />
          </>
        )}
      </TabPanel>
      {open && <EventDrawer e={open} onClose={() => setOpen(null)} />}
    </>
  );
}
void Banner; void classify; void failureState;
