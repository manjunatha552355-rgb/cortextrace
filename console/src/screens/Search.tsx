// Top-bar search results (devices, policies, events) and the developer's "My sessions" (own sessions and why
// something was blocked). The server scopes events and devices to what the person may see.
import { SeverityLabel } from '../../../src/renderer/ui/components.tsx';
import { ct } from '../strings.ts';
import { allPages, get, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, params, useLocation } from '../router.ts';
import { NAV, navFor } from '../vm/nav.ts';
import { can } from '../vm/permissions.ts';
import { blockedEvents, sessionsOf, sevRank, summarize, type SessionRow } from '../vm/events.ts';
import type { AgentEvent, Device, Page, PolicySummary, QueryResponse } from '../types.ts';
import { PageHeader, Skeleton, StateView, Time, failureState } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';
import { AlertLinesView } from './Events.tsx';

function Section<T>({ title, q, children }: { title: string; q: { loading: boolean; error: unknown; data: T[] | null; reload: () => void }; children: (rows: T[]) => React.ReactNode }) {
  return (
    <section className="card"><div className="card-h"><h3>{title}</h3></div>
      <div className="card-b">{q.loading ? <Skeleton rows={2} /> : q.error ? <StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView> : !q.data?.length ? <p className="muted">{ct('search.none')}</p> : children(q.data)}</div>
    </section>
  );
}

export function Search() {
  const { me, view } = useApp();
  const loc = useLocation();
  const text = (params(loc.search).get('q') ?? '').trim();
  const needle = text.toLowerCase();
  const devices = useAsync(async () => (!text || !can(me, 'listDevices') ? [] : (await allPages(pageOf<Device>('/v2/devices'), 10)).filter((d) => `${d.hostname} ${d.device_id} ${d.tags.join(' ')}`.toLowerCase().includes(needle)).slice(0, 20)), [text, me.tenant_id]);
  const policies = useAsync(async () => (!text || !can(me, 'listPolicies') ? [] : (await allPages(pageOf<PolicySummary>('/v2/policies'), 5)).filter((p) => `${p.name} ${p.policy_id}`.toLowerCase().includes(needle)).slice(0, 20)), [text, me.tenant_id]);
  const events = useAsync(async () => {
    if (!text || !can(me, 'query')) return [];
    const now = Date.now();
    return (await post<QueryResponse>('/v2/query', { from: now - 30 * 86_400_000, to: now, filters: { search: text }, limit: 20 })).items as AgentEvent[];
  }, [text, me.tenant_id]);
  const pages = NAV.filter((n) => navFor(me, view).some((x) => x.id === n.id) && ct(n.label).toLowerCase().includes(needle));
  if (!text) return <><PageHeader title={ct('nav.home')} /><p className="muted">{ct('search.empty')}</p></>;
  return (
    <>
      <PageHeader title={ct('search.title', { q: text })} />
      <div className="grid">
        {pages.length > 0 && <section className="card"><div className="card-h"><h3>{ct('search.pages')}</h3></div><div className="card-b"><ul>{pages.map((p) => <li key={p.id}><a href={`/console${p.path}`} onClick={(e) => { e.preventDefault(); navigate(p.path); }}>{ct(p.label)}</a></li>)}</ul></div></section>}
        <Section title={ct('search.devices')} q={devices}>{(rows) => <ul>{rows.map((d) => <li key={d.device_id}><a href={`/console/devices/${encodeURIComponent(d.device_id)}`} onClick={(e) => { e.preventDefault(); navigate(`/devices/${encodeURIComponent(d.device_id)}`); }}>{d.hostname}</a> <span className="muted mono">{d.device_id}</span></li>)}</ul>}</Section>
        <Section title={ct('search.policies')} q={policies}>{(rows) => <ul>{rows.map((p) => <li key={p.policy_id}><a href={`/console/policies?q=${encodeURIComponent(p.policy_id)}`} onClick={(e) => { e.preventDefault(); navigate('/policies'); }}>{p.name}</a> <span className="muted">{p.mode}</span></li>)}</ul>}</Section>
        <Section title={ct('search.events')} q={events}>{(rows) => <ul>{rows.map((e) => <li key={e.event_id}><SeverityLabel s={e.severity} /> <a href={`/console/events?id=${encodeURIComponent(e.event_id)}`} onClick={(ev) => { ev.preventDefault(); navigate(`/events?id=${encodeURIComponent(e.event_id)}`); }}>{summarize(e)}</a> <Time ts={e.timestamp} /></li>)}</ul>}</Section>
      </div>
    </>
  );
}

export function Sessions() {
  const { me } = useApp();
  const q = useAsync(() => allPages((c) => get<Page<AgentEvent>>('/v2/events', { user: me.user_id, from: Date.now() - 7 * 86_400_000, limit: 500, cursor: c }), 4), [me.user_id, me.tenant_id]);
  const cols: Col<SessionRow>[] = [
    { id: 'id', header: ct('sessions.col.id'), primary: true, cell: (s) => <span className="mono ellipsis">{s.session_id}</span>, sort: (s) => s.session_id },
    { id: 'agent', header: ct('sessions.col.agent'), cell: (s) => s.agent_type, sort: (s) => s.agent_type },
    { id: 'events', header: ct('sessions.col.events'), cell: (s) => <span className="num">{s.events}</span>, sort: (s) => s.events },
    { id: 'blocked', header: ct('sessions.col.blocked'), cell: (s) => <span className="num">{s.blocked}</span>, sort: (s) => s.blocked },
    { id: 'last', header: ct('sessions.col.last'), cell: (s) => <Time ts={s.last} />, sort: (s) => s.last, exp: (s) => new Date(s.last).toISOString() },
    { id: 'max', header: ct('sessions.col.max'), cell: (s) => <SeverityLabel s={s.max} />, sort: (s) => sevRank(s.max), exp: (s) => s.max },
  ];
  const blocked = blockedEvents(q.data ?? []).slice(0, 10);
  return (
    <>
      <PageHeader title={ct('sessions.title')} />
      <DataList<SessionRow> name="my-sessions" label={ct('sessions.title')} columns={cols} getKey={(s) => s.session_id} role="analyst" deps={[me.user_id, me.tenant_id]}
        load={async () => ({ items: sessionsOf(await allPages((c) => get<Page<AgentEvent>>('/v2/events', { user: me.user_id, from: Date.now() - 7 * 86_400_000, limit: 500, cursor: c }), 4)), next_cursor: null })}
        onOpen={(s) => navigate(`/events?session=${encodeURIComponent(s.session_id)}`)}
        empty={{ title: ct('sessions.empty.title'), cta: { label: ct('sessions.empty.cta'), onClick: () => navigate('/devices') } }} />
      <section className="card"><div className="card-h"><h3>{ct('sessions.blocked')}</h3></div>
        <div className="card-b">{blocked.length === 0 ? <p className="muted">{ct('sessions.blocked_none')}</p> : blocked.map((e) => <AlertLinesView key={e.event_id} e={e} />)}
          <p className="muted">{ct('sessions.access')}</p></div>
      </section>
    </>
  );
}
