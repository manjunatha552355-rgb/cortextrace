// Incidents (item 57): the list (a tab of Alerts) and one page per incident with the three-line summary, attack chain,
// replay, timeline, affected entities, response actions, notes, merge, split and the report. The chain, the replay and
// the status names are the desktop's. Response actions go out as fleet commands and need a recent sign-in.
import { useEffect, useState, type ReactNode } from 'react';
import { AttackChainView } from '../../../src/renderer/ui/chain-view.tsx';
import { ReplayPlayer } from '../../../src/renderer/ui/replay.tsx';
import { Card, SeverityLabel } from '../../../src/renderer/ui/components.tsx';
import { INCIDENT_STATUSES, STATUS_LABEL, type IncidentStatus } from '../../../src/renderer/ui/incident.ts';
import { saveFile } from '../../../src/renderer/ui/download.ts';
import type { ChainEvent } from '../../../src/renderer/ui/chain.ts';
import { ct, ctn } from '../strings.ts';
import { get, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { useLive } from '../live.ts';
import { navigate, useParam } from '../router.ts';
import { fmtDuration } from '../vm/approvals.ts';
import { sevRank, summarize } from '../vm/events.ts';
import { can } from '../vm/permissions.ts';
import type { Device, FleetIncident, IncidentDetail, Page } from '../types.ts';
import { FailureNotice, Field, Modal, Mono, PageHeader, Pill, Skeleton, StateView, TabPanel, Tabs, Time, failureState } from '../components/common.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const href = (id: string) => `/alerts/incidents/${encodeURIComponent(id)}`;
const Link = ({ to, children }: { to: string; children: ReactNode }) => <a href={`/console${to}`} onClick={(e) => { e.preventDefault(); navigate(to); }}>{children}</a>;
const toggle = (list: string[], x: string) => (list.includes(x) ? list.filter((y) => y !== x) : [...list, x]);

function Sla({ i }: { i: Pick<FleetIncident, 'sla'> }) {
  const { state, remaining_ms } = i.sla;
  if (state === 'none') return <span className="muted">{ct('inc.sla.none')}</span>;
  return <Pill tone={state === 'breached' ? 'bad' : state === 'running' ? 'warn' : 'good'}>{state === 'met' ? ct('inc.sla.met') : ct(`inc.sla.${state}`, { time: fmtDuration(Math.abs(remaining_ms)) })}</Pill>;
}

export function IncidentList({ refresh }: { refresh: number }) {
  const [statusP, setStatus] = useParam('istatus');
  const status = (INCIDENT_STATUSES as readonly string[]).includes(statusP) ? statusP : '';
  const cols: Col<FleetIncident>[] = [
    { id: 'title', header: ct('inc.col.title'), primary: true, cell: (i) => <span className="ellipsis">{i.title}</span>, sort: (i) => i.title, exp: (i) => i.title, search: (i) => `${i.title} ${i.incident_id}` },
    { id: 'severity', header: ct('events.col.severity'), cell: (i) => <SeverityLabel s={i.severity} />, sort: (i) => sevRank(i.severity), exp: (i) => i.severity, search: (i) => i.severity },
    { id: 'status', header: ct('inc.col.status'), cell: (i) => STATUS_LABEL[i.status], sort: (i) => INCIDENT_STATUSES.indexOf(i.status), exp: (i) => i.status },
    { id: 'sla', header: ct('inc.col.sla'), cell: (i) => <Sla i={i} />, sort: (i) => (i.sla.state === 'met' || i.sla.state === 'none' ? Number.MAX_SAFE_INTEGER : i.sla.remaining_ms), exp: (i) => i.sla.state },
    { id: 'alerts', header: ct('inc.col.alerts'), cell: (i) => <span className="num">{i.alert_count}</span>, sort: (i) => i.alert_count },
    { id: 'owner', header: ct('inc.col.owner'), cell: (i) => i.owner ?? <span className="muted">{ct('inc.unassigned')}</span>, sort: (i) => i.owner, exp: (i) => i.owner ?? '' },
    { id: 'last', header: ct('inc.col.last'), cell: (i) => <Time ts={i.last_ts} />, sort: (i) => i.last_ts, exp: (i) => new Date(i.last_ts).toISOString() },
  ];
  return (
    <>
      <Field label={ct('inc.col.status')}>{(id) => <select id={id} className="input" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">{ct('list.filter_all')}</option>{INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</select>}</Field>
      <DataList<FleetIncident> name="incidents" label={ct('alerts.tab.incidents')} columns={cols} getKey={(i) => i.incident_id} role="analyst" deps={[status]} refresh={refresh} unavailable="unavail.incidents"
        load={pageOf<FleetIncident>('/v2/incidents', { status, limit: 100 })} onOpen={(i) => navigate(href(i.incident_id))}
        empty={{ title: ct('inc.empty.title'), cta: { label: ct('inc.empty.cta'), onClick: () => navigate('/alerts?tab=alerts', true) } }} />
    </>
  );
}

function EditDialog({ i, onClose, onSave }: { i: IncidentDetail; onClose: () => void; onSave: (b: object) => Promise<void> }) {
  const [owner, setOwner] = useState(i.owner ?? '');
  const [ticket, setTicket] = useState(i.ticket_url ?? '');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true); setError(null);
    try { await onSave({ owner: owner.trim() || null, ticket_url: ticket.trim() || null }); } catch (e) { setError(e); setBusy(false); }
  };
  return (
    <Modal title={ct('inc.edit')} onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{ct('common.cancel')}</button><button className="btn primary" disabled={busy} onClick={() => void save()}>{busy ? ct('common.working') : ct('common.save')}</button></>}>
      <Field label={ct('inc.owner_id')} hint={ct('inc.owner_hint')}>{(id) => <input id={id} className="input" value={owner} maxLength={128} onChange={(e) => setOwner(e.target.value)} />}</Field>
      <Field label={ct('inc.ticket_url')} hint={ct('inc.ticket_hint')}>{(id) => <input id={id} className="input" type="url" value={ticket} maxLength={1000} onChange={(e) => setTicket(e.target.value)} />}</Field>
      <FailureNotice error={error} />
    </Modal>
  );
}

function Notes({ i, add }: { i: IncidentDetail; add: ((text: string) => Promise<void>) | null }) {
  const [text, setText] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    if (!add) return;
    setBusy(true); setError(null);
    try { await add(text.trim()); setText(''); } catch (e) { setError(e); }
    setBusy(false);
  };
  const what = (x: IncidentDetail['log'][number]) => (x.kind === 'note' ? null
    : x.kind === 'action' ? ct(`inc.act.${x.data.type as 'kill'}`)
      : x.data.to ? STATUS_LABEL[x.data.to as IncidentStatus]
        : x.data.merged || x.data.merged_into ? ct('inc.log.merged') : ct('inc.log.split'));
  return (
    <Card title={ct('inc.activity')}>
      {i.log.length === 0 ? <p className="muted">{ct('inc.no_activity')}</p>
        : <ul className="inc-log">{i.log.map((x) => <li key={x.entry_id}><p className="muted"><Time ts={x.at} />, {x.by}</p><p>{x.kind !== 'note' && <strong>{what(x)}: </strong>}{x.text}</p></li>)}</ul>}
      {add && (
        <>
          <Field label={ct('inc.note')} hint={ct('inc.note_hint')}>{(id) => <textarea id={id} className="input" rows={2} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
          <button className="btn" disabled={busy || !text.trim()} onClick={() => void save()}>{ct('inc.add_note')}</button>
          <FailureNotice error={error} />
        </>
      )}
    </Card>
  );
}

type Dialog = { kind: 'status' | 'edit' | 'merge' | 'split' } | { kind: 'act'; type: 'kill' | 'isolate' | 'release'; device: string; hostname: string };

export function IncidentPage({ id }: { id: string }) {
  const { me } = useApp();
  const live = useLive('incidents');
  const q = useAsync(() => get<IncidentDetail>(`/v2/incidents/${encodeURIComponent(id)}`), [id]);
  useEffect(() => { if (live.tick) q.reload(); }, [live.tick]); // eslint-disable-line react-hooks/exhaustive-deps
  const devices = q.data?.entities.devices ?? [];
  const hosts = useAsync(async () => {
    const one = async (d: string) => [d, await get<Device>(`/v2/devices/${encodeURIComponent(d)}`).then((x) => x.hostname, () => null)] as const;
    return Object.fromEntries(can(me, 'getDevice') ? await Promise.all(devices.slice(0, 20).map(one)) : []) as Record<string, string | null>;
  }, [devices.join()]);
  const [tabP, setTab] = useParam('view', 'chain');
  const tab = tabP === 'replay' || tabP === 'timeline' ? tabP : 'chain';
  const [dlg, setDlg] = useState<Dialog | null>(null);
  const [status, setStatus] = useState<IncidentStatus>('investigating');
  const [picked, setPicked] = useState<string[]>([]);
  const [others, setOthers] = useState<FleetIncident[]>([]);
  const [chosen, setChosen] = useState<string[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const back = <button className="btn sm" onClick={() => navigate('/alerts?tab=incidents')}>{ct('inc.back')}</button>;
  if (!q.data) {
    return (
      <>
        <PageHeader title={ct('inc.title')} back={back} />
        {q.error ? <StateView state={failureState(q.error, q.reload, 'analyst', 'unavail.incidents')}>{null}</StateView> : <Skeleton />}
      </>
    );
  }

  const i = q.data, base = `/v2/incidents/${encodeURIComponent(i.incident_id)}`;
  const may = (op: string) => can(me, op) && !i.merged_into;
  const done = (text: string) => { setDlg(null); setMsg(text); setError(null); q.reload(); };
  const pinned = new Set(i.pinned);
  const name = (d: string | null | undefined) => (d ? hosts.data?.[d] ?? d : '');
  const events = i.timeline.map((e) => ({ ...e, summary: summarize(e) })) as unknown as ChainEvent[];
  const openEvent = (eid: string) => navigate(`/events?id=${encodeURIComponent(eid)}`);
  const startMerge = async () => {
    setError(null);
    try {
      setOthers((await get<Page<FleetIncident>>('/v2/incidents', { limit: 100 })).items.filter((x) => x.incident_id !== i.incident_id));
      setChosen([]); setDlg({ kind: 'merge' });
    } catch (e) { setError(e); }
  };
  const report = async () => {
    setError(null);
    try { const r = await get<{ filename: string; markdown: string }>(`${base}/report`); await saveFile(r.filename, r.markdown, 'text/markdown'); } catch (e) { setError(e); }
  };
  const list = (xs: string[]) => (xs.length ? xs.map((x) => <div key={x} className="mono">{x}</div>) : <span className="muted">{ct('common.none')}</span>);

  return (
    <>
      <PageHeader title={i.title} back={back}>
        {may('updateIncident') && <button className="btn primary" onClick={() => { setStatus(i.status === 'new' ? 'investigating' : i.status === 'resolved' ? 'investigating' : 'resolved'); setDlg({ kind: 'status' }); }}>{ct('inc.change_status')}</button>}
        {may('updateIncident') && <button className="btn" onClick={() => setDlg({ kind: 'edit' })}>{ct('inc.edit')}</button>}
        {may('mergeIncidents') && <button className="btn" onClick={() => void startMerge()}>{ct('inc.merge')}</button>}
        <button className="btn" onClick={() => void report()}>{ct('inc.report_md')}</button>
        <button className="btn" onClick={() => window.print()}>{ct('inc.report_pdf')}</button>
      </PageHeader>
      {i.merged_into && <p className="notice" role="status">{ct('inc.merged_into')} <Link to={href(i.merged_into)}>{i.merged_into}</Link></p>}
      {msg && <p className="notice" role="status">{msg}</p>}
      <FailureNotice error={error} />
      <div className="two-col">
        <Card>
          <div className="alert-lines">
            <div className="line"><h2>{ct('alerts.what')}</h2><p>{i.summary.what}</p></div>
            <div className="line"><h2>{ct('alerts.why')}</h2><p>{i.summary.why}</p></div>
            <div className="line"><h2>{ct('alerts.next')}</h2><p>{i.summary.next}</p></div>
          </div>
        </Card>
        <Card>
          <dl className="kv">
            <div className="kv-row"><dt>{ct('events.col.severity')}</dt><dd><SeverityLabel s={i.severity} /></dd></div>
            <div className="kv-row"><dt>{ct('inc.col.status')}</dt><dd>{STATUS_LABEL[i.status]}{i.resolution && <span className="muted">: {i.resolution}</span>}</dd></div>
            <div className="kv-row"><dt>{ct('inc.col.sla')}</dt><dd><Sla i={i} /></dd></div>
            <div className="kv-row"><dt>{ct('inc.col.owner')}</dt><dd>{i.owner ?? <span className="muted">{ct('inc.unassigned')}</span>}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ticket')}</dt><dd>{i.ticket_url ? <a href={i.ticket_url} target="_blank" rel="noreferrer noopener">{i.ticket_url}</a> : <span className="muted">{ct('common.none')}</span>}</dd></div>
            <div className="kv-row"><dt>{ct('inc.first')}</dt><dd><Time ts={i.first_ts} /></dd></div>
            <div className="kv-row"><dt>{ct('inc.col.last')}</dt><dd><Time ts={i.last_ts} /></dd></div>
          </dl>
        </Card>
      </div>

      <Tabs active={tab} onChange={setTab} tabs={[{ id: 'chain', label: ct('inc.tab.chain') }, { id: 'replay', label: ct('inc.tab.replay') }, { id: 'timeline', label: ct('inc.tab.timeline') }]} />
      <TabPanel id={tab}>
        {i.truncated && <p className="muted">{ct('inc.truncated', { count: i.timeline.length })}</p>}
        {tab === 'chain' && <AttackChainView events={events} onOpenEvent={openEvent} title={i.title} />}
        {tab === 'replay' && <ReplayPlayer events={events} onOpenEvent={openEvent} />}
        {tab === 'timeline' && (
          <>
            {may('splitIncident') && i.alert_count > 1 && (
              <div className="toolbar"><button className="btn" disabled={!picked.length || picked.length >= i.alert_count} onClick={() => setDlg({ kind: 'split' })}>{ct('inc.split')}</button><span className="muted">{ct('inc.split_hint')}</span></div>
            )}
            <div className="table-wrap">
              <table className="table">
                <caption className="sr-only">{ct('inc.tab.timeline')}</caption>
                <thead><tr><th scope="col">{ct('inc.col.alert')}</th><th scope="col">{ct('events.col.time')}</th><th scope="col">{ct('events.col.severity')}</th><th scope="col">{ct('events.col.type')}</th><th scope="col">{ct('events.col.summary')}</th><th scope="col">{ct('events.col.device')}</th></tr></thead>
                <tbody>{i.timeline.map((e) => (
                  <tr key={e.event_id} className={pinned.has(e.event_id) ? 'inc-alert' : undefined}>
                    <td>{pinned.has(e.event_id) && (may('splitIncident')
                      ? <label className="inc-pick"><input type="checkbox" checked={picked.includes(e.event_id)} onChange={() => setPicked((x) => toggle(x, e.event_id))} /> {ct('inc.col.alert')}<span className="sr-only">: {summarize(e)}</span></label>
                      : ct('inc.col.alert'))}</td>
                    <td><Time ts={e.timestamp} /></td>
                    <td><SeverityLabel s={e.severity} /></td>
                    <td>{e.event_type.replace(/_/g, ' ')}</td>
                    <td><Link to={`/events?id=${encodeURIComponent(e.event_id)}`}>{summarize(e)}</Link></td>
                    <td><Mono>{name(e.device_id)}</Mono></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </>
        )}
      </TabPanel>

      <div className="two-col">
        <Card title={ct('inc.response')}>
          {may('incidentAction') ? devices.map((d) => {
            const hostname = hosts.data?.[d];
            return (
              <div key={d} className="inc-device">
                <Link to={`/devices/${encodeURIComponent(d)}`}>{name(d)}</Link>
                {hostname && (
                  <div className="row-actions">
                    {i.entities.sessions.length > 0 && <button className="btn sm danger" onClick={() => setDlg({ kind: 'act', type: 'kill', device: d, hostname })}>{ct('inc.act.kill')}</button>}
                    <button className="btn sm danger" onClick={() => setDlg({ kind: 'act', type: 'isolate', device: d, hostname })}>{ct('inc.act.isolate')}</button>
                    <button className="btn sm" onClick={() => setDlg({ kind: 'act', type: 'release', device: d, hostname })}>{ct('inc.act.release')}</button>
                  </div>
                )}
              </div>
            );
          }) : !i.merged_into && <p className="muted">{ct('inc.respond_role')}</p>}
          <h3 className="section-title">{ct('inc.elsewhere')}</h3>
          <ul className="inc-else">
            <li><Link to="/policies">{ct('inc.else.block')}</Link>: {ct('inc.else.block_how')}</li>
            <li><Link to="/ransomware">{ct('inc.else.restore')}</Link>: {ct('inc.else.restore_how')}</li>
            <li>{ct('inc.else.user')}: {ct('inc.else.user_how')}</li>
            <li>{ct('inc.else.secret')}: {ct('inc.else.secret_how')}</li>
          </ul>
        </Card>
        <Card title={ct('inc.entities')}>
          <dl className="kv">
            <div className="kv-row"><dt>{ct('inc.ent.users')}</dt><dd>{list(i.entities.users)}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ent.devices')}</dt><dd>{list(devices.map(name))}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ent.sessions')}</dt><dd>{i.entities.sessions.length ? i.entities.sessions.map((s) => <div key={s} className="mono"><Link to={`/events?session=${encodeURIComponent(s)}`}>{s}</Link></div>) : <span className="muted">{ct('common.none')}</span>}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ent.destinations')}</dt><dd>{list(i.entities.destinations)}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ent.repos')}</dt><dd>{list(i.entities.repos)}</dd></div>
            <div className="kv-row"><dt>{ct('inc.ent.secrets')}</dt><dd>{list(i.entities.secrets)}</dd></div>
          </dl>
        </Card>
        <Notes i={i} add={may('addIncidentNote') ? async (text) => { await post(`${base}/notes`, { text }); q.reload(); } : null} />
      </div>

      {dlg?.kind === 'edit' && <EditDialog i={i} onClose={() => setDlg(null)} onSave={async (b) => { await post(base, b); done(ct('inc.saved')); }} />}
      {dlg?.kind === 'status' && (
        <ConfirmDialog open destructive={false} title={ct('inc.change_status')} confirmLabel={ct('common.save')} impact={[ct('inc.status_impact')]} onCancel={() => setDlg(null)}
          onConfirm={async (note) => { await post(base, { status, note }); done(ct('inc.saved')); }}>
          <Field label={ct('inc.new_status')}>{(fid) => <select id={fid} className="input" value={status} onChange={(e) => setStatus(e.target.value as IncidentStatus)}>{INCIDENT_STATUSES.filter((s) => s !== i.status).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</select>}</Field>
        </ConfirmDialog>
      )}
      {dlg?.kind === 'act' && (
        <ConfirmDialog open destructive={dlg.type !== 'release'} title={`${ct(`inc.act.${dlg.type}`)}: ${dlg.hostname}`} confirmLabel={ct(`inc.act.${dlg.type}`)} impact={[ct(`inc.impact.${dlg.type}`)]}
          typedConfirmation={dlg.type === 'isolate' ? dlg.hostname : undefined} onCancel={() => setDlg(null)}
          onConfirm={async (reason) => {
            await post(`${base}/actions`, { type: dlg.type, device_id: dlg.device, reason, ...(dlg.type === 'isolate' ? { typed_confirmation: dlg.hostname } : {}) });
            done(ct('inc.sent', { device: dlg.hostname }));
          }} />
      )}
      {dlg?.kind === 'split' && (
        <ConfirmDialog open destructive={false} title={ct('inc.split')} confirmLabel={ct('inc.split')} impact={[ctn('inc.split_impact', picked.length)]} onCancel={() => setDlg(null)}
          onConfirm={async (reason) => { const r = await post<IncidentDetail>(`${base}/split`, { event_ids: picked, reason }); navigate(href(r.incident_id)); }} />
      )}
      {dlg?.kind === 'merge' && (
        <ConfirmDialog open destructive={false} title={ct('inc.merge')} confirmLabel={ct('inc.merge')} impact={[ct('inc.merge_impact')]} onCancel={() => setDlg(null)}
          onConfirm={async (reason) => { await post(`${base}/merge`, { incident_ids: chosen, reason }); done(ct('inc.saved')); }}>
          {others.length ? (
            <fieldset className="inc-merge"><legend>{ct('inc.merge_pick')}</legend>{others.map((o) => (
              <label key={o.incident_id} className="inc-pick"><input type="checkbox" checked={chosen.includes(o.incident_id)} onChange={() => setChosen((x) => toggle(x, o.incident_id))} /> {o.title} <span className="muted">{STATUS_LABEL[o.status]}, <Time ts={o.last_ts} /></span></label>
            ))}</fieldset>
          ) : <p className="muted">{ct('inc.merge_none')}</p>}
        </ConfirmDialog>
      )}
    </>
  );
}
