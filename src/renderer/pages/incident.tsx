// Incident page (item 57): header, three-line summary, timeline with detections pinned, attack chain (item 54), replay
// (item 30), affected entities and a response panel. Personal mode: an incident is the engine's grouped alerts.
// Response actions the desktop cannot perform (isolate device, revoke tokens, ...) are listed as unavailable with the
// reason, never as dead buttons. Every state change and the session kill carry a reason that goes to the audit log.
import { useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, agentName, fmtDateTime, type EventRow } from '../lib.ts';
import { ipcMessage } from '../ui.tsx';
import {
  Card, AlertLines, AttackChainView, ReplayPlayer, SeverityLabel, Time, Skeleton, StateView, Tabs, useConfirm, saveFile, stamp, supportId, t, waitTime, type StringKey,
  groupStatus, toAlertStatus, STATUS_LABEL, LOCAL_STATUSES, slaStatus, incidentMarkdown, type IncidentStatus,
} from '../ui.tsx';
import type { Detection } from '../../core/schema.ts';

const NOTES_KEY = 'ct.incident.notes';
type Note = { ts: number; text: string };
const loadNotes = (id: string): Note[] => { try { return (JSON.parse(localStorage.getItem(NOTES_KEY) ?? '{}') as Record<string, Note[]>)[id] ?? []; } catch { return []; } };
const saveNotes = (id: string, n: Note[]) => { let all: Record<string, Note[]> = {}; try { all = JSON.parse(localStorage.getItem(NOTES_KEY) ?? '{}'); } catch { /* start fresh */ } all[id] = n; localStorage.setItem(NOTES_KEY, JSON.stringify(all)); };

const UNAVAILABLE: [StringKey, StringKey][] = [
  ['incident.na.isolate', 'incident.na.isolate_why'], ['incident.na.revoke', 'incident.na.revoke_why'], ['incident.na.rotate', 'incident.na.rotate_why'],
  ['incident.na.disable', 'incident.na.disable_why'], ['incident.na.rollback', 'incident.na.rollback_why'], ['incident.na.ticket', 'incident.na.ticket_why'],
];

export function IncidentPage({ route, nav }: PageProps) {
  const id = route.params.id ?? '';
  const [tab, setTab] = useState<'chain' | 'replay' | 'timeline'>('chain');
  const [now] = useState(Date.now());
  const alertsQ = useQuery<any[]>('alerts', { from: 0 }, { interval: 5000 });
  const alerts = useMemo(() => (alertsQ.data ?? []).filter((a) => a.incident_id === id), [alertsQ.data, id]);
  const sessionId = alerts.find((a) => a.session_id)?.session_id as string | undefined;
  const eventsQ = useQuery<EventRow[]>('events', { session_id: sessionId, order: 'asc', limit: 5000 }, { interval: 5000, enabled: !!sessionId });
  const detsQ = useQuery<Detection[]>('detections', { session_id: sessionId, limit: 2000 }, { interval: 5000, enabled: !!sessionId });
  const [notes, setNotes] = useState<Note[]>(() => loadNotes(id));
  const [draft, setDraft] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [pick, setPick] = useState<IncidentStatus | ''>('');
  const [resolution, setResolution] = useState('');
  const confirm = useConfirm();
  const [actions, setActions] = useState<{ ts: number; action: string; by: string; reason: string }[]>([]);

  if (alertsQ.error && !alertsQ.data) return <StateView state={{ kind: 'error', message: alertsQ.error, support_id: supportId(alertsQ.error), onRetry: () => { void alertsQ.refetch(); } }}>{null}</StateView>;
  if (!alertsQ.data) return <Skeleton rows={6} />;
  if (!alerts.length) return <StateView state={{ kind: 'empty', title: t('incident.not_found'), cta: { label: t('incident.back'), onClick: () => nav('threats') } }}>{null}</StateView>;

  const top = alerts.reduce((x, y) => (['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(y.severity) > ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(x.severity) ? y : x));
  const status = groupStatus(alerts);
  const first = Math.min(...alerts.map((a) => a.first_ts)), last = Math.max(...alerts.map((a) => a.last_ts));
  const acked = alerts.every((a) => a.acked_at) ? Math.max(...alerts.map((a) => a.acked_at)) : null;
  const sla = slaStatus(top.severity, first, acked, now);
  const dets = detsQ.data ?? [];
  const det = dets.find((d) => d.detection_id === top.detection_id) ?? dets.filter((d) => d.severity !== 'INFO')[0];
  const events = eventsQ.data ?? [];
  const entities = {
    users: [...new Set(events.map((e) => e.user_id).filter(Boolean))] as string[],
    files: [...new Set(events.map((e) => (e.payload as any)?.path).filter((p) => typeof p === 'string'))].slice(0, 12) as string[],
    hosts: [...new Set(events.map((e) => (e.payload as any)?.host).filter((p) => typeof p === 'string'))].slice(0, 12) as string[],
    workspaces: [...new Set(events.map((e) => e.workspace).filter(Boolean))] as string[],
  };

  const changeStatus = async () => {
    const a = pick ? toAlertStatus(pick) : null;
    if (!a || !resolution.trim()) return;
    setMsg(null);
    try {
      for (const al of alerts) await invoke('alert.status', { alert_id: al.alert_id, status: a, reason: resolution.trim() });
      setActions((x) => [...x, { ts: Date.now(), action: t('incident.action_status', { status: STATUS_LABEL[pick as IncidentStatus] }), by: 'you', reason: resolution.trim() }]);
      setPick(''); setResolution(''); await alertsQ.refetch();
    } catch (e) { setMsg(ipcMessage(e)); }
  };
  const kill = async () => {
    if (!sessionId) return;
    const reason = await confirm.ask({ title: t('incident.kill_title'), impact: [t('incident.kill_impact1', { id: sessionId }), t('incident.kill_impact2')], typedConfirmation: 'KILL', reasonRequired: true, confirmLabel: t('incident.kill'), destructive: true });
    if (reason == null) return;
    try { await invoke('session.kill', { session_id: sessionId, reason, confirm: true }); setActions((x) => [...x, { ts: Date.now(), action: 'session.kill', by: 'you', reason }]); setMsg(t('incident.killed')); }
    catch (e) { setMsg(ipcMessage(e)); }
  };
  // Response actions the desktop can perform (item 57): block the destination and create a scoped exception, both audited with the reason.
  // the destination is in the exfiltration detection's event payload (the detections table keeps no typed details)
  const exfil = events.find((e) => e.event_type === 'security_detection' && typeof (e.payload as any)?.details?.destination === 'string');
  const exfilPayload = exfil?.payload as { details: { destination: string }; evidence?: string[]; detection_id?: string } | undefined;
  const destination = exfilPayload?.details.destination ?? null;
  const blockDestination = async () => {
    if (!destination) return;
    const reason = await confirm.ask({ title: t('incident.block_title'), impact: [t('incident.block_impact', { host: destination })], reasonRequired: true, confirmLabel: t('incident.block_dest'), destructive: true });
    if (reason == null) return;
    try { await invoke('destination.block', { host: destination, reason }); setActions((x) => [...x, { ts: Date.now(), action: 'destination.block', by: 'you', reason }]); setMsg(t('incident.blocked', { host: destination })); }
    catch (e) { setMsg(ipcMessage(e)); }
  };
  const createException = async () => {
    if (!destination || !exfil || !exfilPayload) return;
    const reason = await confirm.ask({ title: t('incident.exception_title'), impact: [t('incident.exception_impact', { host: destination })], reasonRequired: true, confirmLabel: t('incident.create_exception'), destructive: false });
    if (reason == null) return;
    try { await invoke('detection.mark_expected', { secret: exfilPayload.evidence?.[0]?.split(' ')[0] ?? 'secret', host: destination, agent_type: exfil.agent_type, detection_id: exfilPayload.detection_id ?? null, reason }); setActions((x) => [...x, { ts: Date.now(), action: 'detection.mark_expected', by: 'you', reason }]); setMsg(t('incident.excepted', { host: destination })); }
    catch (e) { setMsg(ipcMessage(e)); }
  };
  const addNote = () => { if (!draft.trim()) return; const n = [...notes, { ts: Date.now(), text: draft.trim() }]; setNotes(n); saveNotes(id, n); setDraft(''); };
  const exportMd = () => void saveFile(`incident-${id.slice(0, 8)}-${stamp()}.md`, incidentMarkdown({
    id, title: top.title, severity: top.severity, status, first_ts: first, last_ts: last,
    summary: { what: top.title, why: det?.reason ?? t('incident.see_timeline'), next: det?.recommended_action ?? t('incident.review_decide') },
    timeline: events.map((e) => ({ ts: e.timestamp, type: e.event_type, severity: e.severity, summary: e.summary ?? '' })), actions, notes,
  }), 'text/markdown');

  return (
    <div className="grid" style={{ gap: 14 }}>
      <Card>
        <div className="entity-h">
          <div><div className="muted entity-kind">{t('incident.kind')} · <span className="mono">{id}</span></div><h2>{top.title}{alerts.length > 1 && <span className="muted"> {t('incident.related', { count: alerts.length - 1 })}</span>}</h2></div>
          <SeverityLabel s={top.severity} />
          <div className="grow" />
          <button className="btn sm" onClick={() => nav('threats')}>{t('incident.all')}</button>
        </div>
        <dl className="kv" style={{ gridTemplateColumns: '110px 1fr 110px 1fr' }}>
          <dt>{t('incident.status')}</dt><dd>{STATUS_LABEL[status]}</dd>
          <dt>{t('incident.owner')}</dt><dd>{t('incident.owner_you')}</dd>
          <dt>{t('incident.sla')}</dt>
          <dd>{sla.state === 'none' ? t('incident.sla_none') : sla.state === 'met' ? t('incident.sla_met') : sla.state === 'running' ? t('incident.sla_running', { wait: waitTime(sla.remaining_ms) }) : <strong style={{ color: 'var(--sev-critical-text)' }}>{t('incident.sla_breached')}{acked == null ? t('incident.sla_over', { wait: waitTime(-sla.remaining_ms) }) : ''}</strong>}</dd>
          <dt>{t('home.col.agent')}</dt><dd>{agentName(top.agent_type)}</dd>
          <dt>{t('home.col.first_seen')}</dt><dd>{fmtDateTime(first)}</dd><dt>{t('incident.ticket')}</dt><dd className="muted">{t('incident.no_ticket')}</dd>
        </dl>
      </Card>

      <AlertLines severity={top.severity} at={last} what={det?.rule_name ?? top.title} why={det?.reason ?? t('incident.dets_in_timeline')}
        evidence={det?.evidence.slice(0, 3).map((e, i) => ({ label: e, href: `#/incident?id=${id}&e=${i}` }))}
        next={[{ id: 'rec', label: det?.recommended_action ?? t('incident.review_timeline'), onClick: () => setTab('timeline') }, ...(sessionId ? [{ id: 'kill', label: t('incident.kill'), kind: 'danger' as const, onClick: () => void kill() }] : [])]} />
      {msg && <div className="banner" role="status">{msg}</div>}

      <div className="grid cols-3" style={{ alignItems: 'start' }}>
        <div className="span-2" style={{ minWidth: 0 }}>
          <Tabs idPrefix="incident" label={t('incident.views')} active={tab} onChange={setTab} tabs={[{ id: 'chain', label: t('chain.title') }, { id: 'replay', label: t('replay.title') }, { id: 'timeline', label: t('incident.timeline') }]} />
          <div role="tabpanel" id="incident-panel" aria-labelledby={`incident-tab-${tab}`} tabIndex={0}>
            {!sessionId ? <div className="state"><p className="state-title">{t('incident.no_session')}</p></div> : eventsQ.error ? <StateView state={{ kind: 'error', message: eventsQ.error, support_id: supportId(eventsQ.error), onRetry: () => { void eventsQ.refetch(); } }}>{null}</StateView> : !eventsQ.data ? <Skeleton /> : tab === 'chain'
              ? <AttackChainView events={events as any} onOpenEvent={(eid) => nav('timeline', { event_id: eid })} title={`${t('chain.title')}: ${top.title}`} />
              : tab === 'replay' ? <ReplayPlayer events={events as any} onOpenEvent={(eid) => nav('timeline', { event_id: eid })} />
              : (
                <Card flush><table className="table"><caption className="sr-only">{t('incident.timeline')}</caption><thead><tr><th>{t('live.col.time')}</th><th>{t('live.col.type')}</th><th>{t('home.col.severity')}</th><th>{t('live.col.summary')}</th></tr></thead>
                  <tbody>{events.map((e) => <tr key={e.event_id} style={e.event_type === 'security_detection' ? { background: 'var(--accent-soft)' } : undefined}><td className="num dim"><Time ts={e.timestamp} mode="exact" /></td><td>{e.event_type.replace(/_/g, ' ')}{e.event_type === 'security_detection' ? ` ${t('incident.pinned')}` : ''}</td><td>{e.severity !== 'INFO' ? <SeverityLabel s={e.severity} compact /> : <span className="muted">—</span>}</td><td className="mono ellipsis" title={e.summary ?? ''}>{e.summary}</td></tr>)}
                    {!events.length && <tr><td colSpan={4} className="muted">{t('incident.no_events')}</td></tr>}</tbody></table></Card>
              )}
          </div>
        </div>
        <div className="grid" style={{ gap: 14, minWidth: 0 }}>
          <Card title={t('incident.response')}>
            <div className="grid" style={{ gap: 8 }}>
              {sessionId && <button className="btn danger" data-testid="incident-kill" onClick={() => void kill()}>{t('incident.kill')}</button>}
              {destination && <button className="btn danger" data-testid="incident-block-destination" onClick={() => void blockDestination()}>{t('incident.block_dest')}</button>}
              {destination && <button className="btn" data-testid="incident-create-exception" onClick={() => void createException()}>{t('incident.create_exception')}</button>}
              {sessionId && <button className="btn" data-testid="incident-open-replay" onClick={() => setTab('replay')}>{t('incident.open_replay')}</button>}
              <label className="dim" htmlFor="inc-status">{t('incident.status')}</label>
              <select id="inc-status" className="input" value={pick} onChange={(e) => setPick(e.target.value as IncidentStatus | '')}>
                <option value="">{t('incident.change_status')}</option>{LOCAL_STATUSES.filter((s) => s !== status).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
              </select>
              {pick && <>
                <label className="dim" htmlFor="inc-res">{t('incident.resolution_note')}</label>
                <textarea id="inc-res" className="input" rows={2} maxLength={2000} value={resolution} onChange={(e) => setResolution(e.target.value)} />
                <button className="btn primary" data-testid="incident-save-status" disabled={!resolution.trim()} onClick={() => void changeStatus()}>{t('incident.save_status')}</button>
              </>}
              <div className="section-title" style={{ margin: '8px 0 0' }}>{t('incident.na_title')}</div>
              <ul className="tight" data-testid="incident-unavailable">{UNAVAILABLE.map(([n, why]) => <li key={n}><span className="dim">{t(n)}</span>: <span className="muted">{t(why)}</span></li>)}</ul>
              <div className="toolbar" style={{ marginBottom: 0 }}><button className="btn sm" onClick={exportMd}>{t('incident.export_md')}</button><button className="btn sm" onClick={() => window.print()}>{t('incident.export_pdf')}</button></div>
            </div>
          </Card>
          <Card title={t('incident.entities')}>
            <dl className="kv" style={{ gridTemplateColumns: '90px 1fr' }}>
              <dt>{t('incident.ent.users')}</dt><dd>{entities.users.join(', ') || '—'}</dd><dt>{t('incident.ent.workspaces')}</dt><dd className="mono">{entities.workspaces.join(', ') || '—'}</dd>
              <dt>{t('incident.ent.files')}</dt><dd className="mono">{entities.files.join('\n') || '—'}</dd><dt>{t('incident.ent.destinations')}</dt><dd className="mono">{entities.hosts.join(', ') || '—'}</dd>
            </dl>
          </Card>
          <Card title={t('incident.notes')} sub={t('incident.stored_local')}>
            <ul className="tight">{notes.map((n) => <li key={n.ts}><span className="muted"><Time ts={n.ts} /></span> {n.text}</li>)}{!notes.length && <li className="muted" style={{ listStyle: 'none' }}>{t('incident.no_notes')}</li>}</ul>
            <label className="sr-only" htmlFor="inc-note">{t('incident.add_note')}</label>
            <textarea id="inc-note" className="input" rows={2} maxLength={2000} value={draft} onChange={(e) => setDraft(e.target.value)} style={{ width: '100%', marginTop: 8 }} />
            <button className="btn sm" style={{ marginTop: 6 }} disabled={!draft.trim()} onClick={addNote}>{t('incident.add_note')}</button>
          </Card>
        </div>
      </div>
      {confirm.dialog}
    </div>
  );
}

