// Consent, escalations (acknowledge, resolve), backups and legal holds (create, release). A server that does not serve a
// route answers 503 and the list says "not available on this server yet" (DataList maps 503 to that state). Nothing is faked.
import { useState } from 'react';
import { ct, type ConsoleKey } from '../strings.ts';
import { api, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { navigate } from '../router.ts';
import { can } from '../vm/permissions.ts';
import type { BackupRun, ConsentView, Escalation, LegalHold } from '../types.ts';
import { FailureNotice, Field, PageHeader, Pill, Time } from '../components/common.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const RESOLUTIONS = ['re_consented', 'exception_granted', 'device_retired', 'other'] as const;
const ids = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

const iso = (ts: number | null) => (ts ? new Date(ts).toISOString() : null);

export function Consent() {
  const cols: Col<ConsentView>[] = [
    { id: 'user', header: ct('consent.col.user'), primary: true, cell: (c) => c.user_id, sort: (c) => c.user_id },
    { id: 'device', header: ct('consent.col.device'), cell: (c) => <span className="mono">{c.device_id}</span>, sort: (c) => c.device_id },
    { id: 'notice', header: ct('consent.col.notice'), cell: (c) => c.notice_version, sort: (c) => c.notice_version },
    { id: 'status', header: ct('consent.col.status'), cell: (c) => <Pill tone={c.status === 'given' ? 'good' : 'warn'}>{c.status}</Pill>, sort: (c) => c.status, exp: (c) => c.status },
    { id: 'given', header: ct('consent.col.given'), cell: (c) => <Time ts={c.given_at} />, sort: (c) => c.given_at, exp: (c) => iso(c.given_at) },
  ];
  return (
    <>
      <PageHeader title={ct('consent.title')} />
      <DataList<ConsentView> name="consent" label={ct('consent.title')} columns={cols} getKey={(c) => c.consent_id} role="auditor" deps={[]} unavailable="unavail.consent" load={pageOf<ConsentView>('/v2/consents')}
        empty={{ title: ct('consent.empty.title'), cta: { label: ct('consent.empty.cta'), onClick: () => navigate('/devices') } }} />
    </>
  );
}

export function Escalations() {
  const { me } = useApp();
  const [n, setN] = useState(0);
  const [ack, setAck] = useState<Escalation | null>(null);
  const [res, setRes] = useState<Escalation | null>(null);
  const [resolution, setResolution] = useState<(typeof RESOLUTIONS)[number]>('other');
  const [days, setDays] = useState('7');
  const cols: Col<Escalation>[] = [
    { id: 'trigger', header: ct('esc.col.trigger'), primary: true, cell: (e) => e.trigger.replace(/_/g, ' '), sort: (e) => e.trigger },
    { id: 'status', header: ct('esc.col.status'), cell: (e) => <Pill tone={e.status === 'open' ? 'warn' : 'neutral'}>{e.status}</Pill>, sort: (e) => e.status, exp: (e) => e.status },
    { id: 'device', header: ct('esc.col.device'), cell: (e) => <span className="mono">{e.device_id ?? ''}</span>, sort: (e) => e.device_id },
    { id: 'due', header: ct('esc.col.due'), cell: (e) => <Time ts={e.sla_due_at} />, sort: (e) => e.sla_due_at, exp: (e) => iso(e.sla_due_at) },
    { id: 'notified', header: ct('esc.col.notified'), cell: (e) => <span className="ellipsis">{e.notified.join(', ')}</span>, exp: (e) => e.notified.join(' ') },
    ...(can(me, 'acknowledgeEscalation') ? [{ id: 'act', header: '', exp: () => null, cell: (e: Escalation) => (
      <span className="row-actions">
        {e.status === 'open' && <button className="btn sm" onClick={() => setAck(e)}>{ct('esc.ack')}</button>}
        {e.status !== 'resolved' && <button className="btn sm" onClick={() => { setResolution('other'); setRes(e); }}>{ct('esc.resolve')}</button>}
      </span>) } as Col<Escalation>] : []),
  ];
  const expiry = Date.now() + (Number(days) || 0) * 86_400_000;
  return (
    <>
      <PageHeader title={ct('esc.title')} />
      <p className="muted">{ct('esc.note')}</p>
      <DataList<Escalation> name="escalations" label={ct('esc.title')} columns={cols} getKey={(e) => e.escalation_id} role="responder" deps={[n]} unavailable="unavail.escalations" load={pageOf<Escalation>('/v2/escalations')}
        empty={{ title: ct('esc.empty.title'), cta: { label: ct('esc.empty.cta'), onClick: () => navigate('/devices') } }} />
      {ack && <ConfirmDialog open destructive={false} confirmLabel={ct('esc.ack')} title={ct('esc.ack_title', { trigger: ack.trigger.replace(/_/g, ' ') })} impact={[ct('esc.ack_impact')]}
        onCancel={() => setAck(null)} onConfirm={async (note) => { await post(`/v2/escalations/${encodeURIComponent(ack.escalation_id)}/acknowledge`, { note }); setAck(null); setN((x) => x + 1); }} />}
      {res && <ConfirmDialog open destructive={false} confirmLabel={ct('esc.resolve')} title={ct('esc.resolve_title', { trigger: res.trigger.replace(/_/g, ' ') })} impact={[ct('esc.resolve_impact')]}
        onCancel={() => setRes(null)} onConfirm={async (note) => {
          await post(`/v2/escalations/${encodeURIComponent(res.escalation_id)}/resolve`, { resolution, note, ...(resolution === 'exception_granted' ? { exception_expires_at: expiry } : {}) });
          setRes(null); setN((x) => x + 1);
        }}>
        <Field label={ct('esc.resolution')}>{(id) => <select id={id} className="input" value={resolution} onChange={(e) => setResolution(e.target.value as typeof resolution)}>{RESOLUTIONS.map((r) => <option key={r} value={r}>{ct(`esc.res.${r}` as ConsoleKey)}</option>)}</select>}</Field>
        {resolution === 'exception_granted' && <Field label={ct('esc.exception_days')} hint={ct('esc.exception_hint')}>{(id) => <input id={id} className="input" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value.replace(/\D/g, '').slice(0, 3))} />}</Field>}
      </ConfirmDialog>}
    </>
  );
}

export function Backups() {
  const { me } = useApp();
  const [n, setN] = useState(0);
  const [creating, setCreating] = useState(false);
  const [drill, setDrill] = useState<{ busy: boolean; ok: boolean | null; detail: string; error: unknown }>({ busy: false, ok: null, detail: '', error: null });
  const runDrill = async () => {
    setDrill({ busy: true, ok: null, detail: '', error: null });
    try { const r = await post<{ ok: boolean; detail: string }>('/v2/backups/verify', {}); setDrill({ busy: false, ok: r.ok, detail: r.detail, error: null }); setN((x) => x + 1); } catch (e) { setDrill({ busy: false, ok: null, detail: '', error: e }); }
  };
  const [release, setRelease] = useState<LegalHold | null>(null);
  const [users, setUsers] = useState('');
  const [devices, setDevices] = useState('');
  const [incidents, setIncidents] = useState('');
  const scope = { ...(ids(users).length ? { users: ids(users) } : {}), ...(ids(devices).length ? { devices: ids(devices) } : {}), ...(ids(incidents).length ? { incidents: ids(incidents) } : {}) };
  const cols: Col<BackupRun>[] = [
    { id: 'type', header: ct('backups.col.type'), primary: true, cell: (b) => b.type, sort: (b) => b.type },
    { id: 'started', header: ct('backups.col.started'), cell: (b) => <Time ts={b.started_at} />, sort: (b) => b.started_at, exp: (b) => iso(b.started_at) },
    { id: 'size', header: ct('backups.col.size'), cell: (b) => <span className="num">{b.size}</span>, sort: (b) => b.size },
    { id: 'status', header: ct('backups.col.status'), cell: (b) => <Pill tone={b.status === 'ok' ? 'good' : b.status === 'failed' ? 'bad' : 'neutral'}>{b.status}</Pill>, sort: (b) => b.status, exp: (b) => b.status },
    { id: 'verified', header: ct('backups.col.verified'), cell: (b) => (b.verified ? ct('common.yes') : ct('common.no')), sort: (b) => (b.verified ? 1 : 0), exp: (b) => b.verified },
  ];
  const holdCols: Col<LegalHold>[] = [
    { id: 'id', header: ct('holds.col.id'), primary: true, cell: (h) => <span className="mono">{h.hold_id}</span>, sort: (h) => h.hold_id },
    { id: 'reason', header: ct('holds.col.reason'), cell: (h) => <span className="ellipsis">{h.reason}</span>, exp: (h) => h.reason },
    { id: 'by', header: ct('holds.col.by'), cell: (h) => h.created_by, sort: (h) => h.created_by },
    { id: 'scope', header: ct('holds.col.scope'), cell: (h) => <span className="ellipsis">{Object.entries(h.scope).map(([k, v]) => `${k}: ${(v ?? []).join(', ')}`).join('; ')}</span>, exp: (h) => JSON.stringify(h.scope) },
    { id: 'released', header: ct('holds.col.released'), cell: (h) => <Time ts={h.released_at} />, sort: (h) => h.released_at, exp: (h) => iso(h.released_at) },
    ...(can(me, 'releaseLegalHold') ? [{ id: 'act', header: '', exp: () => null, cell: (h: LegalHold) => (h.released_at == null ? <button className="btn sm" onClick={() => setRelease(h)}>{ct('holds.release')}</button> : null) } as Col<LegalHold>] : []),
  ];
  return (
    <>
      <PageHeader title={ct('backups.title')} />
      <DataList<BackupRun> name="backups" label={ct('backups.title')} columns={cols} getKey={(b) => b.backup_id} role="auditor" deps={[n]} unavailable="unavail.backups" load={pageOf<BackupRun>('/v2/backups')}
        empty={{ title: ct('backups.empty.title'), cta: { label: ct('backups.empty.cta'), onClick: () => navigate('/audit') } }} />
      <p className="muted">{ct('backups.note')}</p>
      {can(me, 'verifyBackup') && <p><button className="btn" disabled={drill.busy} onClick={() => void runDrill()}>{drill.busy ? ct('common.working') : ct('backups.drill')}</button></p>}
      {drill.ok !== null && <p role="status" className={drill.ok ? 'muted' : 'notice notice-warn'}>{ct(drill.ok ? 'backups.drill_ok' : 'backups.drill_fail', { detail: drill.detail })}</p>}
      <FailureNotice error={drill.error} />
      <h2 className="section-title">{ct('holds.title')}</h2>
      {can(me, 'createLegalHold') && <button className="btn primary" onClick={() => { setUsers(''); setDevices(''); setIncidents(''); setCreating(true); }}>{ct('holds.new')}</button>}
      <DataList<LegalHold> name="legal-holds" label={ct('holds.title')} columns={holdCols} getKey={(h) => h.hold_id} role="auditor" deps={[n]} unavailable="unavail.holds" load={pageOf<LegalHold>('/v2/legal-holds')}
        empty={{ title: ct('holds.empty.title'), cta: { label: ct('holds.empty.cta'), onClick: () => navigate('/audit') } }} />
      {creating && <ConfirmDialog open destructive={false} confirmLabel={ct('holds.create')} title={ct('holds.new')} impact={[ct('holds.create_impact')]} onCancel={() => setCreating(false)}
        onConfirm={async (reason) => { if (!Object.keys(scope).length) throw new Error(ct('holds.scope_needed')); await post('/v2/legal-holds', { scope, reason }); setCreating(false); setN((x) => x + 1); }}>
        <Field label={ct('holds.f.users')}>{(id) => <input id={id} className="input" value={users} onChange={(e) => setUsers(e.target.value)} />}</Field>
        <Field label={ct('holds.f.devices')}>{(id) => <input id={id} className="input" value={devices} onChange={(e) => setDevices(e.target.value)} />}</Field>
        <Field label={ct('holds.f.incidents')}>{(id) => <input id={id} className="input" value={incidents} onChange={(e) => setIncidents(e.target.value)} />}</Field>
      </ConfirmDialog>}
      {release && <ConfirmDialog open destructive confirmLabel={ct('holds.release')} title={ct('holds.release_title', { id: release.hold_id })} impact={[ct('holds.release_impact')]} onCancel={() => setRelease(null)}
        onConfirm={async (reason) => { await post(`/v2/legal-holds/${encodeURIComponent(release.hold_id)}/release`, { reason }); setRelease(null); setN((x) => x + 1); }} />}
    </>
  );
}
