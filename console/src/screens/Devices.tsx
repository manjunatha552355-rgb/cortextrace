// Devices list and the device detail page (tabs Overview, Activity, Risk, Policies, History, Audit log) with the
// device actions lock, wipe, isolate, release, uninstall token and certificate revoke through the existing routes.
import { useState } from 'react';
import { Card, SeverityLabel } from '../../../src/renderer/ui/components.tsx';
import { ENTITY_TABS, type EntityTab } from '../../../src/renderer/ui/contracts.ts';
import { ct, type ConsoleKey } from '../strings.ts';
import { get, pageOf, post, allPages } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, params, useLocation, useParam } from '../router.ts';
import { can } from '../vm/permissions.ts';
import { healthOf } from '../vm/posture.ts';
import { ACTIONS, pathFor, typedPhrase, type ActionPlan } from '../vm/device-actions.ts';
import { absTime } from '../vm/format.ts';
import { SEV_ORDER, summarize } from '../vm/events.ts';
import type { AgentEvent, AuditEntry, Command, Device, Page, QueryResponse, Severity } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { CopyButton, FailureNotice, Field, Modal, PageHeader, Pill, StateView, TabPanel, Tabs, Time, failureState, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';
import { auditCols, useChainCheck } from './Audit.tsx';
import { isDeviceHistory, touchesDevice } from '../vm/audit.ts';
import { ApiFailure } from '../vm/errors.ts';
import { eventCols } from './Events.tsx';
import { HealthTab, NetworkTab, ProcessesTab, SENSOR_TABS, SensorPanel, SoftwareTab } from './DeviceEndpoint.tsx';

const healthTone = (s: number | null) => (healthOf(s) === 'healthy' ? 'good' : healthOf(s) === 'at_risk' ? 'bad' : healthOf(s) === 'needs_attention' ? 'warn' : 'neutral') as 'good' | 'warn' | 'bad' | 'neutral';
export const HealthPill = ({ score }: { score: number | null }) => <Pill tone={healthTone(score)}>{ct(`health.${healthOf(score)}`)}{score != null ? ` ${Math.round(score)}` : ''}</Pill>;
export const StatusPill = ({ d }: { d: Device }) => <Pill tone={d.status === 'active' ? 'good' : d.status === 'stale' ? 'warn' : 'bad'}>{ct(`status.${d.status}`)}</Pill>;

const cols: Col<Device>[] = [
  { id: 'host', header: ct('devices.col.host'), primary: true, cell: (d) => <span className="ellipsis">{d.hostname}</span>, sort: (d) => d.hostname, search: (d) => `${d.hostname} ${d.device_id} ${d.tags.join(' ')}` },
  { id: 'os', header: ct('devices.col.os'), cell: (d) => `${d.os} ${d.os_version}`, sort: (d) => d.os, exp: (d) => `${d.os} ${d.os_version}` },
  { id: 'status', header: ct('devices.col.status'), cell: (d) => <StatusPill d={d} />, sort: (d) => d.status },
  { id: 'health', header: ct('devices.col.health'), cell: (d) => <HealthPill score={d.health_score} />, sort: (d) => d.health_score, exp: (d) => d.health_score },
  { id: 'isolation', header: ct('devices.col.isolation'), cell: (d) => (d.isolation_state === 'none' ? ct(`iso.${d.isolation_state}`) : <Pill tone={d.isolation_state === 'isolated' ? 'bad' : 'warn'}>{ct(`iso.${d.isolation_state}`)}</Pill>), sort: (d) => d.isolation_state, exp: (d) => d.isolation_state },
  { id: 'seen', header: ct('devices.col.seen'), cell: (d) => <Time ts={d.last_seen} />, sort: (d) => d.last_seen, exp: (d) => (d.last_seen ? new Date(d.last_seen).toISOString() : null) },
  { id: 'owner', header: ct('devices.col.owner'), cell: (d) => d.owner_user_id ?? '', sort: (d) => d.owner_user_id },
  { id: 'version', header: ct('devices.col.version'), cell: (d) => d.engine_version ?? '', sort: (d) => d.engine_version },
  { id: 'tags', header: ct('devices.col.tags'), cell: (d) => d.tags.join(', '), exp: (d) => d.tags.join(' ') },
];

export function Devices() {
  const [status, setStatus] = useParam('status');
  const [os, setOs] = useParam('os');
  const [health, setHealth] = useParam('health');
  const loc = useLocation();
  void loc;
  return (
    <>
      <PageHeader title={ct('devices.title')} />
      <DataList<Device> name="devices" label={ct('devices.title')} columns={cols} getKey={(d) => d.device_id} role="analyst" deps={[status, os, health]}
        load={pageOf<Device>('/v2/devices', { status, os, health })}
        onOpen={(d) => navigate(`/devices/${encodeURIComponent(d.device_id)}`)}
        empty={{ title: ct('devices.empty.title'), cta: { label: ct('devices.empty.cta'), onClick: () => navigate('/enrolment') } }}
        toolbar={<>
          <label className="facet"><span className="facet-l">{ct('devices.filter.status')}</span>
            <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">{ct('list.filter_all')}</option>{(['active', 'stale', 'revoked', 'retired'] as const).map((s) => <option key={s} value={s}>{ct(`status.${s}`)}</option>)}</select></label>
          <label className="facet"><span className="facet-l">{ct('devices.filter.os')}</span>
            <select className="input" value={os} onChange={(e) => setOs(e.target.value)}><option value="">{ct('list.filter_all')}</option>{['windows', 'macos', 'linux'].map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
          <label className="facet"><span className="facet-l">{ct('devices.filter.health')}</span>
            <select className="input" value={health} onChange={(e) => setHealth(e.target.value)}><option value="">{ct('list.filter_all')}</option>{(['healthy', 'needs_attention', 'at_risk'] as const).map((s) => <option key={s} value={s}>{ct(`health.${s}`)}</option>)}</select></label>
        </>} />
    </>
  );
}

function Kv({ rows }: { rows: [string, React.ReactNode][] }) {
  return <dl className="kv">{rows.map(([k, v]) => <div key={k} className="kv-row"><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
}

function ActionDialog({ plan, device, onClose, onDone }: { plan: ActionPlan; device: Device; onClose: () => void; onDone: () => void }) {
  const [lock, setLock] = useState('');
  const [token, setToken] = useState<{ token: string; expires_at: number } | null>(null);
  if (token) {
    return (
      <Modal title={ct('device.token_title')} onClose={() => { onClose(); onDone(); }} footer={<button className="btn primary" onClick={() => { onClose(); onDone(); }}>{ct('common.close')}</button>}>
        <p className="muted">{ct('common.shown_once')}</p>
        <p><code className="token mono" data-testid="uninstall-token">{token.token}</code> <CopyButton value={token.token} /></p>
        <p>{ct('device.token_expires', { time: absTime(token.expires_at) })}</p>
      </Modal>
    );
  }
  const phrase = typedPhrase(plan, device);
  return (
    <ConfirmDialog open title={ct(plan.title, { name: device.hostname })} destructive={plan.destructive} confirmLabel={ct(plan.label)} typedConfirmation={phrase}
      impact={[ct(plan.impact), ct('device.impact.audited')]} onCancel={onClose}
      onConfirm={async (reason) => {
        const r = await post<Command | { token: string; expires_at: number }>(pathFor(plan, device.device_id), plan.route.body(reason, { lockMessage: lock || undefined, typed: phrase }));
        if ('token' in r) setToken(r); else { onDone(); onClose(); }
      }}>
      {plan.id === 'lock' && <Field label={ct('device.lock_message')}>{(id) => <input id={id} className="input" value={lock} maxLength={200} onChange={(e) => setLock(e.target.value)} />}</Field>}
    </ConfirmDialog>
  );
}

function SeverityBuckets({ id }: { id: string }) {
  const q = useAsync(async () => {
    const now = Date.now();
    const r = await post<QueryResponse>('/v2/query', { from: now - 7 * 86_400_000, to: now, filters: { device_ids: [id] }, group_by: ['severity'], limit: 1 });
    const out: Partial<Record<Severity, number>> = {};
    for (const b of r.buckets ?? []) out[String(b.key.severity) as Severity] = b.count;
    return out;
  }, [id]);
  if (q.loading) return <Skeleton rows={1} />;
  if (q.error) return <StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView>;
  return <div className="sev-tiles">{SEV_ORDER.map((s) => <div key={s} className="sev-tile"><span className="num big">{q.data?.[s] ?? 0}</span><SeverityLabel s={s} /></div>)}</div>;
}

/** The log the device itself keeps, as shipped to the server (items 28, 81). A device that never shipped one shows the empty state. */
function DeviceChain({ id }: { id: string }) {
  const check = useChainCheck(id);
  const load = async (cursor: string | null): Promise<Page<AuditEntry>> => {
    try { return await pageOf<AuditEntry>('/v2/audit', { device: id, limit: 100 })(cursor); }
    catch (e) { if (e instanceof ApiFailure && e.status === 404) return { items: [], next_cursor: null }; throw e; }
  };
  return (
    <section>
      <h2 className="section-title">{ct('device.chain.title')}</h2>
      <p className="muted">{ct('device.chain.note')}</p>
      <div className="actions-bar">{check.button}</div>
      {check.status}
      <FailureNotice error={check.error} />
      <DataList<AuditEntry> name="device-chain" label={ct('device.chain.title')} columns={auditCols()} getKey={(e) => `${e.seq}:${e.hash}`} role="auditor" deps={[id]} load={load}
        empty={{ title: ct('device.chain.empty'), cta: { label: ct('nav.audit'), onClick: () => navigate('/audit') } }} />
    </section>
  );
}

export function DeviceDetail({ id }: { id: string }) {
  const { me } = useApp();
  const loc = useLocation();
  // the six shared tabs plus the endpoint tabs (health, software, processes, network), in the order the spec lists them
  const TAB_ORDER = ['overview', 'health', 'software', 'processes', 'network', 'activity', 'risk', 'policies', 'history', 'audit'] as const;
  type DetailTab = (typeof TAB_ORDER)[number];
  const tab: DetailTab = (TAB_ORDER as readonly string[]).includes(params(loc.search).get('tab') ?? '') ? (params(loc.search).get('tab') as DetailTab) : 'overview';
  const q = useAsync(() => get<Device>(`/v2/devices/${encodeURIComponent(id)}`), [id]);
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const setTab = (t: DetailTab) => navigate(`/devices/${encodeURIComponent(id)}?tab=${t}`, true);
  const back = <button className="btn ghost sm" onClick={() => navigate('/devices')}>← {ct('device.back')}</button>;
  if (q.loading && !q.data) return <><PageHeader title="…" back={back} /><Skeleton /></>;
  if (!q.data) return <><PageHeader title={id} back={back} /><StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView></>;
  const d = q.data;
  const allowed = (a: ActionPlan) => a.when(d) && can(me, a.route.path.includes('uninstall') ? 'issueUninstallToken' : a.route.path.includes('revoke') ? 'revokeDevice' : 'createDeviceAction');
  const tabs = TAB_ORDER.map((t) => ({ id: t, label: (ENTITY_TABS as readonly string[]).includes(t) ? ct(`tabs.${t as EntityTab}`) : ct(`ep.tab.${t as (typeof SENSOR_TABS)[number]}`) }));
  const eventsCols = eventCols();
  return (
    <>
      <PageHeader title={<>{d.hostname} <StatusPill d={d} /> <HealthPill score={d.health_score} />{d.isolation_state !== 'none' && <> <Pill tone={d.isolation_state === 'isolated' ? 'bad' : 'warn'}>{ct(`iso.${d.isolation_state}`)}</Pill></>}</>} back={back}>
        <div className="actions-bar" role="group" aria-label={ct('device.actions')}>
          {ACTIONS.filter(allowed).map((a) => <button key={a.id} className={`btn${a.destructive ? ' danger' : ''}`} onClick={() => { setNote(null); setPlan(a); }}>{ct(a.label)}</button>)}
        </div>
      </PageHeader>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      <TabPanel id={tab}>
        {tab === 'overview' && (
          <><Card><Kv rows={[
            [ct('device.kv.id'), <span className="mono">{d.device_id}</span>], [ct('device.kv.status'), ct(`status.${d.status}`)], [ct('devices.col.isolation'), ct(`iso.${d.isolation_state}`)],
            [ct('device.kv.os'), `${d.os} ${d.os_version}`], [ct('device.kv.mode'), d.mode], [ct('device.kv.owner'), d.owner_user_id ?? ct('common.none')],
            [ct('device.kv.seen'), <Time ts={d.last_seen} />], [ct('device.kv.enrolled'), <Time ts={d.created_at} />], [ct('device.kv.cert'), d.cert_not_after ? absTime(d.cert_not_after) : ct('common.unknown')],
            [ct('device.kv.engine'), d.engine_version ?? ct('common.unknown')], [ct('device.kv.sensor'), d.sensor_version ?? ct('common.none')], [ct('device.kv.caps'), d.sensor_capabilities.join(', ') || ct('common.none')],
            [ct('device.kv.mdm'), d.mdm_compliant == null ? ct('common.unknown') : d.mdm_compliant ? ct('device.kv.mdm_ok') : ct('device.kv.mdm_bad')], [ct('device.kv.tags'), d.tags.join(', ') || ct('common.none')],
          ]} /></Card>
          <SensorPanel id={d.device_id} /></>
        )}
        {tab === 'health' && <HealthTab id={d.device_id} />}
        {tab === 'software' && <SoftwareTab id={d.device_id} />}
        {tab === 'processes' && <ProcessesTab device={d} />}
        {tab === 'network' && <NetworkTab id={d.device_id} />}
        {tab === 'activity' && (
          <DataList<AgentEvent> name={`events-${d.device_id}`} label={ct('tabs.activity')} columns={eventsCols} getKey={(e) => e.event_id} role="analyst" deps={[d.device_id]}
            load={pageOf<AgentEvent>('/v2/events', { device: d.device_id, from: Date.now() - 7 * 86_400_000, limit: 100 })}
            empty={{ title: ct('device.activity.empty'), cta: { label: ct('nav.events'), onClick: () => navigate('/events') } }} />
        )}
        {tab === 'risk' && (
          <Card title={ct('device.risk.score')}>
            {d.health_score == null ? <p className="muted">{ct('device.risk.none')}</p> : <p><HealthPill score={d.health_score} /></p>}
            <h3 className="section-title">{ct('device.risk.events')}</h3>
            {can(me, 'query') ? <SeverityBuckets id={d.device_id} /> : null}
          </Card>
        )}
        {tab === 'policies' && (
          <Card><p className="muted">{ct('device.policies.note')}</p>
            {d.bundle_sha256 ? <Kv rows={[[ct('device.kv.bundle'), <span className="mono">{d.bundle_sha256}</span>]]} /> : <p>{ct('device.policies.none')}</p>}
            <button className="btn" onClick={() => navigate('/policies')}>{ct('nav.policies')}</button>
          </Card>
        )}
        {(tab === 'history' || tab === 'audit') && (
          <>
            {tab === 'history' ? <p className="muted">{ct('device.history.note')}</p> : <><DeviceChain id={d.device_id} /><h2 className="section-title">{ct('device.audit.server')}</h2></>}
            <DataList<AuditEntry> name={`audit-${tab}-${d.device_id}`} label={ct(`tabs.${tab}` as ConsoleKey)} columns={auditCols()} getKey={(e) => `${e.seq}:${e.hash}`} role="auditor" deps={[d.device_id, tab]}
              load={pageOf<AuditEntry>('/v2/audit', { limit: 100 })}
              transform={(rows) => rows.filter((r) => (tab === 'history' ? isDeviceHistory(r, d.device_id) : touchesDevice(r, d.device_id)))}
              empty={{ title: ct('device.audit.empty'), cta: { label: ct('nav.audit'), onClick: () => navigate('/audit') } }} />
          </>
        )}
      </TabPanel>
      {plan && <ActionDialog plan={plan} device={d} onClose={() => setPlan(null)} onDone={() => { setNote(ct('device.sent', { status: '✓' })); q.reload(); }} />}
      <FailureNotice error={null} />
    </>
  );
}
void allPages;
