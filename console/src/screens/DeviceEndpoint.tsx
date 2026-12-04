// The endpoint half of the device page (items 62 to 64, 72, 75): sensor status, Health (score factors and compliance checks
// with fix guidance), Software (inventory with known vulnerabilities), Processes (live tree with a kill action) and Network.
// A device that has reported nothing says so; no tab shows a number the device did not send.
import { useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { get, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate } from '../router.ts';
import { can } from '../vm/permissions.ts';
import { absTime } from '../vm/format.ts';
import type { AgentEvent, CheckRow, Command, Device, DeviceSensor, ProcNode, Vuln } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { Pill, StateView, Time, failureState, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';
import { HealthPill } from './Devices.tsx';

export const SENSOR_TABS = ['health', 'software', 'processes', 'network'] as const;
export type SensorTab = (typeof SENSOR_TABS)[number];

const tone = (s: string) => (s === 'active' ? 'good' : s === 'degraded' ? 'warn' : s === 'inactive' || s === 'disabled' ? 'neutral' : 'warn') as 'good' | 'warn' | 'neutral';
function Kv({ rows }: { rows: [string, React.ReactNode][] }) {
  return <dl className="kv">{rows.map(([k, v]) => <div key={k} className="kv-row"><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
}

/** Sensor status for the overview tab: what the sensor says it does, and what it is waiting for. */
export function SensorPanel({ id }: { id: string }) {
  const q = useAsync(() => get<DeviceSensor>(`/v2/devices/${encodeURIComponent(id)}/sensor`), [id]);
  if (q.loading && !q.data) return <Skeleton rows={2} />;
  if (!q.data) return <StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView>;
  const s = q.data.sensor;
  return (
    <Card title={ct('ep.sensor.title')} sub={q.data.reported_at ? `${ct('ep.sensor.reported')}: ${absTime(q.data.reported_at)}` : undefined}>
      {!s ? <p className="muted">{ct('ep.sensor.none')}</p> : (
        <>
          <Kv rows={[
            [ct('ep.sensor.status'), <Pill tone={tone(s.status)}>{ct(`ep.sensor.s.${s.status}` as ConsoleKey)}</Pill>],
            [ct('ep.sensor.version'), s.version ?? ct('common.none')],
            [ct('ep.sensor.caps'), s.active.length ? s.active.map((c) => ct(`ep.cap.${c}` as ConsoleKey)).join(', ') : ct('common.none')],
          ]} />
          {s.missing_approvals.map((m) => <p key={m.approval} className="notice notice-warn" role="status">{ct('ep.sensor.missing', { approval: m.approval })}: {m.detail}</p>)}
          {s.other_edr && <p className="muted">{ct('ep.sensor.other_edr', { name: s.other_edr })}</p>}
        </>
      )}
    </Card>
  );
}

export function HealthTab({ id }: { id: string }) {
  const sensor = useAsync(() => get<DeviceSensor>(`/v2/devices/${encodeURIComponent(id)}/sensor`), [id]);
  const checks = useAsync(() => get<{ items: CheckRow[] }>(`/v2/devices/${encodeURIComponent(id)}/checks`), [id]);
  const inv = sensor.data?.inventory ?? null;
  return (
    <>
      <Card title={ct('ep.health.title')}>
        {sensor.loading && !sensor.data ? <Skeleton rows={1} /> : !sensor.data ? <StateView state={failureState(sensor.error, sensor.reload, 'analyst')}>{null}</StateView> : !sensor.data.health ? <p className="muted">{ct('ep.health.none')}</p> : (
          <>
            <p><HealthPill score={sensor.data.health.score} /></p>
            <ul className="impact">{sensor.data.health.factors.map((f) => <li key={f.factor}>{ct('ep.health.factor', { factor: f.factor })}: {f.points}</li>)}</ul>
          </>
        )}
        {sensor.data?.stale && <p className="notice notice-warn" role="status">{ct('ep.health.stale', { days: 7 })}</p>}
      </Card>
      <Card title={ct('ep.checks.title')}>
        {checks.loading && !checks.data ? <Skeleton rows={3} /> : !checks.data ? <StateView state={failureState(checks.error, checks.reload, 'analyst')}>{null}</StateView> : !checks.data.items.length ? <p className="muted">{ct('ep.checks.none')}</p> : (
          <ul className="checks">
            {checks.data.items.map((c) => (
              <li key={c.check_id}>
                <Pill tone={c.status === 'pass' ? 'good' : c.status === 'fail' ? 'bad' : 'neutral'}>{ct(`ep.checks.${c.status}` as ConsoleKey)}</Pill> <strong>{c.title}</strong>
                <div className="muted">{ct('ep.checks.evidence')}: {c.evidence}</div>
                {c.status !== 'pass' && c.fix && <div>{ct('ep.checks.fix')}: {c.fix}</div>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title={ct('ep.inv.title')}>
        {!inv ? <p className="muted">{ct('ep.inv.none')}</p> : (
          <Kv rows={[
            [ct('ep.inv.os'), `${inv.os.name} ${inv.os.version}${inv.os.build ? ` (${inv.os.build})` : ''}`],
            [ct('ep.inv.model'), inv.hardware.model ?? ct('ep.not_reported')], [ct('ep.inv.cpu'), inv.hardware.cpu ? `${inv.hardware.cpu}${inv.hardware.cpu_cores ? ` × ${inv.hardware.cpu_cores}` : ''}` : ct('ep.not_reported')],
            [ct('ep.inv.ram'), inv.hardware.ram_mb != null ? ct('ep.inv.ram_value', { mb: inv.hardware.ram_mb }) : ct('ep.not_reported')], [ct('ep.inv.disk'), inv.hardware.disk_gb != null ? ct('ep.inv.disk_value', { gb: inv.hardware.disk_gb }) : ct('ep.not_reported')],
            [ct('ep.inv.boot'), inv.os.last_boot ? <Time ts={inv.os.last_boot} /> : ct('ep.not_reported')], [ct('ep.inv.users'), inv.users.join(', ') || ct('ep.not_reported')],
            [ct('ep.inv.ips'), inv.ips.join(', ') || ct('ep.not_reported')], [ct('ep.inv.macs'), inv.macs.join(', ') || ct('ep.not_reported')], [ct('ep.inv.security'), inv.security_products.join(', ') || ct('ep.not_reported')],
          ]} />
        )}
      </Card>
    </>
  );
}

export function SoftwareTab({ id }: { id: string }) {
  const sensor = useAsync(() => get<DeviceSensor>(`/v2/devices/${encodeURIComponent(id)}/sensor`), [id]);
  const vulns = useAsync(() => get<{ items: Vuln[] }>('/v2/vulnerabilities', { device: id, limit: 500 }), [id]);
  if (sensor.loading && !sensor.data) return <Skeleton />;
  if (!sensor.data) return <StateView state={failureState(sensor.error, sensor.reload, 'analyst')}>{null}</StateView>;
  const soft = sensor.data.inventory?.software ?? [];
  if (!soft.length) return <p className="muted">{sensor.data.inventory ? ct('ep.soft.none') : ct('ep.inv.none')}</p>;
  type S = (typeof soft)[number] & { vulns: Vuln[] };
  const rows: S[] = soft.map((s) => ({ ...s, vulns: (vulns.data?.items ?? []).filter((v) => v.software.toLowerCase() === s.name.toLowerCase()) }));
  const cols: Col<S>[] = [
    { id: 'name', header: ct('ep.soft.col.name'), cell: (s) => s.name, sort: (s) => s.name },
    { id: 'version', header: ct('ep.soft.col.version'), cell: (s) => <span className="mono">{s.version ?? ''}</span>, sort: (s) => s.version, exp: (s) => s.version },
    { id: 'kind', header: ct('ep.soft.col.kind'), cell: (s) => (s.kind ?? 'app').replace(/_/g, ' '), sort: (s) => s.kind, exp: (s) => s.kind },
    { id: 'vuln', header: ct('ep.soft.col.vuln'), cell: (s) => (s.vulns.length ? <Pill tone={s.vulns.some((v) => v.kev) ? 'bad' : 'warn'}>{ct('ep.soft.vulnerable', { count: s.vulns.length })}: {s.vulns.map((v) => v.cve_id).join(', ')}</Pill> : ct('ep.soft.clean')), sort: (s) => s.vulns.length, exp: (s) => s.vulns.map((v) => v.cve_id).join(' ') },
  ];
  return (
    <DataList<S> name={`software-${id}`} label={ct('ep.soft.title')} columns={cols} getKey={(s) => `${s.name}@${s.version}`} role="analyst" deps={[vulns.data, sensor.data]} load={async () => ({ items: rows, next_cursor: null })}
      empty={{ title: ct('ep.soft.none'), cta: { label: ct('nav.vulnerabilities'), onClick: () => navigate('/vulnerabilities') } }} />
  );
}

function Tree({ nodes, depth, onKill, canKill }: { nodes: ProcNode[]; depth: number; onKill: (n: ProcNode) => void; canKill: boolean }) {
  return (
    <ul className="tree" role={depth === 0 ? 'tree' : 'group'}>
      {nodes.map((n) => (
        <li key={n.pid} role="treeitem" aria-expanded={n.children.length ? true : undefined}>
          <span className="mono">{n.pid}</span> <strong>{n.exe.split(/[\\/]/).pop()}</strong> <span className="muted ellipsis" title={n.cmdline}>{n.cmdline}</span>{' '}
          <span className="muted">{ct('ep.proc.counts', { network: n.network, files: n.files, dns: n.dns })}</span>
          {n.signer && <> <Pill tone="good">{n.signer}</Pill></>}
          {canKill && <> <button className="btn sm danger" onClick={() => onKill(n)}>{ct('ep.proc.kill')}</button></>}
          {n.children.length > 0 && <Tree nodes={n.children} depth={depth + 1} onKill={onKill} canKill={canKill} />}
        </li>
      ))}
    </ul>
  );
}

export function ProcessesTab({ device }: { device: Device }) {
  const { me } = useApp();
  const [hours, setHours] = useState(1);
  const [kill, setKill] = useState<ProcNode | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const q = useAsync(() => get<{ roots: ProcNode[]; truncated: boolean }>(`/v2/devices/${encodeURIComponent(device.device_id)}/processes`, { from: Date.now() - hours * 3_600_000, to: Date.now() }), [device.device_id, hours]);
  return (
    <>
      <label className="facet"><span className="facet-l">{ct('ep.proc.window')}</span>
        <select className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>{[[1, 'ep.proc.w1'], [6, 'ep.proc.w6'], [24, 'ep.proc.w24']].map(([h, k]) => <option key={h} value={h}>{ct(k as ConsoleKey)}</option>)}</select></label>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      {q.loading && !q.data ? <Skeleton /> : !q.data ? <StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView> : !q.data.roots.length ? (
        <StateView state={{ kind: 'empty', title: ct('ep.proc.none'), cta: { label: ct('ep.cta.privileged'), onClick: () => navigate('/privileged') } }}>{null}</StateView>
      ) : (
        <>
          {q.data.truncated && <p className="notice notice-warn" role="status">{ct('ep.proc.truncated')}</p>}
          <Card title={ct('ep.proc.title')}><Tree nodes={q.data.roots} depth={0} canKill={can(me, 'killDeviceProcess')} onKill={(n) => { setNote(null); setKill(n); }} /></Card>
        </>
      )}
      {kill && (
        <ConfirmDialog open destructive title={ct('ep.proc.kill_title', { pid: kill.pid, name: device.hostname })} confirmLabel={ct('ep.proc.kill')} typedConfirmation={String(kill.pid)}
          impact={[ct('ep.proc.kill_impact'), ct('ep.audited')]} onCancel={() => setKill(null)}
          onConfirm={async (reason) => { const r = await post<Command>(`/v2/devices/${encodeURIComponent(device.device_id)}/processes/${kill.pid}/kill`, { reason }); setKill(null); setNote(ct('ep.proc.kill_sent', { pid: kill.pid, status: r.status })); }} />
      )}
    </>
  );
}

const netCols: Col<AgentEvent>[] = [
  { id: 'ts', header: ct('ep.when'), cell: (e) => <Time ts={e.timestamp} />, sort: (e) => e.timestamp, exp: (e) => new Date(e.timestamp).toISOString() },
  { id: 'what', header: ct('ep.net.col.what'), cell: (e) => { const p = e.payload as Record<string, unknown>; return <span className="mono ellipsis">{String(p.subtype).replace(/_/g, ' ')}: {String(p.host ?? p.name ?? p.remote_ip ?? '')}{p.remote_port ? `:${String(p.remote_port)}` : ''}</span>; }, search: (e) => JSON.stringify(e.payload), exp: (e) => JSON.stringify(e.payload) },
  { id: 'pid', header: ct('ep.net.col.process'), cell: (e) => <span className="num">{String((e.payload as Record<string, unknown>).pid ?? '')}</span>, exp: (e) => String((e.payload as Record<string, unknown>).pid ?? '') },
];
export function NetworkTab({ id }: { id: string }) {
  return (
    <DataList<AgentEvent> name={`network-${id}`} label={ct('ep.net.title')} columns={netCols} getKey={(e) => e.event_id} role="analyst" deps={[id]}
      load={pageOf<AgentEvent>('/v2/events', { device: id, type: 'sensor_event', from: Date.now() - 86_400_000, limit: 500 })}
      transform={(rows) => rows.filter((e) => ['network_connect', 'dns_query'].includes(String((e.payload as Record<string, unknown>).subtype)))}
      empty={{ title: ct('ep.net.none'), cta: { label: ct('ep.cta.privileged'), onClick: () => navigate('/privileged') } }} />
  );
}
