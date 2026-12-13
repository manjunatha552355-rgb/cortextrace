// Endpoint protection (items 62 to 75): what the privileged sensor is doing on THIS device, in plain words, and the device
// actions the fleet sent it. Read-only: an employee can see that advanced protection is on but cannot turn it off here, and
// nothing is shown that the sensor did not report. Without a verified sensor the page says so.
import type { PageProps } from '../App.tsx';
import { useQuery, fmtAgo, fmtDateTime } from '../lib.ts';
import { Card, Empty, queryGate, t, type StringKey } from '../ui.tsx';

interface Status { enabled: boolean; state: string; sensor_version: string | null; protocol_version: number | null; activation: { active: string[] } | null; compat_mode: boolean; other_edr: string | null; refused_reason: string | null; activation_reason: string | null; last_heartbeat: number | null; missing_approvals: { approval: string; detail: string }[] }
interface Cmd { command_id: string; type: string; issued_by: string; reason: string; received_at: number; status: string; detail: string }

const KNOWN = ['off', 'connecting', 'refused', 'ready', 'awaiting_consent', 'active', 'degraded', 'heartbeat_lost', 'disabled'];
const CAPS = ['edr', 'device_control', 'dlp_content_inspection', 'isolation', 'ransomware_protection'];

export function EndpointPage(_p: PageProps) {
  const s = useQuery<Status>('sensor.status', null, { interval: 10_000 });
  const c = useQuery<Cmd[]>('sensor.commands', null, { interval: 30_000 });
  const gate = queryGate(s);
  if (gate) return <>{gate}</>;
  const st = s.data!;
  const state = KNOWN.includes(st.state) ? st.state : 'off';
  const caps = (st.activation?.active ?? []).map((x) => x.replace(/^CAPABILITY_/, '').toLowerCase()).filter((x) => CAPS.includes(x));
  return (
    <div>
      <Card title={t('endpoint.title')} sub={t('endpoint.sub')}>
        <p><span className="badge" data-testid="endpoint-state">{t(`endpoint.state.${state}` as StringKey)}</span></p>
        <dl className="kv">
          <div><dt>{t('endpoint.version')}</dt><dd>{st.sensor_version ?? t('endpoint.none')}</dd></div>
          <div><dt>{t('endpoint.caps')}</dt><dd>{caps.length ? caps.map((x) => t(`endpoint.cap.${x}` as StringKey)).join(', ') : t('endpoint.none')}</dd></div>
          <div><dt>{t('endpoint.heartbeat')}</dt><dd>{st.last_heartbeat ? fmtAgo(st.last_heartbeat) : t('endpoint.none')}</dd></div>
        </dl>
        {state === 'off' && <p className="dim">{st.enabled ? t('endpoint.off_enabled') : t('endpoint.off_default')}</p>}
        {st.refused_reason && <div className="banner warn" role="status">{st.refused_reason}</div>}
        {st.missing_approvals.map((m) => <div key={m.approval} className="banner warn" role="status">{t('endpoint.missing', { approval: m.approval })} {m.detail}</div>)}
        {st.other_edr && <p className="dim">{t('endpoint.other_edr', { name: st.other_edr })}</p>}
        <p className="dim">{t('endpoint.cannot_disable')}</p>
      </Card>
      <Card title={t('endpoint.actions_title')} flush>
        {!c.data?.length ? <Empty title={t('endpoint.no_actions')}>{t('endpoint.no_actions_body')}<p><button className="btn sm" onClick={() => void c.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table" data-testid="endpoint-actions">
            <thead><tr><th>{t('endpoint.col.when')}</th><th>{t('endpoint.col.action')}</th><th>{t('endpoint.col.by')}</th><th>{t('endpoint.col.reason')}</th><th>{t('endpoint.col.result')}</th></tr></thead>
            <tbody>{c.data.map((x) => (
              <tr key={x.command_id}><td title={fmtDateTime(x.received_at)}>{fmtAgo(x.received_at)}</td><td>{x.type.replace(/_/g, ' ')}</td><td>{x.issued_by}</td><td>{x.reason}</td><td><span className="badge">{x.status}</span> {x.detail}</td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
