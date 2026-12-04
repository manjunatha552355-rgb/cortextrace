// Home (item 52): fleet posture score with a ring gauge, the top actions costing the most points, and tiles for
// devices online and silent, open approvals and alerts by severity. Each tile loads on its own and fails on its own.
// Variants by view (item 58): analyst sees everything, developer sees their devices and approvals, executive sees
// posture only.
import { Card, SeverityLabel, Stat } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate } from '../router.ts';
import { can, requiredRole } from '../vm/permissions.ts';
import { computePosture, scorePosture, type Band, type Factor } from '../vm/posture.ts';
import { SEV_ORDER, alertLines } from '../vm/events.ts';
import { relTime } from '../vm/format.ts';
import { classify } from '../vm/errors.ts';
import type { DashboardSummary, Severity } from '../types.ts';
import { DeniedState, PageHeader, Skeleton, StateView, failureState, Time } from '../components/common.tsx';
import { get } from '../api.ts';
import { latestEvents, loadDevices, loadPendingApprovals } from './data.ts';

const BAND_COLOR: Record<Band, string> = { strong: 'var(--good)', fair: 'var(--sev-low)', at_risk: 'var(--sev-medium)', critical: 'var(--sev-critical)' };
/** text variants meet 4.5:1 on the card surface in every theme; the ring keeps the chart colour (the band name is always written out) */
const BAND_TEXT: Record<Band, string> = { strong: 'var(--good-text)', fair: 'var(--accent-text)', at_risk: 'var(--sev-medium-text)', critical: 'var(--sev-critical-text)' };

function Ring({ score, band }: { score: number | null; band: Band | null }) {
  const r = 52, c = 2 * Math.PI * r;
  return (
    <div className="ring" role="img" aria-label={score == null ? ct('home.score_none') : `${ct('home.score')} ${score} / 100, ${ct(`home.band.${band!}`)}`}>
      <svg width="132" height="132" viewBox="0 0 132 132" aria-hidden>
        <circle cx="66" cy="66" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="12" />
        {score != null && <circle cx="66" cy="66" r={r} fill="none" stroke={BAND_COLOR[band!]} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(c * score) / 100} ${c}`} transform="rotate(-90 66 66)" />}
      </svg>
      <div className="ring-n"><span className="num big">{score ?? '–'}</span></div>
    </div>
  );
}

function TileError({ error, retry }: { error: unknown; retry: () => void }) {
  const f = classify(error);
  return <div className="stat tile-err" role="alert"><div className="label">{ct('home.tile_error')}</div>{f.kind !== 'permission_denied' && <button className="btn sm" onClick={retry}>{ct('state.error.retry')}</button>}</div>;
}

export function Home() {
  const { me, view } = useApp();
  const showFleet = view !== 'developer' || can(me, 'listDevices');
  // counts come from one aggregate read (WSC-28): it is what an executive may read, and it spares the browser paging every device; a developer's own devices still come from the lists
  const summaryOk = can(me, 'getDashboardSummary');
  const summary = useAsync(() => (summaryOk ? get<DashboardSummary>('/v2/dashboard/summary') : Promise.resolve(null)), [me.tenant_id, summaryOk]);
  const devices = useAsync(() => (!summaryOk && can(me, 'listDevices') ? loadDevices() : Promise.resolve(null)), [me.tenant_id, summaryOk]);
  const approvals = useAsync(() => (!summaryOk && can(me, 'listApprovals') ? loadPendingApprovals() : Promise.resolve(null)), [me.tenant_id, summaryOk]);
  const sev = { data: summary.data?.alerts_24h ?? null, loading: summary.loading, error: summary.error, reload: summary.reload };
  const latest = useAsync(() => (view === 'analyst' && can(me, 'listEvents') ? latestEvents('HIGH').then((p) => p.items) : Promise.resolve(null)), [me.tenant_id, view]);
  const now = Date.now();
  const sm = summary.data;
  const p = sm
    ? scorePosture({ active: sm.devices.active, online: sm.devices.online, silent: sm.devices.silent, isolated: sm.devices.isolated, risky: sm.devices.at_risk, noBundle: sm.devices.no_bundle, mdmBad: 0,
      approvalsPending: sm.approvals.pending, approvalsWaiting: sm.approvals.waiting_over_15m, oldestApprovalAt: sm.approvals.oldest_at, severity24h: sm.alerts_24h })
    : devices.data ? computePosture({ devices: devices.data, approvals: approvals.data ?? [], severity24h: null, now }) : null;
  const first = summaryOk ? summary : devices;
  const pendingApprovals = sm ? sm.approvals.pending : approvals.data?.length;
  const factorText = (f: Factor) => ct(`factor.${f.id}` as ConsoleKey, { count: f.count });

  if (!summaryOk && !can(me, 'listDevices')) return <><PageHeader title={ct('home.title')} />{view === 'executive' && <p className="muted">{ct('home.exec_note')}</p>}<DeniedState role={requiredRole('getDashboardSummary')} /></>;
  if (first.loading && !first.data) return <><PageHeader title={ct('home.title')} /><Skeleton rows={6} /></>;
  if (first.error) return <StateView state={failureState(first.error, first.reload, 'analyst')}>{null}</StateView>;
  if ((sm ? sm.devices.total === 0 : devices.data?.length === 0) && can(me, 'listEnrolmentTokens')) {
    return <><PageHeader title={ct('home.title')} /><StateView state={{ kind: 'empty', title: ct('home.empty.title'), cta: { label: ct('home.empty.cta'), onClick: () => navigate('/onboarding') } }}>{null}</StateView></>;
  }
  return (
    <>
      <PageHeader title={view === 'developer' ? ct('home.mine') : ct('home.title')} />
      {view === 'executive' && <p className="muted">{ct('home.exec_note')}</p>}
      {view !== 'developer' && (
        <div className="grid cols-2 home-top">
          <Card title={ct('home.score')}>
            <div className="posture">
              <Ring score={p?.score ?? null} band={p?.band ?? null} />
              <div>
                <div className="band" style={{ color: p?.band ? BAND_TEXT[p.band] : undefined }}>{p?.band ? ct(`home.band.${p.band}`) : ct('home.score_none')}</div>
                <p className="muted">{ct('home.trend_none')}</p>
              </div>
            </div>
          </Card>
          <Card title={ct('home.actions')}>
            {p && p.factors.length ? (
              <ol className="actions">
                {p.factors.slice(0, 5).map((f) => (
                  <li key={f.id}>
                    <span>{factorText(f)}</span>
                    <button className="btn sm" onClick={() => navigate(f.route)}>{ct(`factor.${f.id}.cta` as ConsoleKey)}</button>
                  </li>
                ))}
              </ol>
            ) : <p className="muted">{ct('home.actions_none')}</p>}
          </Card>
        </div>
      )}
      <div className="stats tiles">
        {showFleet && p && <Stat label={ct('home.tile.online')} value={p.online} hint={ct('home.tile.online_hint', { total: p.active })} onClick={() => navigate('/devices')} />}
        {showFleet && p && <Stat label={ct('home.tile.silent')} value={p.silent} tone={p.silent ? 'HIGH' : undefined} hint={ct('home.tile.silent_hint')} onClick={() => navigate('/devices')} />}
        {view !== 'executive' && (approvals.error ? <TileError error={approvals.error} retry={approvals.reload} /> : can(me, 'listApprovals') && (
          <Stat label={view === 'developer' ? ct('home.my_approvals') : ct('home.tile.approvals')} value={pendingApprovals ?? '…'}
            hint={p?.oldestApprovalAt ? ct('home.tile.oldest', { time: relTime(p.oldestApprovalAt, now) }) : ct('home.tile.none_waiting')} onClick={() => navigate('/approvals')} />
        ))}
        {view === 'analyst' && p && <Stat label={ct('home.tile.isolated')} value={p.isolated} onClick={() => navigate('/devices')} />}
      </div>
      {view === 'analyst' && summaryOk && (
        <Card title={ct('home.tile.alerts')} sub={ct('home.tile.sev_hint')}>
          {sev.error ? <TileError error={sev.error} retry={sev.reload} /> : sev.loading ? <Skeleton rows={1} /> : (
            <div className="sev-tiles">
              {SEV_ORDER.map((s: Severity) => (
                <button key={s} className="sev-tile" onClick={() => navigate(`/alerts?sev=${s}`)}>
                  <span className="num big">{sev.data?.[s] ?? 0}</span>
                  <SeverityLabel s={s} />
                </button>
              ))}
            </div>
          )}
        </Card>
      )}
      {view === 'analyst' && can(me, 'listEvents') && (
        <Card title={ct('home.latest')}>
          {latest.error ? <TileError error={latest.error} retry={latest.reload} /> : latest.loading ? <Skeleton rows={3} /> : !latest.data?.length ? <p className="muted">{ct('home.latest_none')}</p> : (
            <ul className="latest">
              {latest.data.map((e) => (
                <li key={e.event_id}>
                  <SeverityLabel s={e.severity} />
                  <a href={`/console/events?id=${encodeURIComponent(e.event_id)}`} onClick={(ev) => { ev.preventDefault(); navigate(`/events?id=${encodeURIComponent(e.event_id)}`); }}>{alertLines(e).what}</a>
                  <Time ts={e.timestamp} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </>
  );
}
