// Quarantine (item 62) and ransomware incidents (item 71). A restore is a signed command to the device: it needs a reason
// and the device name typed, and the screen shows what the device has reported back, never an assumed success.
import { useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct } from '../strings.ts';
import { allPages, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync, useInterval } from '../hooks.ts';
import { navigate } from '../router.ts';
import { can } from '../vm/permissions.ts';
import type { Command, Incident, QuarantineItem } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { PageHeader, Pill, StateView, Time, failureState, Skeleton, CopyButton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const base = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p;
const state = (q: QuarantineItem) => (q.restored_at != null ? 'restored' : q.restore_pending ? 'pending' : 'quarantined');

export function Quarantine() {
  const { me } = useApp();
  const [target, setTarget] = useState<QuarantineItem | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const cols: Col<QuarantineItem>[] = [
    { id: 'file', header: ct('ep.quar.col.file'), primary: false, cell: (q) => <span className="mono ellipsis" title={q.original_path}>{base(q.original_path)}</span>, sort: (q) => q.original_path, search: (q) => `${q.original_path} ${q.sha256} ${q.reason}`, exp: (q) => q.original_path },
    { id: 'host', header: ct('ep.host'), cell: (q) => <button className="link-btn" onClick={() => navigate(`/devices/${encodeURIComponent(q.device_id)}`)}>{q.hostname ?? q.device_id}</button>, sort: (q) => q.hostname, exp: (q) => q.hostname },
    { id: 'reason', header: ct('ep.quar.col.reason'), cell: (q) => <span className="ellipsis">{q.reason}</span>, exp: (q) => q.reason },
    { id: 'hash', header: ct('ep.quar.col.hash'), cell: (q) => <><span className="mono">{q.sha256.slice(0, 12)}…</span> <CopyButton value={q.sha256} /></>, exp: (q) => q.sha256 },
    { id: 'at', header: ct('ep.quar.col.at'), cell: (q) => <Time ts={q.quarantined_at} />, sort: (q) => q.quarantined_at, exp: (q) => new Date(q.quarantined_at).toISOString() },
    { id: 'status', header: ct('ep.status'), cell: (q) => <Pill tone={state(q) === 'restored' ? 'good' : state(q) === 'pending' ? 'warn' : 'neutral'}>{ct(`ep.quar.s.${state(q)}`)}</Pill>, sort: (q) => state(q), exp: (q) => state(q) },
    { id: 'act', header: ct('ep.actions'), cell: (q) => (can(me, 'restoreQuarantine') && state(q) === 'quarantined' ? <button className="btn sm" onClick={() => { setNote(null); setTarget(q); }}>{ct('ep.quar.restore')}</button> : null) },
  ];
  return (
    <>
      <PageHeader title={ct('ep.quar.title')} />
      <p className="muted">{ct('ep.quar.sub')}</p>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      <DataList<QuarantineItem> name="quarantine" label={ct('ep.quar.title')} columns={cols} getKey={(q) => `${q.device_id}:${q.quarantine_id}`} role="analyst" deps={[rev]}
        load={pageOf<QuarantineItem>('/v2/quarantine')}
        empty={{ title: ct('ep.quar.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} />
      <p className="muted">{ct('ep.no_sensor.body')}</p>
      {target && (
        <ConfirmDialog open destructive={false} title={ct('ep.quar.restore_title', { file: base(target.original_path), name: target.hostname ?? target.device_id })} confirmLabel={ct('ep.quar.restore')}
          typedConfirmation={target.hostname ?? undefined} impact={[ct('ep.quar.restore_impact', { reason: target.reason }), ct('ep.audited')]} onCancel={() => setTarget(null)}
          onConfirm={async (reason) => { await post<Command>(`/v2/quarantine/${encodeURIComponent(target.quarantine_id)}/restore`, { reason }); setTarget(null); setNote(ct('ep.quar.restore_sent')); setRev((n) => n + 1); }} />
      )}
    </>
  );
}

export function Ransomware() {
  const { me } = useApp();
  const q = useAsync(() => allPages(pageOf<Incident>('/v2/ransomware/incidents'), 5), []);
  // a restore the device has not reported back yet: refresh every 15 seconds while the tab is open
  useInterval(q.reload, 15_000);
  const [target, setTarget] = useState<Incident | null>(null);
  const [note, setNote] = useState<string | null>(null);
  if (q.loading && !q.data) return <><PageHeader title={ct('ep.ransom.title')} /><Skeleton /></>;
  if (!q.data) return <><PageHeader title={ct('ep.ransom.title')} /><StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView></>;
  return (
    <>
      <PageHeader title={ct('ep.ransom.title')} />
      <p className="muted">{ct('ep.ransom.sub')}</p>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      {!q.data.length ? (
        <StateView state={{ kind: 'empty', title: ct('ep.ransom.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }}>{null}</StateView>
      ) : q.data.map((i) => (
        <Card key={`${i.device_id}:${i.incident_id}`} title={<>{i.hostname ?? i.device_id} <Pill tone={i.status === 'restored' ? 'good' : i.status === 'open' ? 'bad' : 'warn'}>{ct(`ep.ransom.s.${i.status}`)}</Pill></>}
          sub={ct('ep.ransom.when', { time: new Date(i.ts).toISOString().replace('T', ' ').slice(0, 19) })}
          right={can(me, 'restoreDeviceFiles') && (i.status === 'open') ? <button className="btn danger" onClick={() => { setNote(null); setTarget(i); }}>{ct('ep.ransom.restore')}</button> : undefined}>
          <dl className="kv">
            <div className="kv-row"><dt>{ct('ep.ransom.signals')}</dt><dd>{i.signals.map((s) => s.replace(/_/g, ' ')).join(', ')}</dd></div>
            <div className="kv-row"><dt>{ct('ep.ransom.files', { n: i.files_affected })}</dt><dd>{ct('ep.ransom.cached', { n: i.cached_files })}</dd></div>
            <div className="kv-row"><dt>{ct('ep.ransom.chain')}</dt><dd className="mono">{i.process_chain.length ? i.process_chain.join(' → ') : ct('ep.not_reported')} (pid {i.pid})</dd></div>
          </dl>
          {i.status === 'restoring' && <p className="notice notice-warn" role="status">{ct('ep.ransom.progress', { n: i.cached_files })}</p>}
        </Card>
      ))}
      {target && (
        <ConfirmDialog open destructive title={ct('ep.ransom.restore_title', { name: target.hostname ?? target.device_id })} confirmLabel={ct('ep.ransom.restore')} typedConfirmation={target.hostname ?? undefined}
          impact={[ct('ep.ransom.restore_impact', { n: target.cached_files }), ct('ep.audited')]} onCancel={() => setTarget(null)}
          onConfirm={async (reason) => {
            await post<Command>(`/v2/devices/${encodeURIComponent(target.device_id)}/restore`, { scope: 'incident', incident_id: target.incident_id, reason });
            setTarget(null); setNote(ct('ep.ransom.restore_sent')); q.reload();
          }} />
      )}
    </>
  );
}
