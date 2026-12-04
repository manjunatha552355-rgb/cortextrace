// Hunt (item 62): retro-search of endpoint events for a hash, domain, IP address or command text across the devices the
// person can see. The server audits every run; results are never cached in the browser beyond this page.
import { useState } from 'react';
import { ct } from '../strings.ts';
import { post } from '../api.ts';
import { navigate } from '../router.ts';
import type { HuntResult, HuntHit } from '../types.ts';
import { FailureNotice, Field, PageHeader, StateView, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const KINDS = ['sha256', 'domain', 'ip', 'command'] as const;
const RANGES = [['1h', 3_600_000], ['24h', 86_400_000], ['7d', 7 * 86_400_000], ['30d', 30 * 86_400_000]] as const;
const LIMIT = 200;

const cols: Col<HuntHit>[] = [
  { id: 'ts', header: ct('ep.when'), primary: false, cell: (h) => new Date(h.ts).toISOString().replace('T', ' ').slice(0, 19), sort: (h) => h.ts, exp: (h) => new Date(h.ts).toISOString() },
  { id: 'host', header: ct('ep.host'), cell: (h) => (h.device_id ? <button className="link-btn" onClick={() => navigate(`/devices/${encodeURIComponent(h.device_id!)}`)}>{h.hostname ?? h.device_id}</button> : ''), sort: (h) => h.hostname ?? h.device_id, exp: (h) => h.hostname ?? h.device_id },
  { id: 'subtype', header: ct('ep.hunt.col.subtype'), cell: (h) => h.subtype.replace(/_/g, ' '), sort: (h) => h.subtype },
  { id: 'pid', header: ct('ep.hunt.col.pid'), cell: (h) => <span className="num">{h.pid ?? ''}</span>, sort: (h) => h.pid },
  { id: 'summary', header: ct('ep.hunt.col.detail'), cell: (h) => <span className="mono ellipsis">{h.summary}</span>, exp: (h) => h.summary },
];

export function Hunt() {
  const [kind, setKind] = useState<(typeof KINDS)[number]>('command');
  const [value, setValue] = useState('');
  const [range, setRange] = useState<(typeof RANGES)[number][0]>('24h');
  const [group, setGroup] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<{ r: HuntResult; n: number } | null>(null);
  const run = async () => {
    setBusy(true); setError(null);
    const now = Date.now();
    try {
      const r = await post<HuntResult>('/v2/hunt', {
        indicator: { kind, value: value.trim() }, from: now - RANGES.find((x) => x[0] === range)![1], to: now,
        scope: group.trim() ? { groups: [group.trim()] } : {}, limit: LIMIT,
      });
      setResult({ r, n: (result?.n ?? 0) + 1 });
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <>
      <PageHeader title={ct('ep.hunt.title')} />
      <p className="muted">{ct('ep.hunt.sub')}</p>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); if (value.trim() && !busy) void run(); }}>
        <Field label={ct('ep.hunt.kind')}>{(id) => <select id={id} className="input" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>{KINDS.map((k) => <option key={k} value={k}>{ct(`ep.hunt.k.${k}`)}</option>)}</select>}</Field>
        <Field label={ct('ep.hunt.value')}>{(id) => <input id={id} className="input" value={value} maxLength={512} required onChange={(e) => setValue(e.target.value)} spellCheck={false} autoComplete="off" />}</Field>
        <Field label={ct('ep.hunt.range')}>{(id) => <select id={id} className="input" value={range} onChange={(e) => setRange(e.target.value as typeof range)}>{RANGES.map(([r]) => <option key={r} value={r}>{ct(`ep.hunt.r.${r}`)}</option>)}</select>}</Field>
        <Field label={ct('ep.hunt.group')}>{(id) => <input id={id} className="input" value={group} maxLength={128} onChange={(e) => setGroup(e.target.value)} />}</Field>
        <button className="btn primary" type="submit" disabled={busy || !value.trim()}>{busy ? ct('ep.hunt.running') : ct('ep.hunt.run')}</button>
      </form>
      <p className="muted">{ct('ep.hunt.audited')}</p>
      <FailureNotice error={error} />
      {busy && !result ? <Skeleton /> : null}
      {!result && !busy && !error ? <StateView state={{ kind: 'empty', title: ct('ep.hunt.idle'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }}>{null}</StateView> : null}
      {result && (
        <>
          <p role="status">{ct('ep.hunt.summary', { count: result.r.items.length, devices: result.r.devices })}</p>
          {result.r.truncated && <p className="notice notice-warn" role="status">{ct('ep.hunt.truncated', { limit: LIMIT })}</p>}
          <DataList<HuntHit> name="hunt" label={ct('ep.hunt.title')} columns={cols} getKey={(h) => h.event_id} role="analyst" deps={[result.n]}
            load={async () => ({ items: result.r.items, next_cursor: null })}
            empty={{ title: ct('ep.hunt.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} />
        </>
      )}
    </>
  );
}
