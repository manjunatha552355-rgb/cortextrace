// Vulnerabilities (item 72), browser extensions (item 73) and fleet compliance (item 64). Findings come from what devices
// report and from advisories the admin imported; a possible match (imprecise version) is labelled, never shown as confirmed.
import { useMemo, useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { get, pageOf, post, allPages } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, useParam } from '../router.ts';
import { can } from '../vm/permissions.ts';
import { ApiFailure } from '../vm/errors.ts';
import type { BrowserExtension, ChecksSummary, Vuln } from '../types.ts';
import { relTime } from '../vm/format.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { Field, PageHeader, Pill, StateView, failureState, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const badgeTone = (b: string) => (b === 'Exploited' ? 'bad' : 'warn') as 'bad' | 'warn';
const Badges = ({ v }: { v: Pick<Vuln, 'badges' | 'confidence'> }) => <>{v.badges.map((b) => <Pill key={b} tone={badgeTone(b)}>{ct(`ep.vuln.b.${b}` as ConsoleKey)}</Pill>)} {v.confidence === 'possible' && <Pill>{ct('ep.vuln.possible')}</Pill>}</>;

const findingCols: Col<Vuln>[] = [
  { id: 'cve', header: ct('ep.vuln.col.cve'), cell: (v) => <><span className="mono">{v.cve_id}</span> <Badges v={v} /></>, sort: (v) => v.cve_id, search: (v) => `${v.cve_id} ${v.software} ${v.hostname ?? ''}`, exp: (v) => v.cve_id },
  { id: 'software', header: ct('ep.vuln.col.software'), cell: (v) => v.software, sort: (v) => v.software },
  { id: 'version', header: ct('ep.vuln.col.version'), cell: (v) => <span className="mono">{v.version ?? ''}</span>, sort: (v) => v.version, exp: (v) => v.version },
  { id: 'host', header: ct('ep.host'), cell: (v) => <button className="link-btn" onClick={() => navigate(`/devices/${encodeURIComponent(v.device_id)}`)}>{v.hostname ?? v.device_id}</button>, sort: (v) => v.hostname, exp: (v) => v.hostname },
  { id: 'cvss', header: ct('ep.vuln.col.cvss'), cell: (v) => <span className="num">{v.cvss.toFixed(1)}</span>, sort: (v) => v.cvss, exp: (v) => v.cvss },
  { id: 'epss', header: ct('ep.vuln.col.epss'), cell: (v) => <span className="num">{(v.epss * 100).toFixed(1)}%</span>, sort: (v) => v.epss, exp: (v) => v.epss },
  { id: 'priority', header: ct('ep.vuln.col.priority'), cell: (v) => <span className="num">{Math.round(v.priority)}</span>, sort: (v) => v.priority, exp: (v) => v.priority },
  { id: 'fix', header: ct('ep.vuln.col.fix'), cell: (v) => <span className="ellipsis" title={v.remediation}>{v.fixed_version ?? ct('ep.vuln.no_fix')}</span>, exp: (v) => v.remediation },
];
type Group = Vuln & { count: number };
/** One row per CVE (devices counted) or per device (findings counted), keeping the worst finding as the representative. */
const groupBy = (rows: Vuln[], by: 'cve' | 'device'): Group[] => {
  const m = new Map<string, Group>();
  for (const r of rows) { const k = by === 'cve' ? r.cve_id : r.device_id; const g = m.get(k); if (!g) m.set(k, { ...r, count: 1 }); else { g.count++; if (r.priority > g.priority) Object.assign(g, { ...r, count: g.count }); } }
  return [...m.values()].sort((a, b) => b.priority - a.priority);
};

function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: (msg: string) => void }) {
  const [text, setText] = useState('');
  return (
    <ConfirmDialog open destructive={false} title={ct('ep.vuln.import_title')} confirmLabel={ct('ep.vuln.import')} impact={[ct('ep.vuln.import_impact'), ct('ep.audited')]} onCancel={onClose}
      onConfirm={async (reason) => {
        let body: { advisories?: unknown; kev_cves?: unknown };
        try { body = JSON.parse(text) as typeof body; } catch (e) { throw new ApiFailure(422, 'validation_failed', ct('ep.vuln.import_bad', { why: (e as Error).message }), '-'); }
        if (!body || !Array.isArray(body.advisories)) throw new ApiFailure(422, 'validation_failed', ct('ep.vuln.import_bad', { why: 'advisories' }), '-');
        const r = await post<{ imported: number; kev_marked: number; devices_rescanned: number }>('/v2/vulnerabilities/advisories', { advisories: body.advisories, kev_cves: Array.isArray(body.kev_cves) ? body.kev_cves : [], reason });
        onClose(); onDone(ct('ep.vuln.imported', { n: r.imported, m: r.kev_marked, d: r.devices_rescanned }));
      }}>
      <Field label={ct('ep.vuln.import_file')}>{(id) => <input id={id} className="input" type="file" accept="application/json,.json" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(setText); }} />}</Field>
      <Field label={ct('ep.vuln.import_json')}>{(id) => <textarea id={id} className="input mono" rows={8} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />}</Field>
    </ConfirmDialog>
  );
}

export function Vulnerabilities() {
  const { me } = useApp();
  const [kev, setKev] = useParam('kev');
  const [byP, setBy] = useParam('by', 'none');
  const by: 'none' | 'cve' | 'device' = byP === 'cve' || byP === 'device' ? byP : 'none';
  const [importing, setImporting] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const groupCols: Col<Group>[] = useMemo(() => [
    ...findingCols.slice(0, 1) as Col<Group>[],
    { id: 'count', header: by === 'cve' ? ct('ep.vuln.col.devices') : ct('ep.vuln.col.cve'), cell: (g) => <span className="num">{g.count}</span>, sort: (g) => g.count, exp: (g) => g.count },
    ...(by === 'device' ? [findingCols[3] as Col<Group>] : [findingCols[1] as Col<Group>]),
    ...findingCols.slice(4, 7) as Col<Group>[],
  ], [by]);
  return (
    <>
      <PageHeader title={ct('ep.vuln.title')}>{can(me, 'importAdvisories') && <button className="btn" onClick={() => { setNote(null); setImporting(true); }}>{ct('ep.vuln.import')}</button>}</PageHeader>
      <p className="muted">{ct('ep.vuln.sub')}</p>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      {by === 'none' ? (
        <DataList<Vuln> name="vulnerabilities" label={ct('ep.vuln.title')} columns={findingCols} getKey={(v) => `${v.device_id}:${v.cve_id}:${v.software}`} role="analyst" deps={[kev, rev]} load={pageOf<Vuln>('/v2/vulnerabilities', { kev })}
          empty={{ title: ct('ep.vuln.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} toolbar={<Toolbar kev={kev} setKev={setKev} by={by} setBy={setBy} />} />
      ) : (
        <DataList<Group> name={`vulnerabilities-${by}`} label={ct('ep.vuln.title')} columns={groupCols} getKey={(g) => (by === 'cve' ? g.cve_id : g.device_id)} role="analyst" deps={[kev, by, rev]}
          load={async () => ({ items: groupBy(await allPages(pageOf<Vuln>('/v2/vulnerabilities', { kev }), 20), by), next_cursor: null })}
          empty={{ title: ct('ep.vuln.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} toolbar={<Toolbar kev={kev} setKev={setKev} by={by} setBy={setBy} />} />
      )}
      <Feeds key={rev} />
      <p className="muted">{ct('ep.vuln.empty_hint')}</p>
      {importing && <ImportDialog onClose={() => setImporting(false)} onDone={(m) => { setNote(m); setRev((n) => n + 1); }} />}
    </>
  );
}
type FeedStatus = { sources: { source: 'kev' | 'nvd' | 'osv' | 'epss'; enabled: boolean; last_at: number | null; advisories: number; errors: string[] }[]; advisories_held: number };
/** Which advisory sources are on, when each last ran and what failed: a failed pull is shown, never hidden. */
function Feeds() {
  const q = useAsync(() => get<FeedStatus>('/v2/vulnerabilities/feeds'), []);
  if (!q.data) return null;
  return (
    <Card title={ct('ep.vuln.feeds.title')} sub={ct('ep.vuln.feeds.held', { n: q.data.advisories_held })}>
      <ul className="checks">
        {q.data.sources.map((s) => (
          <li key={s.source}><strong>{ct(`ep.vuln.feeds.name.${s.source}` as ConsoleKey)}</strong>{' '}
            {!s.enabled ? <span className="muted">{ct('ep.vuln.feeds.off')}</span> : s.last_at == null ? <span className="muted">{ct('ep.vuln.feeds.never')}</span> : <span>{ct('ep.vuln.feeds.ok', { time: relTime(s.last_at, Date.now()), n: s.advisories })}</span>}
            {s.errors.length > 0 && <Pill tone="bad">{ct('ep.vuln.feeds.errors', { n: s.errors.length, first: s.errors[0]! })}</Pill>}
          </li>
        ))}
      </ul>
    </Card>
  );
}
function Toolbar({ kev, setKev, by, setBy }: { kev: string; setKev: (v: string) => void; by: string; setBy: (v: 'none' | 'cve' | 'device') => void }) {
  return (
    <>
      <label className="facet"><span className="facet-l">{ct('ep.vuln.f.kev')}</span><select className="input" value={kev} onChange={(e) => setKev(e.target.value)}><option value="">{ct('list.filter_all')}</option><option value="true">{ct('common.yes')}</option></select></label>
      <label className="facet"><span className="facet-l">{ct('ep.vuln.f.group')}</span><select className="input" value={by} onChange={(e) => setBy(e.target.value as 'none')}>{(['none', 'cve', 'device'] as const).map((g) => <option key={g} value={g}>{ct(`ep.vuln.g.${g}` as ConsoleKey)}</option>)}</select></label>
    </>
  );
}

const riskTone = (l: string) => (l === 'high' ? 'bad' : l === 'medium' ? 'warn' : 'neutral') as 'bad' | 'warn' | 'neutral';
export function Extensions() {
  const { me } = useApp();
  const [target, setTarget] = useState<{ ext: BrowserExtension; to: 'blocked' | 'allowed' | 'audit' } | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const canSet = can(me, 'setExtensionStatus');
  const cols: Col<BrowserExtension>[] = [
    { id: 'name', header: ct('ep.ext.col.name'), cell: (e) => <><strong>{e.name}</strong> <span className="muted mono">{e.ext_id}</span></>, sort: (e) => e.name, search: (e) => `${e.name} ${e.ext_id} ${e.permissions.join(' ')}`, exp: (e) => e.name },
    { id: 'browser', header: ct('ep.ext.col.browser'), cell: (e) => e.browser, sort: (e) => e.browser },
    { id: 'risk', header: ct('ep.ext.col.risk'), cell: (e) => <span title={e.reasons.join('; ')}><Pill tone={riskTone(e.risk_level)}>{ct(`ep.ext.risk.${e.risk_level}` as ConsoleKey)} {e.risk_score}</Pill></span>, sort: (e) => e.risk_score, exp: (e) => e.risk_score },
    { id: 'devices', header: ct('ep.ext.col.devices'), cell: (e) => <span className="num">{e.devices}</span>, sort: (e) => e.devices, exp: (e) => e.devices },
    { id: 'users', header: ct('ep.ext.col.users'), cell: (e) => <span className="num">{e.users}</span>, sort: (e) => e.users, exp: (e) => e.users },
    { id: 'perms', header: ct('ep.ext.col.perms'), cell: (e) => <span className="ellipsis" title={e.permissions.join(', ')}>{e.permissions.join(', ')}</span>, exp: (e) => e.permissions.join(' ') },
    { id: 'why', header: ct('ep.ext.reasons'), cell: (e) => <span className="ellipsis" title={e.reasons.join('; ')}>{e.reasons.join('; ')}</span>, exp: (e) => e.reasons.join('; ') },
    { id: 'status', header: ct('ep.ext.col.status'), cell: (e) => <Pill tone={e.status === 'blocked' ? 'bad' : e.status === 'allowed' ? 'good' : 'neutral'}>{ct(`ep.ext.s.${e.status}` as ConsoleKey)}</Pill>, sort: (e) => e.status, exp: (e) => e.status },
    { id: 'act', header: ct('ep.actions'), cell: (e) => (canSet ? (
      <span className="row-actions">
        {e.status !== 'blocked' && <button className="btn sm danger" onClick={() => { setNote(null); setTarget({ ext: e, to: 'blocked' }); }}>{ct('ep.ext.block')}</button>}{' '}
        {e.status !== 'allowed' && <button className="btn sm" onClick={() => { setNote(null); setTarget({ ext: e, to: 'allowed' }); }}>{ct('ep.ext.allow')}</button>}{' '}
        {e.status !== 'audit' && <button className="btn sm" onClick={() => { setNote(null); setTarget({ ext: e, to: 'audit' }); }}>{ct('ep.ext.audit')}</button>}
      </span>
    ) : null) },
  ];
  return (
    <>
      <PageHeader title={ct('ep.ext.title')} />
      <p className="muted">{ct('ep.ext.sub')}</p>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      <DataList<BrowserExtension> name="extensions" label={ct('ep.ext.title')} columns={cols} getKey={(e) => e.extension_id} role="analyst" deps={[rev]} load={pageOf<BrowserExtension>('/v2/browser-extensions')}
        empty={{ title: ct('ep.ext.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} />
      <p className="muted">{ct('ep.no_sensor.body')}</p>
      {target && (
        <ConfirmDialog open destructive={target.to === 'blocked'} title={ct(`ep.ext.${target.to === 'blocked' ? 'block' : target.to}_title` as ConsoleKey, { name: target.ext.name })} confirmLabel={ct(target.to === 'blocked' ? 'ep.ext.block' : target.to === 'allowed' ? 'ep.ext.allow' : 'ep.ext.audit')}
          typedConfirmation={target.to === 'blocked' ? target.ext.ext_id : undefined} impact={[ct(`ep.ext.${target.to === 'blocked' ? 'block' : target.to}_impact` as ConsoleKey), ct('ep.bundle_note'), ct('ep.audited')]} onCancel={() => setTarget(null)}
          onConfirm={async (reason) => { await post(`/v2/browser-extensions/${encodeURIComponent(target.ext.extension_id)}/status`, { status: target.to, reason }); setTarget(null); setNote(ct('ep.ext.changed')); setRev((n) => n + 1); }} />
      )}
    </>
  );
}

export function Checks() {
  const q = useAsync(() => get<ChecksSummary>('/v2/checks/summary'), []);
  if (q.loading && !q.data) return <><PageHeader title={ct('ep.checks.fleet.title')} /><Skeleton /></>;
  if (!q.data) return <><PageHeader title={ct('ep.checks.fleet.title')} /><StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView></>;
  const cols: Col<ChecksSummary['checks'][number]>[] = [
    { id: 'check', header: ct('ep.checks.col.check'), primary: false, cell: (c) => c.title, sort: (c) => c.title, exp: (c) => c.title },
    { id: 'pct', header: ct('ep.checks.col.percent'), cell: (c) => <Pill tone={c.percent_pass == null ? 'neutral' : c.percent_pass >= 90 ? 'good' : c.percent_pass >= 60 ? 'warn' : 'bad'}>{c.percent_pass == null ? ct('ep.not_reported') : `${c.percent_pass}%`}</Pill>, sort: (c) => c.percent_pass, exp: (c) => c.percent_pass },
    { id: 'pass', header: ct('ep.checks.col.pass'), cell: (c) => <span className="num">{c.pass}</span>, sort: (c) => c.pass, exp: (c) => c.pass },
    { id: 'fail', header: ct('ep.checks.col.fail'), cell: (c) => <span className="num">{c.fail}</span>, sort: (c) => c.fail, exp: (c) => c.fail },
    { id: 'unknown', header: ct('ep.checks.col.unknown'), cell: (c) => <span className="num">{c.unknown}</span>, sort: (c) => c.unknown, exp: (c) => c.unknown },
  ];
  return (
    <>
      <PageHeader title={ct('ep.checks.fleet.title')} />
      <p className="muted">{ct('ep.checks.fleet.sub', { count: q.data.devices_reporting })}</p>
      <DataList<ChecksSummary['checks'][number]> name="checks" label={ct('ep.checks.fleet.title')} columns={cols} getKey={(c) => c.check_id} role="analyst" deps={[q.data]}
        load={async () => ({ items: q.data!.checks, next_cursor: null })}
        empty={{ title: ct('ep.checks.fleet.none'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }} />
    </>
  );
}
