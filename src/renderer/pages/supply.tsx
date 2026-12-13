// WS-B screens: MCP and Tools (items 9 to 11), Packages (12), Classification (16), AI Providers (42), Threat Intel (45),
// plus the prompt-injection actions used from alerts (14). Every screen has loading, empty, error, permission-denied and
// stale/offline states; severity is colour + icon + text; strings come from the shared catalogue.
import { useMemo, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime, agentName } from '../lib.ts';
import { openRow, Card, Stat, RiskMeter, Segmented, Drawer, Empty, mutate, t, ipcMessage, useConfirm, queryGate, Skeleton, StateView, supportId, type StringKey } from '../ui.tsx';

// ---------- shared ----------
/** Loading / error (with retry and permission-denied) / ready. */
function Screen<T>({ q, children }: { q: { data: T | null; error: string | null; loading: boolean; refetch: () => unknown }; children: (d: T) => ReactNode }) {
  if (q.error && !q.data) return /admin_required|permission/i.test(q.error) ? <StateView state={{ kind: 'permission_denied', required_role: 'admin' }}>{null}</StateView> : <StateView state={{ kind: 'error', message: ipcMessage(q.error), support_id: supportId(ipcMessage(q.error)), onRetry: () => { void q.refetch(); } }}>{null}</StateView>;
  if (!q.data) return <Skeleton rows={4} />;
  return <>{children(q.data)}</>;
}

function useAct() {
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const act = async (fn: () => Promise<unknown>, ok: string, after?: () => Promise<unknown> | void) => {
    try { const r = await fn(); if (r !== null) setMsg({ ok: true, text: ok }); } catch (e) { setMsg({ ok: false, text: /admin_required/.test(String(e)) ? t('supply.denied') : ipcMessage(e) }); }
    if (after) await after();
  };
  const banner = msg ? <div className={`banner ${msg.ok ? '' : 'warn'}`} role={msg.ok ? 'status' : 'alert'} style={{ margin: 0 }}>{msg.text}<button className="btn ghost sm" style={{ marginLeft: 'auto' }} onClick={() => setMsg(null)} aria-label={t('pg.supply.dismiss')}>×</button></div> : null;
  return { act, banner };
}

const ZW = new RegExp('[\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]', 'gu');
/** Invisible characters shown as visible markers (items 10 and 14). */
export function Visible({ text }: { text: string }) {
  const parts: ReactNode[] = [];
  let last = 0, i = 0;
  for (const m of text.matchAll(ZW)) {
    const cp = m[0].codePointAt(0)!;
    if (m.index! > last) parts.push(text.slice(last, m.index));
    parts.push(<span key={i++} className="inv" title={t('pg.supply.invisible_character')} aria-label={`invisible character U+${cp.toString(16).toUpperCase()}`}>{`⟦U+${cp.toString(16).toUpperCase()}⟧`}</span>);
    last = m.index! + m[0].length;
  }
  parts.push(text.slice(last));
  return <>{parts}</>;
}

/** Highlights the changed middle of two strings (common prefix and suffix are kept plain). */
function WordDiff({ a, b }: { a: string; b: string }) {
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  const cell = (x: string, cls: string) => <span><Visible text={x.slice(0, p)} /><mark className={cls}><Visible text={x.slice(p, x.length - s)} /></mark><Visible text={x.slice(x.length - s)} /></span>;
  return (
    <div className="grid cols-2" style={{ gap: 8 }}>
      <div><div className="dim">{t('mcp.diff.old')}</div><pre className="json" style={{ whiteSpace: 'pre-wrap' }}>{cell(a, 'diff-del')}</pre></div>
      <div><div className="dim">{t('mcp.diff.new')}</div><pre className="json" style={{ whiteSpace: 'pre-wrap' }}>{cell(b, 'diff-add')}</pre></div>
    </div>
  );
}

const StatusBadge = ({ s }: { s: string }) => {
  const icon = s === 'allowed' ? '✓' : s === 'blocked' ? '×' : s === 'allowed_on_selected' ? '◐' : '!';
  const cls = s === 'blocked' ? 'decision-deny' : s === 'pending_review' ? 'decision-ask' : '';
  return <span className={`badge ${cls}`}><span aria-hidden="true">{icon}</span> {t(`mcp.status.${s}` as StringKey)}</span>;
};

const permissionOf = (factors: string[]) => (factors.some((f) => /shell/.test(f)) ? t('pg.supply.shell') : factors.some((f) => /file path/.test(f)) ? t('pg.supply.files') : factors.some((f) => /network/.test(f)) ? t('pg.supply.network') : t('pg.supply.basic'));

// ---------- MCP and Tools (items 9, 10, 11) ----------
export function McpToolsPage({ nav }: PageProps) {
  const q = useQuery<any[]>('mcp.list', null, { interval: 5000 });
  const { data: cfg } = useQuery<any>('config.get', null, { interval: 30_000 });
  const [open, setOpen] = useState<string | null>(null);
  const { act, banner } = useAct();
  const managed = cfg?.config?.mcp?.unknown_server_action === 'block';
  return (
    <Screen q={q}>{(servers) => {
      const pending = servers.filter((s) => s.status === 'pending_review');
      return (
        <div className="grid" style={{ gap: 14 }}>
          {banner}
          <div className="stats">
            <Stat label={t('pg.supply.servers')} value={servers.length} />
            <Stat label={t('pg.supply.pending_review')} value={pending.length} tone={pending.length ? 'MEDIUM' : undefined} />
            <Stat label={t('pg.supply.blocked')} value={servers.filter((s) => s.status === 'blocked').length} />
            <Stat label={t('pg.supply.unpinned_versions')} value={servers.filter((s) => s.unpinned).length} />
          </div>
          {pending.length > 0 && (
            <Card title={t('mcp.pending.title')} sub={managed ? t('pg.supply.managed_mode_these_are_blocked_until') : t('pg.supply.personal_mode_these_run_with_a')}>
              {pending.map((s) => (
                <div key={s.server_id} className="explain-factor" data-testid="mcp-pending-card">
                  <span><strong>{s.name}</strong> <span className="dim">{s.source}{s.publisher ? ` · ${s.publisher}` : ''}{s.version ? ` · ${s.version}` : ''}</span></span>
                  <span className="dim">{t('mcp.pending.body')}{t('pg.supply.risk')} {Math.round(s.risk_score)}: {s.risk_factors.join(', ') || 'no risk factors yet'}.</span>
                  <span>
                    <button className="btn sm primary" onClick={() => void act(() => mutate('mcp.set_status', { server_id: s.server_id, status: 'allowed' }), `${s.name} allowed`, q.refetch)}>{t('mcp.action.allow')}</button>{' '}
                    <button className="btn sm danger" onClick={() => void act(() => mutate('mcp.set_status', { server_id: s.server_id, status: 'blocked' }), `${s.name} blocked`, q.refetch)}>{t('mcp.action.block')}</button>{' '}
                    <button className="btn sm ghost" onClick={() => setOpen(s.server_id)}>{t('pg.supply.details')}</button>
                  </span>
                </div>
              ))}
            </Card>
          )}
          <Card title={t('mcp.title')} right={<button className="btn sm" onClick={() => void act(() => invoke('mcp.discover'), t('pg.supply.rescanned_agent_configs'), q.refetch)}>{t('pg.supply.rescan')}</button>} flush>
            {!servers.length ? <Empty title={t('mcp.empty')}><button className="btn primary sm" onClick={() => void act(() => invoke('mcp.discover'), t('pg.supply.rescanned'), q.refetch)}>{t('pg.supply.scan_agent_configs')}</button></Empty> : (
              <table className="table">
                <thead><tr><th>{t('pg.supply.name')}</th><th>{t('pg.supply.publisher')}</th><th>{t('pg.supply.version')}</th><th>{t('pg.supply.source')}</th><th>{t('pg.supply.devices')}</th><th>{t('pg.supply.permissions')}</th><th>{t('pg.supply.status')}</th><th style={{ width: 120 }}>{t('pg.supply.risk_2')}</th></tr></thead>
                <tbody>{servers.map((s) => (
                  <tr key={s.server_id} {...openRow(() => setOpen(s.server_id))} aria-selected={open === s.server_id}>
                    <td><strong>{s.name}</strong><div className="dim mono">{s.transport}</div></td>
                    <td className="dim">{s.publisher ?? '—'}</td>
                    <td className="mono">{s.version ?? '—'}{s.unpinned && <span className="badge untrusted" style={{ marginLeft: 6 }}><span aria-hidden="true">!</span> {t('mcp.unpinned')}</span>}</td>
                    <td className="dim">{s.source}</td>
                    <td className="num">{s.devices_count}</td>
                    <td>{permissionOf(s.risk_factors)}</td>
                    <td><StatusBadge s={s.status} /></td>
                    <td><RiskMeter score={s.risk_score} /></td>
                  </tr>
                ))}</tbody>
              </table>
            )}
          </Card>
          {open && <McpDrawer id={open} onClose={() => setOpen(null)} onChanged={q.refetch} nav={nav} />}
        </div>
      );
    }}</Screen>
  );
}

function McpDrawer({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => unknown; nav: PageProps['nav'] }) {
  const q = useQuery<any>('mcp.get', { server_id: id }, { interval: 4000 });
  const [device, setDevice] = useState('');
  const { act, banner } = useAct();
  const { data: cfg } = useQuery<any>('config.get', null);
  return (
    <Drawer title={q.data?.name ?? 'MCP server'} onClose={onClose}>
      <Screen q={q}>{(s) => {
        const approved = s.manifests.find((m: any) => m.status === 'approved');
        const pending = s.manifests.find((m: any) => m.status === 'pending');
        const refresh = async () => { await q.refetch(); await onChanged(); };
        return (
          <>
            {banner}
            <dl className="kv">
              <dt>{t('pg.supply.status')}</dt><dd><StatusBadge s={s.status} />{s.status === 'pending_review' && <div className="dim">{t('mcp.pending.body')}</div>}</dd>
              <dt>{t('pg.supply.identity')}</dt><dd className="mono">{s.server_id}</dd>
              <dt>{t('pg.supply.transport')}</dt><dd>{s.transport} · {s.source}{s.source_digest ? ` · ${s.source_digest.slice(0, 19)}…` : ''}</dd>
              <dt>{t('pg.supply.command_or_url')}</dt><dd className="mono" style={{ wordBreak: 'break-all' }}>{s.command ?? s.url}</dd>
              <dt>{t('pg.supply.publisher')}</dt><dd>{s.publisher ?? 'unknown'}</dd>
              <dt>{t('pg.supply.version')}</dt><dd>{s.version ?? '—'}{s.unpinned ? ` (${t('mcp.unpinned')})` : ''}</dd>
              <dt>{t('pg.supply.pinned_manifest')}</dt><dd>{approved ? <span className="badge"><span aria-hidden="true">✓</span> {t('mcp.pinned')} <span className="mono">{approved.sha256.slice(0, 12)}</span> · {t('ui.when_by', { when: approved.approved_at ? fmtDateTime(approved.approved_at) : '', who: approved.approved_by })}</span> : <span className="muted">{t('pg.supply.not_pinned_yet_pinned_on_first')}</span>}</dd>
              <dt>{t('pg.supply.risk_2')}</dt><dd><RiskMeter score={s.risk_score} /><div className="dim">{s.risk_factors.join(' · ') || 'no risk factors'}</div></dd>
              <dt>{t('pg.supply.seen_in')}</dt><dd className="dim">{s.configs.map((c: any) => `${agentName(c.client)}${c.wrapped ? ' (via shim)' : ''}`).join(', ')}</dd>
              <dt>{t('pg.supply.network_destinations')}</dt><dd className="mono">{s.destinations.join('\n') || '—'}</dd>
            </dl>
            <div className="toolbar" style={{ marginTop: 10 }}>
              <button className="btn primary sm" disabled={s.status === 'allowed'} onClick={() => void act(() => mutate('mcp.set_status', { server_id: id, status: 'allowed' }), t('pg.supply.allowed'), refresh)}>{t('mcp.action.allow')}</button>
              <button className="btn danger sm" disabled={s.status === 'blocked'} onClick={() => void act(() => mutate('mcp.set_status', { server_id: id, status: 'blocked' }), t('pg.supply.blocked'), refresh)}>{t('mcp.action.block')}</button>
              <input className="input" aria-label={t('pg.supply.device_id')} placeholder={cfg?.device_id ?? 'device id'} value={device} onChange={(e) => setDevice(e.target.value)} style={{ width: 150 }} />
              <button className="btn sm" onClick={() => void act(() => mutate('mcp.set_status', { server_id: id, status: 'allowed_on_selected', scope: { devices: [device.trim() || cfg?.device_id] } }), t('pg.supply.allowed_on_the_selected_device'), refresh)}>{t('mcp.action.selected')}</button>
            </div>
            {pending && approved && <ManifestDiff serverId={id} approved={approved} pending={pending} refresh={refresh} />}
            {pending && !approved && (
              <div className="banner warn" role="alert" style={{ margin: '10px 0' }}><div>{t('pg.supply.the_first_manifest_is_waiting_for')}{pending.poisoning.length ? ` and contains suspicious content (${pending.poisoning.map((p: any) => p.kind).join(', ')})` : ''}.</div>
                <button className="btn sm primary" onClick={() => void act(() => mutate('mcp.manifest_decide', { server_id: id, sha256: pending.sha256, verdict: 'approve' }), t('pg.supply.approved'), refresh)}>{t('mcp.diff.reapprove')}</button>
                <button className="btn sm danger" onClick={() => void act(() => mutate('mcp.manifest_decide', { server_id: id, sha256: pending.sha256, verdict: 'block' }), t('pg.supply.blocked'), refresh)}>{t('mcp.diff.block')}</button></div>
            )}
            <div className="section-title">{t('pg.supply.tools_n', { n: s.tools.length })}</div>
            {!s.tools.length ? <div className="muted">{t('pg.supply.no_tools_seen_yet_they_appear')}</div> : s.tools.map((tool: any) => (
              <div key={tool.tool_name} className="explain-factor"><span className="mono">{tool.tool_name}</span><span className="dim" style={{ whiteSpace: 'pre-wrap' }}><Visible text={tool.description} /></span>
                <span className="dim mono">{Object.keys(tool.input_schema?.properties ?? {}).join(', ')}{tool.annotations?.destructiveHint ? ' · destructive' : ''}{tool.annotations?.openWorldHint ? ' · open world' : ''}</span></div>
            ))}
            <div className="section-title">{t('pg.supply.manifests')}</div>
            {s.manifests.map((m: any) => <div key={m.sha256} className="explain-factor"><span className="mono">{m.sha256.slice(0, 16)}</span><span>{m.status}{m.version ? ` · v${m.version}` : ''} · {fmtAgo(m.created_at)}</span>{m.poisoning.length > 0 && <span className="badge decision-deny"><span aria-hidden="true">×</span> {m.poisoning.map((p: any) => p.kind).join(', ')}</span>}</div>)}
            <ConfigFiles server={s} refresh={refresh} />
          </>
        );
      }}</Screen>
    </Drawer>
  );
}

function ManifestDiff({ serverId, approved, pending, refresh }: { serverId: string; approved: any; pending: any; refresh: () => Promise<void> }) {
  const diff = useQuery<any>('mcp.diff', { server_id: serverId, from: 'approved', to: pending.sha256 });
  const { act, banner } = useAct();
  const oldM = useMemo(() => JSON.parse(approved.canonical_json), [approved]);
  const newM = useMemo(() => JSON.parse(pending.canonical_json), [pending]);
  const changed = (newM.tools as any[]).filter((nt) => { const o = (oldM.tools as any[]).find((x) => x.name === nt.name); return o && JSON.stringify(o) !== JSON.stringify(nt); });
  return (
    <div className="banner warn" role="alert" style={{ margin: '10px 0', display: 'block' }} data-testid="manifest-diff">
      <strong>{t('mcp.diff.title')}</strong> <span className="dim">{t('pg.supply.its_tools_stay_blocked_until_you')}</span>
      {banner}
      {pending.poisoning.length > 0 && <div style={{ margin: '6px 0' }}>{pending.poisoning.map((p: any, i: number) => <div key={i}><span className="badge decision-deny"><span aria-hidden="true">×</span> {p.kind}</span> {p.tool}: <Visible text={p.excerpt} /></div>)}</div>}
      {changed.map((nt) => { const o = (oldM.tools as any[]).find((x) => x.name === nt.name); return <div key={nt.name} style={{ margin: '8px 0' }}><div className="mono">{nt.name}</div><WordDiff a={String(o.description ?? '')} b={String(nt.description ?? '')} /></div>; })}
      {diff.data && (
        <div style={{ margin: '6px 0' }}>
          {diff.data.gained.length > 0 && <div><strong className="diff-add">{t('mcp.diff.gained')}</strong>{diff.data.gained.map((g: string) => <div key={g} className="diff-add mono">+ {g}</div>)}</div>}
          {diff.data.lost.length > 0 && <div><strong className="diff-del">{t('mcp.diff.lost')}</strong>{diff.data.lost.map((g: string) => <div key={g} className="diff-del mono">− {g}</div>)}</div>}
        </div>
      )}
      <div className="toolbar">
        <button className="btn sm primary" onClick={() => void act(() => mutate('mcp.manifest_decide', { server_id: serverId, sha256: pending.sha256, verdict: 'approve' }), t('pg.supply.re_approved'), refresh)}>{t('mcp.diff.reapprove')}</button>
        <button className="btn sm danger" onClick={() => void act(() => mutate('mcp.manifest_decide', { server_id: serverId, sha256: pending.sha256, verdict: 'block' }), t('pg.supply.change_blocked'), refresh)}>{t('mcp.diff.block')}</button>
      </div>
    </div>
  );
}

function ConfigFiles({ server, refresh }: { server: any; refresh: () => Promise<void> }) {
  const { act, banner } = useAct();
  const files = [...new Map<string, any>(server.configs.filter((c: any) => !/^(?:process|egress|shim):/.test(c.file) && c.client !== 'codex').map((c: any) => [c.file, c])).values()];
  if (!files.length) return null;
  return (
    <>
      <div className="section-title">{t('mcp.shim.title')}</div>
      <div className="dim">{t('mcp.shim.consent')}</div>
      {banner}
      {files.map((c: any) => (
        <div key={c.file} className="explain-factor"><span className="mono ellipsis" title={c.file}>{c.file}</span><span className="dim">{agentName(c.client)} · {c.wrapped ? 'runs through the shim' : 'not routed through the shim'}</span>
          <span>{c.wrapped
            ? <button className="btn sm" onClick={() => void act(() => mutate('mcp.restore', { file: c.file, names: [c.name] }), t('pg.supply.original_restored'), refresh)}>{t('pg.supply.restore_original')}</button>
            : <button className="btn sm primary" onClick={() => void act(() => mutate('mcp.rewrite', { file: c.file, names: [c.name] }), t('pg.supply.config_updated_backup_kept'), refresh)}>{t('pg.supply.route_through_shim')}</button>}</span></div>
      ))}
    </>
  );
}

// ---------- Packages (item 12) ----------
const VerdictBadge = ({ v }: { v: string }) => <span className={`badge ${v === 'block' ? 'pkg-block decision-deny' : v === 'ok' ? '' : 'pkg-hold'}`}><span aria-hidden="true">{v === 'ok' ? '✓' : v === 'block' ? '×' : '!'}</span> {t(`pkg.verdict.${v}` as StringKey)}</span>;

export function PackagesPage(_: PageProps) {
  const [risk, setRisk] = useState<'all' | 'medium' | 'high'>('all');
  const q = useQuery<any[]>('packages.list', { risk, limit: 1000 }, { interval: 8000 });
  const [eco, setEco] = useState('npm');
  const [name, setName] = useState('');
  const [result, setResult] = useState<any | null>(null);
  const { act, banner } = useAct();
  return (
    <Screen q={q}>{(rows) => (
      <div className="grid" style={{ gap: 14 }}>
        {banner}
        <div className="stats">
          <Stat label={t('pg.supply.checked')} value={rows.length} />
          <Stat label={t('pg.supply.blocked')} value={rows.filter((r) => r.verdict === 'block').length} tone={rows.some((r) => r.verdict === 'block') ? 'CRITICAL' : undefined} />
          <Stat label={t('pg.supply.held')} value={rows.filter((r) => r.verdict === 'hold').length} tone={rows.some((r) => r.verdict === 'hold') ? 'HIGH' : undefined} />
          <Stat label={t('pg.supply.from_cached_data')} value={rows.filter((r) => r.stale).length} />
        </div>
        <Card title={t('pg.supply.check_a_package')}>
          <div className="toolbar">
            <select className="input" aria-label={t('pg.supply.ecosystem')} value={eco} onChange={(e) => setEco(e.target.value)}>{['npm', 'pypi', 'cargo', 'go', 'rubygems'].map((x) => <option key={x}>{x}</option>)}</select>
            <input className="input" aria-label={t('pg.supply.package_name')} placeholder={t('pg.supply.package_name_2')} value={name} onChange={(e) => setName(e.target.value)} />
            <button className="btn primary sm" disabled={!name.trim()} onClick={() => void act(async () => { const r = await invoke<any[]>('packages.check', { packages: [{ ecosystem: eco, name: name.trim().toLowerCase() }] }); setResult(r[0]); return r; }, t('pg.supply.checked'), q.refetch)}>{t('pg.supply.check')}</button>
          </div>
          {result && <div className="explain-factor" role="status"><span><VerdictBadge v={result.verdict} /> <span className="mono">{result.ecosystem}:{result.name}</span></span><span className="dim">{result.reasons.join('; ') || t('pg.supply.no_risk_signals')}</span>{result.suggestion && <span>{t('pkg.suggestion', { name: result.suggestion })}</span>}{result.stale && <span className="dim">{t('supply.stale')}</span>}</div>}
        </Card>
        <Card title={t('pkg.title')} right={<Segmented label={t('pg.supply.risk_filter')} value={risk} onChange={setRisk} options={[{ id: 'all', label: t('pg.supply.all') }, { id: 'medium', label: t('pg.supply.medium') }, { id: 'high', label: t('pg.supply.high') }]} />} flush>
          {!rows.length ? <Empty title={t('pkg.empty')}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
            <table className="table">
              <thead><tr><th>{t('pg.supply.package')}</th><th>{t('pg.supply.verdict')}</th><th style={{ width: 110 }}>{t('pg.supply.risk_2')}</th><th>{t('pg.supply.why')}</th><th>{t('pg.supply.checked')}</th></tr></thead>
              <tbody>{rows.map((r) => (
                <tr key={`${r.ecosystem}:${r.name}:${r.version}`}>
                  <td><span className="mono">{r.ecosystem}:{r.name}{r.version ? `@${r.version}` : ''}</span><div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>{(r.signals ?? []).map((s: string) => <span key={s} className="badge">{s.replace(/_/g, ' ')}</span>)}</div></td>
                  <td><VerdictBadge v={r.verdict} /></td>
                  <td><RiskMeter score={r.risk_score} /></td>
                  <td className="dim">{(r.reasons ?? []).join('; ')}{r.suggestion && <div><strong>{t('pkg.suggestion', { name: r.suggestion })}</strong></div>}{r.stale ? <div>{t('supply.stale')}</div> : null}</td>
                  <td className="dim">{fmtAgo(r.checked_at)}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </Card>
        <div className="dim">{t('pg.supply.fleet_wide_package_views_need_the')}</div>
      </div>
    )}</Screen>
  );
}

// ---------- Classification (item 16) ----------
const LABELS = ['public', 'internal', 'confidential', 'restricted'] as const;
export const LabelChip = ({ label }: { label: string | null | undefined }) => (label ? <span className={`badge label-${label}`}><span aria-hidden="true">{label === 'restricted' ? '■' : label === 'confidential' ? '▲' : label === 'internal' ? '●' : '○'}</span> {t(`cls.label.${label}` as StringKey)}</span> : null);

export function ClassificationPage(_: PageProps) {
  const confirm = useConfirm();
  const q = useQuery<any[]>('classification.list', null, { interval: 10_000 });
  const { data: cfg } = useQuery<any>('config.get', null);
  const [form, setForm] = useState({ pattern_type: 'path', pattern: '', label: 'confidential', priority: 0 });
  const [probe, setProbe] = useState('');
  const [probed, setProbed] = useState<any | null>(null);
  const { act, banner } = useAct();
  const def = cfg?.config?.classification?.default ?? 'internal';
  return (
    <Screen q={q}>{(rules) => (
      <div className="grid" style={{ gap: 14 }}>
        {confirm.dialog}{banner}
        <Card title={t('cls.title')} sub={t('pg.supply.default_label', { label: def })}>
          <div className="toolbar">
            <select className="input" aria-label={t('pg.supply.rule_type')} value={form.pattern_type} onChange={(e) => setForm({ ...form, pattern_type: e.target.value })}>
              <option value="path">{t('pg.supply.path')}</option><option value="repo">{t('pg.supply.repo_remote')}</option><option value="file_glob">{t('pg.supply.file_pattern')}</option><option value="dlp_label">{t('pg.supply.dlp_label')}</option>
            </select>
            <input className="input" style={{ minWidth: 260 }} aria-label={t('pg.supply.pattern')} placeholder={form.pattern_type === 'repo' ? 'github.com/acme/payments' : form.pattern_type === 'file_glob' ? '*.pem or customers*.csv' : '/srv/finance/**'} value={form.pattern} onChange={(e) => setForm({ ...form, pattern: e.target.value })} />
            <select className="input" aria-label={t('pg.supply.label')} value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })}>{LABELS.map((l) => <option key={l} value={l}>{t(`cls.label.${l}` as StringKey)}</option>)}</select>
            <input className="input num" style={{ width: 70 }} aria-label={t('pg.supply.priority')} type="number" min={0} max={1000} value={form.priority} onChange={(e) => setForm({ ...form, priority: Number(e.target.value) })} />
            <button className="btn primary sm" disabled={!form.pattern.trim()} onClick={() => void act(() => mutate('classification.save', form), t('pg.supply.rule_saved'), async () => { setForm({ ...form, pattern: '' }); await q.refetch(); })}>{t('pg.supply.add_rule')}</button>
          </div>
          <div className="toolbar" style={{ marginTop: 8 }}>
            <input className="input" style={{ minWidth: 300 }} aria-label={t('pg.supply.path_or_repo_to_test')} placeholder={t('pg.supply.test_a_path_or_repo_remote')} value={probe} onChange={(e) => setProbe(e.target.value)} />
            <button className="btn sm" disabled={!probe.trim()} onClick={() => void act(async () => { const r = await invoke<any>('classification.test', /^[\w.-]+\.[a-z]{2,}\/[\w.-]+/i.test(probe) && !/[\\:]/.test(probe) ? { repo: probe.trim() } : { path: probe.trim() }); setProbed(r); return r; }, t('pg.supply.tested'))}>{t('pg.supply.test')}</button>
            {probed && <span role="status"><LabelChip label={probed.label} /> <span className="dim">{probed.source}{probed.rule_id ? ` · rule ${probed.rule_id.slice(0, 8)}` : ''}</span></span>}
          </div>
        </Card>
        <Card title={t('pg.supply.rules')} flush>
          {!rules.length ? <Empty title={t('cls.empty', { label: def })}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
            <table className="table"><thead><tr><th>{t('pg.supply.label')}</th><th>{t('pg.supply.type')}</th><th>{t('pg.supply.pattern')}</th><th>{t('pg.supply.priority')}</th><th>{t('pg.supply.added_by')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{rules.map((r) => (
                <tr key={r.rule_id}><td><LabelChip label={r.label} /></td><td>{r.pattern_type}</td><td className="mono">{r.pattern}</td><td className="num">{r.priority}</td><td className="dim">{r.created_by} · {fmtAgo(r.created_at)}</td>
                  <td style={{ textAlign: 'right' }}><button className="btn sm ghost" aria-label={t('pg.supply.remove_rule', { pattern: r.pattern })} onClick={async () => { const reason = await confirm.ask({ title: t('confirm.rule_remove_title'), impact: [t('confirm.rule_remove_impact')], reasonRequired: true, destructive: true, confirmLabel: t('confirm.rule_remove_label') }); if (reason != null) void act(() => mutate('classification.remove', { rule_id: r.rule_id, reason }), t('pg.supply.rule_removed'), q.refetch); }}>{t('pg.supply.remove')}</button></td></tr>
              ))}</tbody></table>
          )}
        </Card>
        <div className="dim">{t('pg.supply.repositories_can_also_carry')} <span className="mono">{t('pg.supply.cortextrace_classification_yaml')}</span> {t('pg.supply.with')} <span className="mono">{t('pg.supply.label_restricted')}</span>{t('pg.supply.only_file_and_repo_names_are')}</div>
      </div>
    )}</Screen>
  );
}

// ---------- AI providers (item 42) ----------
export function AiProvidersPage(_: PageProps) {
  const confirm = useConfirm();
  const q = useQuery<any>('llm.providers', null, { interval: 8000 });
  const shadow = useQuery<any[]>('llm.shadow', null, { interval: 8000 });
  const [tab, setTab] = useState<'providers' | 'shadow'>('providers');
  const [region, setRegion] = useState<{ provider: string; host: string; region: string }>({ provider: 'azure-openai', host: '', region: '' });
  const { act, banner } = useAct();
  const setStatus = (p: any, status: string) => act(() => mutate('llm.save', { provider: p.provider, host_pattern: p.hosts[0], status, models: [], endpoint_id: p.endpoints.find((e: any) => e.host_pattern === p.hosts[0])?.endpoint_id ?? null }), `${p.name} ${status.replace('_', ' ')}`, q.refetch);
  return (
    <Screen q={q}>{({ providers, endpoints }) => (
      <div className="grid" style={{ gap: 14 }}>
        {confirm.dialog}{banner}
        <Segmented label={t('pg.supply.ai_providers_view')} value={tab} onChange={setTab} options={[{ id: 'providers', label: t('ai.title') }, { id: 'shadow', label: `${t('ai.shadow.title')}${shadow.data?.length ? ` (${shadow.data.length})` : ''}` }]} />
        {tab === 'providers' ? (
          <>
            <Card title={t('ai.title')} sub={t('pg.supply.unlisted_providers_follow_the_allowlist_in')} flush>
              <table className="table"><thead><tr><th>{t('pg.supply.provider')}</th><th>{t('pg.supply.data_residency')}</th><th>{t('pg.supply.status')}</th><th>{t('pg.supply.traffic')}</th><th>{t('pg.supply.agents')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
                <tbody>{providers.map((p: any) => (
                  <tr key={p.provider}><td><strong>{p.name}</strong>{p.local && <span className="badge" style={{ marginLeft: 6 }}>{t('pg.supply.local')}</span>}<div className="dim mono">{p.hosts.slice(0, 2).join(', ')}</div></td>
                    <td className="dim">{p.residency}</td>
                    <td><span className={`badge ${p.status === 'blocked' ? 'decision-deny' : p.status === 'under_review' ? 'decision-ask' : ''}`}><span aria-hidden="true">{p.status === 'approved' ? '✓' : p.status === 'blocked' ? '×' : '!'}</span> {t(`ai.status.${p.status}` as StringKey)}</span></td>
                    <td className="num">{p.traffic.count}{p.traffic.last_seen ? <div className="dim">{fmtAgo(p.traffic.last_seen)}</div> : null}</td>
                    <td className="dim">{p.traffic.agents.map(agentName).join(', ') || '—'}</td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button className="btn sm" disabled={p.status === 'approved'} onClick={() => void setStatus(p, 'approved')}>{t('pg.supply.approve')}</button>{' '}
                      <button className="btn sm" disabled={p.status === 'under_review'} onClick={() => void setStatus(p, 'under_review')}>{t('pg.supply.review')}</button>{' '}
                      <button className="btn sm danger" disabled={p.status === 'blocked'} onClick={() => void setStatus(p, 'blocked')}>{t('pg.supply.block')}</button></td></tr>
                ))}</tbody></table>
            </Card>
            <Card title={t('pg.supply.regions')} sub={t('pg.supply.map_an_endpoint_host_to_its')}>
              <div className="toolbar">
                <select className="input" aria-label={t('pg.supply.provider')} value={region.provider} onChange={(e) => setRegion({ ...region, provider: e.target.value })}>{providers.map((p: any) => <option key={p.provider} value={p.provider}>{p.name}</option>)}</select>
                <input className="input" aria-label={t('pg.supply.endpoint_host')} placeholder={t('pg.supply.myresource_openai_azure_com')} value={region.host} onChange={(e) => setRegion({ ...region, host: e.target.value })} />
                <input className="input" aria-label={t('pg.supply.region')} placeholder={t('pg.supply.centralindia')} value={region.region} onChange={(e) => setRegion({ ...region, region: e.target.value })} />
                <button className="btn sm primary" disabled={!region.host.trim() || !region.region.trim()} onClick={() => void act(() => mutate('llm.save', { provider: region.provider, host_pattern: region.host.trim(), region: region.region.trim(), status: 'approved', models: [] }), t('pg.supply.endpoint_saved'), q.refetch)}>{t('pg.supply.save_endpoint')}</button>
              </div>
              {endpoints.length > 0 && <table className="table"><tbody>{endpoints.map((e: any) => <tr key={e.endpoint_id}><td className="mono">{e.host_pattern}</td><td>{e.provider}</td><td>{e.region ?? '—'}</td><td>{e.status}</td><td style={{ textAlign: 'right' }}><button className="btn sm ghost" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.endpoint_remove_title'), impact: [t('confirm.endpoint_remove_impact')], reasonRequired: true, destructive: true, confirmLabel: t('confirm.endpoint_remove_label') }); if (reason != null) void act(() => mutate('llm.remove', { endpoint_id: e.endpoint_id, reason }), t('pg.supply.endpoint_removed'), q.refetch); }}>{t('pg.supply.remove')}</button></td></tr>)}</tbody></table>}
            </Card>
          </>
        ) : (
          <Card title={t('ai.shadow.title')} sub={t('pg.supply.llm_style_requests_to_hosts_that')} flush>
            <Screen q={shadow}>{(rows) => !rows.length ? <Empty title={t('ai.shadow.empty')}><p><button className="btn sm" onClick={() => void shadow.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
              <table className="table"><thead><tr><th>{t('pg.supply.host')}</th><th>{t('pg.supply.first_seen')}</th><th>{t('pg.supply.last_seen')}</th><th>{t('pg.supply.requests')}</th><th>{t('pg.supply.agents')}</th><th>{t('pg.supply.shape')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
                <tbody>{rows.map((r) => <tr key={r.host}><td className="mono">{r.host}</td><td className="dim">{fmtDateTime(r.first_seen)}</td><td className="dim">{fmtAgo(r.last_seen)}</td><td className="num">{r.count}</td><td className="dim">{r.agents.map(agentName).join(', ')}</td><td className="dim">{r.shape}</td>
                  <td style={{ textAlign: 'right' }}><button className="btn sm" onClick={() => void act(() => mutate('llm.save', { provider: 'custom', host_pattern: r.host, status: 'approved', models: [] }), `${r.host} approved`, async () => { await invoke('llm.shadow_dismiss', { host: r.host }); await shadow.refetch(); await q.refetch(); })}>{t('pg.supply.approve')}</button>{' '}
                    <button className="btn sm danger" onClick={() => void act(() => mutate('egress.rule_add', { scope: '*', host_pattern: r.host, cidr: null, port: null, action: 'deny' }), `${r.host} denied for every agent`)}>{t('pg.supply.block')}</button></td></tr>)}</tbody></table>
            )}</Screen>
          </Card>
        )}
      </div>
    )}</Screen>
  );
}

// ---------- Threat intel (item 45) ----------
export function ThreatIntelPage(_: PageProps) {
  const st = useQuery<any>('intel.status', null, { interval: 10_000 });
  const [type, setType] = useState<string>('');
  const ind = useQuery<any[]>('intel.indicators', { type: type || undefined, limit: 500 }, { interval: 15_000 });
  const matches = useQuery<any[]>('intel.matches', null, { interval: 10_000 });
  const [feed, setFeed] = useState({ id: '', type: 'stix', url: '', collection: '' });
  const [stix, setStix] = useState('');
  const [sup, setSup] = useState<{ id: string; reason: string } | null>(null);
  const { act, banner } = useAct();
  const reload = async () => { await Promise.all([st.refetch(), ind.refetch(), matches.refetch()]); };
  return (
    <Screen q={st}>{(s) => (
      <div className="grid" style={{ gap: 14 }}>
        {banner}
        {s.stale > 0 && <div className="banner warn" role="status" style={{ margin: 0 }}>{t('intel.stale')} {s.stale === 1 ? t('pg.supply.stale_one') : t('pg.supply.stale_many', { n: s.stale })}</div>}
        <div className="stats">{(s.counts as any[]).map((c) => <Stat key={c.type} label={c.type.replace('_', ' ')} value={c.n} />)}{!s.counts.length && <Stat label={t('pg.supply.indicators')} value={0} />}<Stat label={t('pg.supply.matches')} value={matches.data?.length ?? 0} tone={matches.data?.length ? 'HIGH' : undefined} /></div>
        <Card title={t('intel.title')} right={<><button className="btn sm" onClick={() => void act(() => invoke('intel.sync'), t('pg.supply.sync_finished'), reload)}>{t('pg.supply.sync_now')}</button> <button className="btn sm" onClick={() => void act(async () => { const r = await invoke<any>('intel.retrohunt', { days: 30 }); return r; }, t('pg.supply.retro_hunt_over_the_last_30'), reload)}>{t('pg.supply.retro_hunt_30_days')}</button></>} flush>
          {!s.feeds.length ? <Empty title={t('intel.empty')}><p><button className="btn sm" onClick={() => void st.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
            <table className="table"><thead><tr><th>{t('pg.supply.feed')}</th><th>{t('pg.supply.type')}</th><th>{t('pg.supply.last_sync')}</th><th>{t('pg.supply.indicators')}</th><th>{t('pg.supply.state')}</th></tr></thead>
              <tbody>{s.feeds.map((f: any) => (
                <tr key={f.id}><td><strong>{f.id}</strong><div className="dim mono ellipsis" style={{ maxWidth: 320 }}>{f.url}</div></td><td>{f.type}</td><td className="dim">{f.last_sync ? fmtAgo(f.last_sync) : 'never'}</td><td className="num">{f.count}</td>
                  <td>{!f.enabled ? <span className="badge">{t('pg.supply.disabled')}</span> : f.stale ? <span className="badge untrusted"><span aria-hidden="true">!</span> {t('intel.stale')}</span> : <span className="badge"><span aria-hidden="true">✓</span> {t('pg.supply.current')}</span>}{f.error && <div className="dim">{f.error}</div>}</td></tr>
              ))}</tbody></table>
          )}
          <div className="toolbar" style={{ padding: 10 }}>
            <input className="input" aria-label={t('pg.supply.feed_id')} placeholder={t('pg.supply.id_letters_digits')} value={feed.id} onChange={(e) => setFeed({ ...feed, id: e.target.value })} style={{ width: 150 }} />
            <select className="input" aria-label={t('pg.supply.feed_type')} value={feed.type} onChange={(e) => setFeed({ ...feed, type: e.target.value })}><option value="stix">{t('pg.supply.stix_2_1_bundle_url')}</option><option value="taxii">{t('pg.supply.taxii_2_1_collection')}</option><option value="urlhaus">{t('pg.supply.abuse_ch_urlhaus')}</option><option value="cortextrace">{t('pg.supply.signed_community_feed')}</option></select>
            <input className="input" aria-label={t('pg.supply.feed_url')} placeholder="https://…" value={feed.url} onChange={(e) => setFeed({ ...feed, url: e.target.value })} style={{ minWidth: 260 }} />
            {feed.type === 'taxii' && <input className="input" aria-label={t('pg.supply.collection_id')} placeholder={t('pg.supply.collection_id_2')} value={feed.collection} onChange={(e) => setFeed({ ...feed, collection: e.target.value })} style={{ width: 160 }} />}
            <button className="btn primary sm" disabled={!/^[a-z0-9._-]+$/.test(feed.id) || !feed.url.startsWith('https://')} onClick={() => void act(async () => { const cur = (await invoke<any>('config.get')).config.intel.feeds; return mutate('config.update', { patch: { intel: { feeds: [...cur, { id: feed.id, type: feed.type, url: feed.url, collection: feed.collection || null, enabled: true }] } } }); }, t('pg.supply.feed_added'), reload)}>{t('pg.supply.add_feed')}</button>
          </div>
        </Card>
        <div className="grid cols-2" style={{ alignItems: 'start' }}>
          <Card title={t('pg.supply.matches')} sub={t('pg.supply.alerts_also_appear_under_threats')} flush>
            <Screen q={matches}>{(rows) => !rows.length ? <Empty title={t('pg.supply.no_matches')}>{t('pg.supply.indicators_are_matched_at_ingest_and')}<p><button className="btn sm" onClick={() => void matches.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
              <table className="table"><thead><tr><th>{t('pg.supply.when')}</th><th>{t('pg.supply.indicator')}</th><th>{t('pg.supply.source')}</th><th>{t('pg.supply.detail')}</th></tr></thead>
                <tbody>{rows.slice(0, 100).map((m) => <tr key={m.match_id}><td className="dim">{fmtDateTime(m.event_ts ?? m.matched_at)}</td><td className="mono">{m.itype}:{m.value}</td><td className="dim">{m.source} · {m.confidence}</td><td className="dim">{m.detail}</td></tr>)}</tbody></table>
            )}</Screen>
          </Card>
          <Card title={t('pg.supply.import_a_stix_2_1_bundle')}>
            <textarea className="input" aria-label={t('pg.supply.stix_bundle_json')} style={{ width: '100%', minHeight: 110, fontFamily: 'ui-monospace, monospace' }} placeholder='{"type":"bundle","objects":[…]}' value={stix} onChange={(e) => setStix(e.target.value)} />
            <button className="btn primary sm" style={{ marginTop: 6 }} disabled={stix.trim().length < 2} onClick={() => void act(async () => { const r = await mutate<any>('intel.import', { text: stix, source: 'import' }); if (r) setStix(''); return r; }, t('pg.supply.bundle_imported'), reload)}>{t('pg.supply.import')}</button>
            <div className="dim" style={{ marginTop: 6 }}>{t('pg.supply.indicators_are_data_they_are_matched')}</div>
          </Card>
        </div>
        <Card title={t('pg.supply.indicators')} right={<select className="input" aria-label={t('pg.supply.indicator_type')} value={type} onChange={(e) => setType(e.target.value)}><option value="">{t('pg.supply.all_types')}</option>{['mcp_server', 'package', 'domain', 'ip', 'file_hash', 'agent_version'].map((x) => <option key={x}>{x}</option>)}</select>} flush>
          <Screen q={ind}>{(rows) => !rows.length ? <Empty title={t('pg.supply.no_indicators')}><p><button className="btn sm" onClick={() => void ind.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
            <table className="table"><thead><tr><th>{t('pg.supply.type')}</th><th>{t('pg.supply.value')}</th><th>{t('pg.supply.source')}</th><th>{t('pg.supply.confidence')}</th><th>{t('pg.supply.seen')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{rows.map((i) => <tr key={i.indicator_id}><td>{i.type}</td><td className="mono ellipsis" style={{ maxWidth: 280 }} title={i.value}>{i.value}</td><td className="dim">{i.source}</td><td className="num">{i.confidence}</td><td className="dim">{fmtAgo(i.first_seen)}</td>
                <td style={{ textAlign: 'right' }}>{i.suppressed ? <span className="badge">{t('pg.supply.suppressed_why', { reason: i.suppress_reason })}</span> : sup?.id === i.indicator_id ? <span style={{ display: 'inline-flex', gap: 4 }}><input className="input" autoFocus aria-label={t('pg.supply.suppression_reason')} placeholder={t('pg.supply.reason_required')} value={sup!.reason} onChange={(e) => setSup({ id: i.indicator_id, reason: e.target.value })} /><button className="btn sm" disabled={!sup!.reason.trim()} onClick={() => void act(() => invoke('intel.suppress', { indicator_id: i.indicator_id, reason: sup!.reason.trim() }), t('pg.supply.indicator_suppressed'), async () => { setSup(null); await reload(); })}>{t('pg.supply.confirm')}</button><button className="btn sm ghost" onClick={() => setSup(null)}>{t('pg.supply.cancel')}</button></span> : <button className="btn sm ghost" onClick={() => setSup({ id: i.indicator_id, reason: '' })}>{t('pg.supply.suppress')}</button>}</td></tr>)}</tbody></table>
          )}</Screen>
        </Card>
      </div>
    )}</Screen>
  );
}

// ---------- prompt-injection alert actions (item 14) ----------
/** Used in the detection drawer for `injection.*` rules: the chain of what followed, and the three actions. */
export function InjectionActions({ d, nav }: { d: { session_id: string | null; evidence: string[]; agent_type: string }; nav: PageProps['nav'] }) {
  const sid = d.session_id;
  const chain = useQuery<any>('injection.chain', { session_id: sid ?? '' }, { enabled: !!sid });
  const { act, banner } = useAct();
  const src = chain.data?.sources?.[0];
  const host = (() => { try { return src ? new URL(src.source_ref).hostname : null; } catch { return null; } })();
  return (
    <>
      <div className="section-title">{t('inj.untrusted')} {t('pg.supply.and_what_followed')}</div>
      {banner}
      {chain.data?.sources?.map((s: any) => <div key={s.id} className="explain-factor"><span><span className="badge untrusted"><span aria-hidden="true">!</span> {t('inj.untrusted')}</span> {s.source_type} <span className="mono">{s.source_ref}</span></span><span className="dim">{t('pg.supply.score', { n: s.injection_score })} · {s.detectors.join(', ')}</span></div>)}
      {chain.data?.followed_by?.length ? chain.data.followed_by.map((g: any) => <div key={g.decision_id} className="explain-factor"><span className="mono">{g.action_kind}: {g.target}</span><span className="dim">{g.decision} · {fmtDateTime(g.ts)}</span></div>) : <div className="muted">{t('pg.supply.no_tool_calls_after_the_injected')}</div>}
      <div style={{ display: 'flex', gap: 6, marginTop: 10, flexWrap: 'wrap' }}>
        {host && <button className="btn" onClick={() => void act(() => mutate('egress.rule_add', { scope: '*', host_pattern: host, cidr: null, port: null, action: 'deny' }), `${host} blocked for every agent`)}>{t('inj.block_source')} ({host})</button>}
        {sid && <button className="btn" onClick={() => nav('sessions', { id: sid })}>{t('pg.supply.open_session_kill_it_there')}</button>}
        {src && <button className="btn" onClick={() => void act(() => invoke('injection.false_positive', { sha256: src.hash, detectors: src.detectors }), t('pg.supply.marked_as_a_false_positive_this'))}>{t('inj.false_positive')}</button>}
      </div>
    </>
  );
}
