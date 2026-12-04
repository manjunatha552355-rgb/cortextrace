// WS-G screens: canaries (38), usage (41), sandbox (39), updates (46), browser (43), normal behaviour (37),
// plus the session extras: restore wizard (44) and replay player (30).
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { invoke, useQuery, fmtDateTime, fmtAgo, fmtNum, agentName } from '../lib.ts';
import { Card, Empty, Segmented, SevBadge, Stat, Drawer, Switch, Icon, t } from '../ui.tsx';
import { mutate, ipcMessage, AgentChip } from '../ui.tsx';
import { StackedColumns, BarList, type SeriesPoint } from '../charts.tsx';
import type { PageProps } from '../App.tsx';

/** Loading, error and permission-denied states shared by every WS-G screen. */
function Guard({ q, children }: { q: { data: unknown; error: string | null; loading: boolean; refetch: () => void }; children: ReactNode }) {
  if (q.error && !q.data) {
    const denied = /admin_required|analyst_required|untrusted sender/.test(q.error);
    return (
      <div className="banner warn" role="alert">
        <strong>{denied ? t('ui.permission_denied') : t('state.error.title')}</strong> <span className="dim">{q.error.replace(/^Error invoking remote method '[^']+': (Error: )?/, '')}</span>{' '}
        {!denied && <button className="btn sm" onClick={() => q.refetch()}>{t('state.error.retry')}</button>}
      </div>
    );
  }
  if (!q.data) return <div className="muted" aria-busy="true">{t('state.loading')}</div>;
  return <>{children}</>;
}

function useAct(refetch: () => unknown) {
  const [msg, setMsg] = useState<string | null>(null);
  const act = async (fn: () => Promise<unknown>, ok: string) => { try { const r = await fn(); if (r !== null) setMsg(ok); } catch (e) { setMsg(ipcMessage(e)); } await refetch(); };
  return { msg, act, banner: msg ? <div className="banner" role="status">{msg}</div> : null };
}

const usd = (n: number) => (n >= 100 ? `$${n.toFixed(0)}` : `$${n.toFixed(2)}`);

// ---------- item 38 ----------
export function CanariesPage(_: PageProps) {
  const q = useQuery<any[]>('canaries', null, { interval: 10_000 });
  const { data: events } = useQuery<any[]>('events', { types: ['canary_triggered'], limit: 50 }, { interval: 10_000 });
  const { act, banner } = useAct(q.refetch);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={q}>
        <Card title={t('canaries.title')} sub={t('canaries.zero_perms')}
          right={<>
            <button className="btn primary sm" data-testid="canary-deploy" onClick={() => void act(() => mutate('canaries.deploy', {}), 'canaries deployed')}>{q.data?.some((c) => c.status === 'deployed') ? t('canaries.redeploy') : t('canaries.deploy')}</button>
            {q.data?.some((c) => c.status === 'deployed') && <button className="btn sm danger" onClick={() => void act(() => mutate('canaries.retire', {}), 'canaries removed')}>{t('canaries.remove')}</button>}
          </>} flush>
          {!q.data?.length ? <Empty title={t('canaries.title')}>{t('canaries.empty')}</Empty> : (
            <table className="table"><thead><tr><th>Kind</th><th>Location</th><th>Deployed</th><th>Status</th></tr></thead>
              <tbody>{q.data.map((c) => (
                <tr key={c.canary_id}>
                  <td>{c.kind.replace('_', ' ')}</td><td className="mono">{c.location}</td><td>{fmtDateTime(c.created_at)}</td>
                  <td>{c.triggered_at ? <span className="badge sev sev-CRITICAL"><Icon name="threats" size={12} /> {t('canaries.triggered')} {fmtAgo(c.triggered_at)}</span> : <span className="dim">{c.status === 'deployed' ? t('canaries.never') : c.status}</span>}</td>
                </tr>
              ))}</tbody></table>
          )}
        </Card>
        <Card title="Canary alarms" sub="Which canary, which session, and what led up to it" flush>
          {!events?.length ? <Empty title="No alarms">Nothing has touched a canary.</Empty> : (
            <table className="table"><thead><tr><th>Time</th><th>Agent</th><th>Canary</th><th>Trigger</th><th>Who</th><th /></tr></thead>
              <tbody>{events.map((e) => (
                <tr key={e.event_id}>
                  <td>{fmtDateTime(e.timestamp)}</td><td><AgentChip type={e.agent_type} /></td><td className="mono">{e.payload.kind} {String(e.payload.location).slice(-40)}</td>
                  <td>{e.payload.trigger}</td><td><SevBadge s={e.severity} /> {e.payload.actor}</td>
                  <td>{e.session_id && <a href={`#/sessions?id=${encodeURIComponent(e.session_id)}`}>Session chain</a>}</td>
                </tr>
              ))}</tbody></table>
          )}
        </Card>
      </Guard>
    </div>
  );
}

// ---------- item 41 ----------
export function UsagePage({ from, to }: PageProps) {
  const [group, setGroup] = useState<'agent' | 'model' | 'user'>('agent');
  const q = useQuery<any>('usage', { group_by: group, from, to }, { interval: 15_000 });
  const sessions = useQuery<any>('usage', { group_by: 'session', from, to }, { interval: 30_000 });
  const budgets = useQuery<any[]>('budgets', null, { interval: 15_000 });
  const { act, banner } = useAct(async () => { await Promise.all([q.refetch(), budgets.refetch()]); });
  const [f, setF] = useState({ scope_type: 'agent', scope_id: '', period: 'daily', limit_usd: '10', hard_stop: false });
  const series = useMemo<SeriesPoint[]>(() => (q.data?.daily ?? []).map((d: any) => ({ bucket: d.day, series: group === 'model' ? d.model : d.agent_type, n: d.cost })), [q.data, group]);
  const total = (q.data?.items ?? []).reduce((a: number, r: any) => a + r.cost, 0);
  const estimated = (q.data?.items ?? []).some((r: any) => r.estimated > 0);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={q}>
        {!!q.data?.paused?.length && (
          <Card title={t('usage.paused')}>
            {q.data.paused.map((p: any) => (
              <div key={p.session_id} className="check-row"><span className="mono">{p.session_id}</span> <span className="dim">{p.reason}</span>
                <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => void act(() => mutate('session.resume', { session_id: p.session_id }), 'session resumed')}>{t('usage.resume')}</button></div>
            ))}
          </Card>
        )}
        <div className="stats">
          <Stat label="Spend" value={usd(total)} hint={estimated ? t('usage.estimate') : 'in this range'} />
          <Stat label="Calls" value={fmtNum((q.data?.items ?? []).reduce((a: number, r: any) => a + r.calls, 0))} />
          <Stat label="Tokens" value={fmtNum((q.data?.items ?? []).reduce((a: number, r: any) => a + r.input_tokens + r.output_tokens, 0))} />
        </div>
        <Card title={t('usage.title')} sub="Spend per day" right={<Segmented label="Group by" value={group} options={[{ id: 'agent', label: 'Agent' }, { id: 'model', label: 'Model' }, { id: 'user', label: 'User' }]} onChange={setGroup} />}>
          {!q.data?.items?.length ? <Empty title={t('usage.title')}>{t('usage.empty')}</Empty> : (
            <>
              <StackedColumns data={series} from={from} to={to} bucketMs={86400_000} color={(s) => `var(--s${(Math.abs([...s].reduce((a, c) => a + c.charCodeAt(0), 0)) % 6) + 1})`} label={(s) => (group === 'agent' ? agentName(s) : s)} />
              <table className="table" style={{ marginTop: 10 }}><thead><tr><th>{group}</th><th>Calls</th><th>Input</th><th>Output</th><th>Cost</th></tr></thead>
                <tbody>{q.data.items.map((r: any) => <tr key={String(r.key)}><td>{group === 'agent' ? agentName(String(r.key)) : String(r.key ?? 'unknown')}</td><td>{fmtNum(r.calls)}</td><td>{fmtNum(r.input_tokens)}</td><td>{fmtNum(r.output_tokens)}</td><td>{usd(r.cost)}{r.estimated ? ' *' : ''}</td></tr>)}</tbody></table>
            </>
          )}
        </Card>
        <div className="grid cols-2" style={{ alignItems: 'start' }}>
          <Card title="Top sessions by cost" flush>
            {!sessions.data?.items?.length ? <Empty title="No sessions">{t('usage.empty')}</Empty> : <BarList items={sessions.data.items.slice(0, 10).map((r: any) => ({ key: String(r.key), n: Math.round(r.cost * 100) / 100, extra: usd(r.cost) }))} onClick={(k) => { location.hash = `#/sessions?id=${encodeURIComponent(k)}`; }} />}
          </Card>
          <Card title={t('usage.budgets')} flush>
            {!budgets.data?.length ? <Empty title={t('usage.budgets')}>{t('usage.budget_empty')}</Empty> : (
              <div style={{ padding: 10 }}>{budgets.data.map((b) => {
                const pct = Math.min(100, (b.spent_usd / b.limit_usd) * 100);
                return (
                  <div key={b.budget_id} style={{ marginBottom: 12 }}>
                    <div style={{ display: 'flex', gap: 8 }}><strong>{b.scope_type} {b.scope_id}</strong><span className="dim">{b.period}{b.hard_stop ? ' · hard stop' : ''}</span>
                      <button className="btn sm ghost" style={{ marginLeft: 'auto' }} onClick={() => void act(() => mutate('budget.remove', { budget_id: b.budget_id }), 'budget removed')}>Remove</button></div>
                    <div role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100} aria-label={`${b.scope_id} budget used`} style={{ height: 8, background: 'var(--surface-2, #2a2a2a)', borderRadius: 4, overflow: 'hidden' }}>
                      <div style={{ width: `${pct}%`, height: '100%', background: pct >= 100 ? 'var(--sev-critical, #d33)' : pct >= 80 ? 'var(--sev-medium, #d90)' : 'var(--s1)' }} />
                    </div>
                    <div className="dim">{usd(b.spent_usd)} of {usd(b.limit_usd)} ({Math.round(pct)}%){pct >= 100 ? ' · limit reached' : pct >= 80 ? ' · over 80 percent' : ''}</div>
                  </div>
                );
              })}</div>
            )}
            <div className="toolbar" style={{ padding: 10, flexWrap: 'wrap' }}>
              <select className="input" aria-label="Scope" value={f.scope_type} onChange={(e) => setF({ ...f, scope_type: e.target.value })}><option value="agent">Agent</option><option value="user">User</option><option value="project">Project</option><option value="team">Team</option></select>
              <input className="input" aria-label="Scope id" placeholder="claude-code, user, path" value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value })} />
              <select className="input" aria-label="Period" value={f.period} onChange={(e) => setF({ ...f, period: e.target.value })}><option value="daily">Daily</option><option value="monthly">Monthly</option></select>
              <input className="input num" style={{ width: 80 }} aria-label="Limit in USD" value={f.limit_usd} onChange={(e) => setF({ ...f, limit_usd: e.target.value })} />
              <Switch checked={f.hard_stop} onChange={(v) => setF({ ...f, hard_stop: v })} label="Hard stop" />
              <button className="btn sm primary" disabled={!f.scope_id.trim() || !(Number(f.limit_usd) > 0)} onClick={() => void act(() => mutate('budget.save', { scope_type: f.scope_type, scope_id: f.scope_id.trim(), period: f.period, limit_usd: Number(f.limit_usd), hard_stop: f.hard_stop }), 'budget saved')}>Add budget</button>
            </div>
          </Card>
        </div>
      </Guard>
    </div>
  );
}

// ---------- item 39 ----------
/** Splits a command line on spaces, honouring double quotes. */
function splitCommand(s: string): string[] {
  return [...s.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2]!);
}

export function SandboxPage(_: PageProps) {
  const q = useQuery<any>('sandbox.status', null, { interval: 4000 });
  const { act, banner } = useAct(q.refetch);
  const [profile, setProfile] = useState<'relaxed' | 'standard' | 'strict'>('standard');
  const [project, setProject] = useState('');
  const [command, setCommand] = useState('');
  const [review, setReview] = useState<any | null>(null);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={q}>
        {!q.data?.ok && <div className="banner warn" role="alert"><strong>{t('sandbox.unavailable')}</strong> <span className="dim">{q.data?.detail}</span></div>}
        <Card title={t('sandbox.title')} sub={`${q.data?.mechanism ?? ''} · default profile ${q.data?.default_profile}`}>
          <p className="dim" style={{ marginTop: 0 }}>{t('sandbox.defence')}</p>
          <Segmented label="Profile" value={profile} options={[{ id: 'relaxed', label: 'Relaxed' }, { id: 'standard', label: 'Standard' }, { id: 'strict', label: 'Strict (copy)' }]} onChange={setProfile} />
          <div className="dim" style={{ margin: '6px 0 10px' }}>{profile === 'relaxed' ? 'Home read-only, network through the proxy (advisory).' : profile === 'standard' ? 'Project folder only. No network on Linux and Windows; macOS reaches only the proxy.' : 'A copy of the project; you choose which changes are merged back.'}</div>
          <div className="toolbar" style={{ flexWrap: 'wrap' }}>
            <input className="input" style={{ minWidth: 260 }} aria-label="Project folder" placeholder="Project folder" value={project} onChange={(e) => setProject(e.target.value)} />
            <button className="btn sm" onClick={() => void invoke<string | null>('pick.folder').then((p) => p && setProject(p))}>Browse</button>
            <input className="input" style={{ minWidth: 300, flex: 1 }} aria-label="Command" placeholder='Command, for example: node agent.js "hello world"' value={command} onChange={(e) => setCommand(e.target.value)} />
            <button className="btn primary sm" data-testid="sandbox-run" disabled={!q.data?.ok || !project.trim() || !command.trim()} onClick={() => void act(() => invoke('sandbox.run', { profile, project: project.trim(), command: splitCommand(command), reason: 'run from the desktop app' }), 'sandbox run started')}>{t('sandbox.run')}</button>
          </div>
        </Card>
        <Card title="Runs" flush>
          {!q.data?.runs?.length ? <Empty title={t('sandbox.title')}>{t('sandbox.empty')}</Empty> : (
            <table className="table"><thead><tr><th>Started</th><th>Profile</th><th>Command</th><th>Status</th><th /></tr></thead>
              <tbody>{q.data.runs.map((r: any) => (
                <tr key={r.run_id}><td>{fmtDateTime(r.started_at)}</td><td><span className="badge"><Icon name="gate" size={12} /> {t('sandbox.badge')} · {r.profile}</span></td><td className="mono">{String(r.command).slice(0, 80)}</td>
                  <td>{r.status}{r.exit_code != null ? ` (exit ${r.exit_code})` : ''}</td>
                  <td style={{ textAlign: 'right' }}>
                    {r.status === 'running' && <button className="btn sm danger" onClick={() => void act(() => invoke('sandbox.stop', { run_id: r.run_id }), 'run stopped')}>Stop</button>}
                    {r.status === 'review' && <button className="btn sm primary" onClick={() => setReview(r)}>{t('sandbox.review')}</button>}
                  </td></tr>
              ))}</tbody></table>
          )}
        </Card>
      </Guard>
      {review && <MergeDrawer run={review} onClose={() => { setReview(null); void q.refetch(); }} />}
    </div>
  );
}

function MergeDrawer({ run, onClose }: { run: any; onClose: () => void }) {
  const q = useQuery<any[]>('sandbox.changes', { run_id: run.run_id });
  const [accept, setAccept] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);
  return (
    <Drawer title={`${t('sandbox.review')}: ${run.command.slice(0, 40)}`} onClose={onClose}
      actions={<button className="btn primary" disabled={!accept.size} onClick={() => void mutate('sandbox.merge', { run_id: run.run_id, accept: [...accept] }).then((r: any) => { if (r) setMsg(`applied ${r.applied.length}, skipped ${r.skipped.length}`); }).catch((e) => setMsg(ipcMessage(e)))}>Merge {accept.size} file{accept.size === 1 ? '' : 's'}</button>}>
      {msg && <div className="banner" role="status">{msg}</div>}
      <Guard q={q}>
        {!q.data?.length ? <Empty title="No changes">The agent did not change its copy.</Empty> : q.data.map((c) => (
          <label key={c.path} className="check-row"><input type="checkbox" checked={accept.has(c.path)} onChange={(e) => setAccept((s) => { const n = new Set(s); if (e.target.checked) n.add(c.path); else n.delete(c.path); return n; })} />
            <span className="badge">{c.change}</span> <span className="mono">{c.path}</span> <span className="dim">{c.size} bytes</span></label>
        ))}
      </Guard>
    </Drawer>
  );
}

// ---------- item 46 ----------
export function UpdatesPage(_: PageProps) {
  const q = useQuery<any>('offline.bundles', null, { interval: 30_000 });
  const { act, banner } = useAct(q.refetch);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={q}>
        {q.data?.air_gapped && <div className="banner" role="status"><Icon name="health" size={14} /> <strong>{t('updates.air_gapped')}</strong> <span className="dim">No feature calls home. Updates arrive as signed bundles.</span></div>}
        <Card title={t('updates.title')} right={<button className="btn primary sm" data-testid="bundle-import" onClick={() => void act(() => mutate('offline.import', {}), 'bundle imported')}>{t('updates.import')}</button>} flush>
          <table className="table"><thead><tr><th>Content</th><th>Version</th><th>Content age</th><th>Imported</th></tr></thead>
            <tbody>{q.data?.bundles.map((b: any) => (
              <tr key={b.type}><td>{b.type.replace('_', ' ')}</td><td>{b.version ?? '—'}</td>
                <td>{b.age_days == null ? <span className="dim">never imported</span> : b.stale ? <span className="badge sev sev-MEDIUM"><Icon name="threats" size={12} /> {b.age_days} days · {t('updates.stale')}</span> : `${b.age_days} days`}</td>
                <td>{b.imported_at ? fmtDateTime(b.imported_at) : '—'}</td></tr>
            ))}</tbody></table>
        </Card>
        <p className="dim">Bundles are verified against signing keys pinned at install (offline.trusted_keys). A tampered or unsigned bundle is rejected and the attempt is audited.</p>
      </Guard>
    </div>
  );
}

// ---------- item 43 ----------
export function BrowserPage(_: PageProps) {
  const cfg = useQuery<any>('config.get', null, { interval: 10_000 });
  const { data: events } = useQuery<any[]>('events', { types: ['browser_action'], limit: 100 }, { interval: 8000 });
  const [site, setSite] = useState('');
  const { act, banner } = useAct(cfg.refetch);
  const list: string[] = cfg.data?.config?.browser?.sensitive_domains ?? [];
  const set = (domains: string[]) => mutate('config.update', { patch: { browser: { sensitive_domains: domains } } });
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={cfg}>
        <Card title={t('browser.title')} sub="Banking, admin consoles, HR and payroll: automation here is held for approval">
          <div className="toolbar">
            <input className="input" aria-label="Domain" placeholder="bank.example" value={site} onChange={(e) => setSite(e.target.value)} />
            <button className="btn sm primary" disabled={!/^[a-z0-9*.-]+$/i.test(site.trim())} onClick={() => void act(() => set([...new Set([...list, site.trim().toLowerCase()])]).then((r) => { setSite(''); return r; }), 'domain added')}>Add</button>
            <Switch checked={!!cfg.data?.config?.browser?.block_automation_on_sensitive} label="Block automation on sensitive sites" onChange={(v) => void act(() => mutate('config.update', { patch: { browser: { block_automation_on_sensitive: v } } }), 'saved')} />
          </div>
          {!list.length ? <Empty title={t('browser.title')}>{t('browser.empty')}</Empty> : list.map((d) => (
            <div key={d} className="check-row"><span className="mono">{d}</span><button className="btn sm ghost" style={{ marginLeft: 'auto' }} aria-label={`Remove ${d}`} onClick={() => void act(() => set(list.filter((x) => x !== d)), 'domain removed')}>Remove</button></div>
          ))}
        </Card>
        <Card title="Browser actions" flush>
          {!events?.length ? <Empty title="No browser actions">Automated navigation and form submissions appear here.</Empty> : (
            <table className="table"><thead><tr><th>Time</th><th>Agent</th><th>Host</th><th>Action</th><th>Automation</th><th /></tr></thead>
              <tbody>{events.map((e) => <tr key={e.event_id}><td>{fmtDateTime(e.timestamp)}</td><td><AgentChip type={e.agent_type} /></td><td className="mono">{e.payload.url_host || '—'}</td><td>{e.payload.action}</td><td>{e.payload.automation}</td><td>{e.payload.sensitive_domain && <span className="badge sev sev-HIGH">sensitive</span>}</td></tr>)}</tbody></table>
          )}
        </Card>
      </Guard>
    </div>
  );
}

// ---------- item 37 ----------
export function BehaviourPage(_: PageProps) {
  const scopes = useQuery<any>('baselines', {}, { interval: 30_000 });
  const [scope, setScope] = useState<string>('');
  useEffect(() => { if (!scope && scopes.data?.scopes?.length) setScope(scopes.data.scopes[0].scope); }, [scopes.data, scope]);
  const s = useQuery<any>('baselines', { scope }, { enabled: !!scope, interval: 30_000 });
  const { data: dets, refetch } = useQuery<any[]>('detections', { limit: 300 }, { interval: 15_000 });
  const { act, banner } = useAct(refetch);
  const anomalies = (dets ?? []).filter((d) => d.rule_id.startsWith('anomaly.')).slice(0, 25);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}
      <Guard q={scopes}>
        <Card title={t('behaviour.title')} sub="Learned over a rolling 30 days; alerts only after 7 days and 50 sessions"
          right={scopes.data?.scopes?.length ? <select className="input" aria-label="Scope" value={scope} onChange={(e) => setScope(e.target.value)}>{scopes.data.scopes.map((x: any) => <option key={x.scope} value={x.scope}>{x.scope}</option>)}</select> : null}>
          {!scopes.data?.scopes?.length ? <Empty title={t('behaviour.title')}>{t('behaviour.empty')}</Empty> : !s.data ? <div className="muted" aria-busy="true">{t('state.loading')}</div> : (
            <>
              <div className="dim">{s.data.sessions} sessions · first seen {fmtDateTime(s.data.first_seen)} · {s.data.warm ? 'alerting' : 'learning (anomalies are logged as Info)'}</div>
              <div className="grid cols-2" style={{ marginTop: 10, alignItems: 'start' }}>
                {(['binary', 'file_area', 'destination', 'tool'] as const).map((f) => (
                  <div key={f}><div className="section-title">{f.replace('_', ' ')}</div>
                    {s.data.features[f]?.length ? <BarList items={s.data.features[f].slice(0, 8).map((v: any) => ({ key: v.value, n: v.count }))} /> : <div className="dim">Nothing yet</div>}</div>
                ))}
              </div>
            </>
          )}
        </Card>
        <Card title="Recent anomalies" flush>
          {!anomalies.length ? <Empty title="No anomalies">Unusual activity for an agent, user or repo appears here with what was expected.</Empty> : (
            <table className="table"><thead><tr><th>Time</th><th>Agent</th><th>What</th><th /></tr></thead>
              <tbody>{anomalies.map((d) => (
                <tr key={d.detection_id}><td>{fmtDateTime(d.timestamp)}</td><td><AgentChip type={d.agent_type} /></td><td>{d.reason}<div className="dim">{d.evidence?.[0]}</div></td>
                  <td style={{ textAlign: 'right' }}>{d.evidence?.[0] && <button className="btn sm" onClick={() => void act(() => mutate('anomaly.feedback', { scope: `agent:${d.agent_type}`, feature: String(d.rule_id).replace('anomaly.', ''), value: String(d.evidence[0]).slice(0, 200) }), 'marked expected')}>{t('behaviour.expected')}</button>}</td></tr>
              ))}</tbody></table>
          )}
        </Card>
      </Guard>
    </div>
  );
}

// ---------- session extras: item 44 restore wizard, item 30 replay player ----------
export function SessionExtras({ session }: { session: any }) {
  const id = session.session_id as string;
  const snaps = useQuery<any[]>('snapshots', { session_id: id }, { interval: 10_000 });
  const [open, setOpen] = useState(false);
  const ready = snaps.data?.some((s) => s.status === 'ready' || s.status === 'capturing');
  return (
    <>
      {session.sandbox_profile && <div className="banner" role="status"><Icon name="gate" size={14} /> {t('sandbox.badge')}: profile {session.sandbox_profile}</div>}
      {session.status === 'killed' && ready && <div className="banner warn" role="alert" data-testid="kill-restore-banner">This session was killed. <button className="btn sm primary" onClick={() => setOpen(true)}>{t('rollback.restore')}</button></div>}
      <Card title={t('rollback.title')} right={<button className="btn sm" data-testid="restore-open" disabled={!ready} onClick={() => setOpen(true)}>{t('rollback.restore')}</button>}>
        {snaps.error && !snaps.data ? <div className="banner warn">{snaps.error}</div> : !snaps.data ? <div className="muted" aria-busy="true">{t('state.loading')}</div> : !ready ? <div className="dim">{t('rollback.none')}</div> : <div className="dim">{snaps.data.map((s) => `${s.files} file${s.files === 1 ? '' : 's'} changed since ${fmtDateTime(s.created_at)}`).join(' · ')}. Snapshots stay on this device and expire {fmtDateTime(snaps.data[0].expires_at)}.</div>}
      </Card>
      <ReplayPlayer sessionId={id} />
      {open && <RestoreWizard sessionId={id} onClose={() => { setOpen(false); void snaps.refetch(); }} />}
    </>
  );
}

function RestoreWizard({ sessionId, onClose }: { sessionId: string; onClose: () => void }) {
  const [scope, setScope] = useState<'session' | 'files'>('session');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const q = useQuery<any>('rollback.plan', { session_id: sessionId, scope: 'session' });
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const items: any[] = q.data?.plan ?? [];
  const sel = scope === 'session' ? items : items.filter((i) => picked.has(i.rel_path));
  const run = async () => {
    setBusy(true);
    try {
      const r: any = await mutate('rollback.run', { session_id: sessionId, scope, ...(scope === 'files' ? { files: [...picked] } : {}), confirm: true });
      if (r) setMsg(`Restored ${r.files_count} file${r.files_count === 1 ? '' : 's'}${r.conflicts ? `; ${r.conflicts} had conflicts and now contain markers or a .cortextrace-restored copy` : ''}.`);
    } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Drawer title={t('rollback.title')} onClose={onClose}
      actions={<button className="btn primary" data-testid="restore-run" disabled={busy || !sel.length} onClick={() => void run()}>Restore {sel.length} file{sel.length === 1 ? '' : 's'}</button>}>
      {msg && <div className="banner" role="status">{msg}</div>}
      <Segmented label="What to restore" value={scope} options={[{ id: 'session', label: 'Whole session' }, { id: 'files', label: 'Selected files' }]} onChange={setScope} />
      <Guard q={q}>
        {!items.length ? <Empty title="Nothing to restore">The agent did not change any file this snapshot holds.</Empty> : (
          <div style={{ marginTop: 10 }}>
            <div className="dim">Preview. Nothing is written until you confirm; the restore itself is recorded in the audit log with your reason.</div>
            {items.map((i) => (
              <label key={i.rel_path} className="check-row">
                {scope === 'files' && <input type="checkbox" checked={picked.has(i.rel_path)} onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(i.rel_path); else n.delete(i.rel_path); return n; })} />}
                <span className="badge">{i.action}</span> <span className="mono">{i.rel_path}</span> <span className="dim">{i.size} bytes</span>
                {i.conflict && <span className="badge sev sev-MEDIUM" title={t('rollback.conflict')}><Icon name="threats" size={12} /> conflict</span>}
              </label>
            ))}
            {items.some((i) => i.conflict) && <div className="banner warn" style={{ marginTop: 8 }}>{t('rollback.conflict')}</div>}
          </div>
        )}
      </Guard>
    </Drawer>
  );
}

const SPEEDS = [1, 2, 4, 8, 16] as const;

export function ReplayPlayer({ sessionId }: { sessionId: string }) {
  const q = useQuery<any>('replay', { session_id: sessionId, limit: 2000 }, { interval: 0 });
  const steps: any[] = q.data?.steps ?? [];
  const [idx, setIdx] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(1);
  const idxRef = useRef(0);
  idxRef.current = idx;
  useEffect(() => {
    if (!playing) return;
    const timer = setInterval(() => { if (idxRef.current >= steps.length - 1) setPlaying(false); else setIdx((i) => i + 1); }, Math.max(40, 1000 / speed));
    return () => clearInterval(timer);
  }, [playing, speed, steps.length]);
  const cur = steps[idx];
  const nextOf = (pred: (s: any) => boolean) => { const n = steps.findIndex((s, i) => i > idx && pred(s)); if (n >= 0) setIdx(n); };
  const gapAfter = (i: number) => q.data?.gaps.find((g: any) => g.after_index === i);
  return (
    <Card title={t('adv.replay.title')} sub={q.data ? `${steps.length} steps · content level ${q.data.content_level}` : undefined}>
      <Guard q={q}>
        {!steps.length ? <Empty title={t('adv.replay.title')}>{t('adv.replay.empty')}</Empty> : (
          <div>
            <div className="toolbar" role="group" aria-label="Playback controls">
              <button className="btn sm" data-testid="replay-play" onClick={() => setPlaying((p) => !p)} aria-pressed={playing}>{playing ? 'Pause' : 'Play'}</button>
              <button className="btn sm" onClick={() => nextOf((s) => s.kind === 'tool' || s.kind === 'command')}>Next tool call</button>
              <button className="btn sm" disabled={!q.data.detection_indexes.length} onClick={() => nextOf((s) => s.detection)}>Jump to detection</button>
              <select className="input" aria-label="Speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value) as (typeof SPEEDS)[number])}>{SPEEDS.map((x) => <option key={x} value={x}>{x}x</option>)}</select>
            </div>
            <input type="range" aria-label="Replay position" min={0} max={Math.max(0, steps.length - 1)} value={idx} style={{ width: '100%' }} onChange={(e) => setIdx(Number(e.target.value))} />
            <div aria-hidden="true" style={{ position: 'relative', height: 8 }}>{q.data.detection_indexes.map((d: number) => <span key={d} title="Detection" style={{ position: 'absolute', left: `${(d / Math.max(1, steps.length - 1)) * 100}%`, width: 3, height: 8, background: 'var(--sev-critical, #d33)' }} />)}</div>
            <div className="grid cols-2" style={{ alignItems: 'start', marginTop: 8 }}>
              <div style={{ maxHeight: 260, overflow: 'auto' }} role="list" aria-label="Steps">
                {steps.map((s, i) => (
                  <div key={s.index} role="listitem">
                    <button className={`btn sm ghost${i === idx ? ' active' : ''}`} style={{ display: 'flex', width: '100%', textAlign: 'left', gap: 6 }} aria-current={i === idx} onClick={() => setIdx(i)}>
                      <span className="dim">{new Date(s.ts).toLocaleTimeString()}</span> <span>{s.label.slice(0, 60)}</span>{s.detection && <SevBadge s={s.severity} />}
                    </button>
                    {gapAfter(i) && <div className="dim" style={{ fontSize: 12, padding: '2px 8px' }}>— {gapAfter(i).reason}. {t('adv.replay.gap')}</div>}
                  </div>
                ))}
              </div>
              <div>
                {cur && <><div><strong>{cur.event_type.replace(/_/g, ' ')}</strong> <span className="dim">{fmtDateTime(cur.ts)}</span> <SevBadge s={cur.severity} /></div>
                  <table className="table" style={{ marginTop: 6 }}><tbody>{Object.entries(cur.detail).map(([k, v]) => <tr key={k}><td className="dim">{k.replace(/_/g, ' ')}</td><td className="mono">{String(v).slice(0, 300)}</td></tr>)}</tbody></table>
                  {cur.content_ref && <ContentView sessionId={sessionId} refs={cur.content_ref} />}</>}
              </div>
            </div>
          </div>
        )}
      </Guard>
    </Card>
  );
}

/** File diff for a step, only fetched on request (analyst role, audited, never cached on disk). */
function ContentView({ sessionId, refs }: { sessionId: string; refs: { path: string; before: string | null; after: string | null } }) {
  const [text, setText] = useState<{ before: string | null; after: string | null } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = async () => {
    try {
      const get = async (b: string | null) => (b ? ((await mutate<any>('replay.content', { session_id: sessionId, blob: b }))?.text ?? '(binary)') : null);
      setText({ before: await get(refs.before), after: await get(refs.after) });
    } catch (e) { setErr(ipcMessage(e)); }
  };
  if (err) return <div className="banner warn" role="alert">{err}</div>;
  if (!text) return <button className="btn sm" onClick={() => void load()}>View change to {refs.path} (audited)</button>;
  return <div className="grid cols-2"><pre className="mono" aria-label="Before">{text.before ?? '(did not exist)'}</pre><pre className="mono" aria-label="After">{text.after ?? '(deleted)'}</pre></div>;
}
