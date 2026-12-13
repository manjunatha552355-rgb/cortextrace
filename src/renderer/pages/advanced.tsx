// WS-G screens: canaries (38), usage (41), sandbox (39), updates (46), browser (43), normal behaviour (37),
// plus the session extras: restore wizard (44) and replay player (30).
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { invoke, useQuery, fmtDateTime, fmtAgo, fmtNum, agentName } from '../lib.ts';
import { Card, Empty, Segmented, SevBadge, Stat, Drawer, Switch, Icon, t, StateView, queryGate, useConfirm } from '../ui.tsx';
import { mutate, ipcMessage, AgentChip } from '../ui.tsx';
import { StackedColumns, BarList, type SeriesPoint } from '../charts.tsx';
import type { PageProps } from '../App.tsx';

/** Skeleton while loading, error state with support id and Retry when the first load fails, permission-denied for the admin-only screens. */
function Guard({ q, children }: { q: { data: unknown; error: string | null; refetch: () => unknown }; children: ReactNode }) {
  if (q.error && !q.data && /admin_required|analyst_required|untrusted sender/.test(q.error)) return <StateView state={{ kind: 'permission_denied', required_role: /analyst_required/.test(q.error) ? 'analyst' : 'admin' }}>{null}</StateView>;
  return <>{queryGate(q) ?? children}</>;
}

/** An empty state always offers a next step. */
function NoData({ title, text, onRefresh }: { title: string; text: string; onRefresh: () => unknown }) {
  return <Empty title={title}>{text}<p><button className="btn sm" onClick={() => void onRefresh()}>{t('cta.refresh')}</button></p></Empty>;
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
  const confirm = useConfirm();
  const retire = async () => {
    const reason = await confirm.ask({ title: t('pg.adv.retire_title'), impact: [t('pg.adv.retire_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('pg.adv.retire_label') });
    if (reason != null) void act(() => mutate('canaries.retire', { reason }), t('pg.adv.retired'));
  };
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}{confirm.dialog}
      <Guard q={q}>
        <Card title={t('canaries.title')} sub={t('canaries.zero_perms')}
          right={<>
            <button className="btn primary sm" data-testid="canary-deploy" onClick={() => void act(() => mutate('canaries.deploy', {}), t('pg.adv.canaries_deployed'))}>{q.data?.some((c) => c.status === 'deployed') ? t('canaries.redeploy') : t('canaries.deploy')}</button>
            {q.data?.some((c) => c.status === 'deployed') && <button className="btn sm danger" onClick={() => void retire()}>{t('canaries.remove')}</button>}
          </>} flush>
          {!q.data?.length ? <NoData title={t('canaries.title')} text={t('canaries.empty')} onRefresh={q.refetch} /> : (
            <table className="table"><thead><tr><th>{t('pg.adv.c_kind')}</th><th>{t('pg.adv.c_location')}</th><th>{t('pg.adv.c_deployed')}</th><th>{t('pg.adv.c_status')}</th></tr></thead>
              <tbody>{q.data.map((c) => (
                <tr key={c.canary_id}>
                  <td>{c.kind.replace('_', ' ')}</td><td className="mono">{c.location}</td><td>{fmtDateTime(c.created_at)}</td>
                  <td>{c.triggered_at ? <span className="badge sev sev-CRITICAL"><Icon name="threats" size={12} /> {t('canaries.triggered')} {fmtAgo(c.triggered_at)}</span> : <span className="dim">{c.status === 'deployed' ? t('canaries.never') : c.status}</span>}</td>
                </tr>
              ))}</tbody></table>
          )}
        </Card>
        <Card title={t('pg.adv.alarms')} sub={t('pg.adv.alarms_sub')} flush>
          {!events?.length ? <NoData title={t('pg.adv.no_alarms')} text={t('pg.adv.no_alarms_text')} onRefresh={q.refetch} /> : (
            <table className="table"><thead><tr><th>{t('pg.adv.time')}</th><th>{t('pg.adv.agent')}</th><th>{t('pg.adv.canary')}</th><th>{t('pg.adv.trigger')}</th><th>{t('pg.adv.who')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{events.map((e) => (
                <tr key={e.event_id}>
                  <td>{fmtDateTime(e.timestamp)}</td><td><AgentChip type={e.agent_type} /></td><td className="mono">{e.payload.kind} {String(e.payload.location).slice(-40)}</td>
                  <td>{e.payload.trigger}</td><td><SevBadge s={e.severity} /> {e.payload.actor}</td>
                  <td>{e.session_id && <a href={`#/sessions?id=${encodeURIComponent(e.session_id)}`}>{t('pg.adv.session_chain')}</a>}</td>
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
  const confirm = useConfirm();
  const removeBudget = async (b: any) => {
    const reason = await confirm.ask({ title: t('pg.adv.budget_remove_title', { scope: b.scope_id }), impact: [t('pg.adv.budget_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('pg.adv.budget_remove_label') });
    if (reason != null) void act(() => mutate('budget.remove', { budget_id: b.budget_id, reason }), t('pg.adv.budget_removed'));
  };
  const resume = async (id: string) => {
    const reason = await confirm.ask({ title: t('pg.adv.resume_title', { id }), impact: [t('pg.adv.resume_impact')], reasonRequired: true, destructive: false, confirmLabel: t('usage.resume') });
    if (reason != null) void act(() => mutate('session.resume', { session_id: id, reason }), t('pg.adv.resumed'));
  };
  const [f, setF] = useState({ scope_type: 'agent', scope_id: '', period: 'daily', limit_usd: '10', hard_stop: false });
  const series = useMemo<SeriesPoint[]>(() => (q.data?.daily ?? []).map((d: any) => ({ bucket: d.day, series: group === 'model' ? d.model : d.agent_type, n: d.cost })), [q.data, group]);
  const total = (q.data?.items ?? []).reduce((a: number, r: any) => a + r.cost, 0);
  const estimated = (q.data?.items ?? []).some((r: any) => r.estimated > 0);
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}{confirm.dialog}
      <Guard q={q}>
        {!!q.data?.paused?.length && (
          <Card title={t('usage.paused')}>
            {q.data.paused.map((p: any) => (
              <div key={p.session_id} className="check-row"><span className="mono">{p.session_id}</span> <span className="dim">{p.reason}</span>
                <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => void resume(p.session_id)}>{t('usage.resume')}</button></div>
            ))}
          </Card>
        )}
        <div className="stats">
          <Stat label={t('pg.adv.spend')} value={usd(total)} hint={estimated ? t('usage.estimate') : t('pg.adv.in_range')} />
          <Stat label={t('pg.adv.calls')} value={fmtNum((q.data?.items ?? []).reduce((a: number, r: any) => a + r.calls, 0))} />
          <Stat label={t('pg.adv.tokens')} value={fmtNum((q.data?.items ?? []).reduce((a: number, r: any) => a + r.input_tokens + r.output_tokens, 0))} />
        </div>
        <Card title={t('usage.title')} sub={t('pg.adv.spend_day')} right={<Segmented label={t('pg.adv.group_by')} value={group} options={[{ id: 'agent', label: t('pg.adv.agent') }, { id: 'model', label: t('pg.adv.model') }, { id: 'user', label: t('pg.adv.user') }]} onChange={setGroup} />}>
          {!q.data?.items?.length ? <NoData title={t('usage.title')} text={t('usage.empty')} onRefresh={q.refetch} /> : (
            <>
              <StackedColumns data={series} from={from} to={to} bucketMs={86400_000} color={(s) => `var(--s${(Math.abs([...s].reduce((a, c) => a + c.charCodeAt(0), 0)) % 6) + 1})`} label={(s) => (group === 'agent' ? agentName(s) : s)} />
              <table className="table" style={{ marginTop: 10 }}><thead><tr><th>{t('pg.adv.group_col')}</th><th>{t('pg.adv.calls')}</th><th>{t('pg.adv.input')}</th><th>{t('pg.adv.output')}</th><th>{t('pg.adv.cost')}</th></tr></thead>
                <tbody>{q.data.items.map((r: any) => <tr key={String(r.key)}><td>{group === 'agent' ? agentName(String(r.key)) : String(r.key ?? 'unknown')}</td><td>{fmtNum(r.calls)}</td><td>{fmtNum(r.input_tokens)}</td><td>{fmtNum(r.output_tokens)}</td><td>{usd(r.cost)}{r.estimated ? ' *' : ''}</td></tr>)}</tbody></table>
            </>
          )}
        </Card>
        <div className="grid cols-2" style={{ alignItems: 'start' }}>
          <Card title={t('pg.adv.top_sessions')} flush>
            {!sessions.data?.items?.length ? <NoData title={t('pg.adv.no_sessions')} text={t('usage.empty')} onRefresh={sessions.refetch} /> : <BarList items={sessions.data.items.slice(0, 10).map((r: any) => ({ key: String(r.key), n: Math.round(r.cost * 100) / 100, extra: usd(r.cost) }))} onClick={(k) => { location.hash = `#/sessions?id=${encodeURIComponent(k)}`; }} />}
          </Card>
          <Card title={t('usage.budgets')} flush>
            {!budgets.data?.length ? <NoData title={t('usage.budgets')} text={t('usage.budget_empty')} onRefresh={budgets.refetch} /> : (
              <div style={{ padding: 10 }}>{budgets.data.map((b) => {
                const pct = Math.min(100, (b.spent_usd / b.limit_usd) * 100);
                return (
                  <div key={b.budget_id} style={{ marginBottom: 12 }}>
                    <div style={{ display: 'flex', gap: 8 }}><strong>{b.scope_type} {b.scope_id}</strong><span className="dim">{b.period}{b.hard_stop ? ` · ${t('pg.adv.hard_stop')}` : ''}</span>
                      <button className="btn sm ghost" style={{ marginLeft: 'auto' }} onClick={() => void removeBudget(b)}>{t('pg.adv.remove')}</button></div>
                    <div role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100} aria-label={t('pg.adv.budget_used', { scope: b.scope_id })} style={{ height: 8, background: 'var(--surface-2, #2a2a2a)', borderRadius: 4, overflow: 'hidden' }}>
                      <div style={{ width: `${pct}%`, height: '100%', background: pct >= 100 ? 'var(--sev-critical, #d33)' : pct >= 80 ? 'var(--sev-medium, #d90)' : 'var(--s1)' }} />
                    </div>
                    <div className="dim">{t('pg.adv.budget_of', { spent: usd(b.spent_usd), limit: usd(b.limit_usd), pct: Math.round(pct) })}{pct >= 100 ? ` · ${t('pg.adv.limit_reached')}` : pct >= 80 ? ` · ${t('pg.adv.over_80')}` : ''}</div>
                  </div>
                );
              })}</div>
            )}
            <div className="toolbar" style={{ padding: 10, flexWrap: 'wrap' }}>
              <select className="input" aria-label={t('pg.adv.scope')} value={f.scope_type} onChange={(e) => setF({ ...f, scope_type: e.target.value })}><option value="agent">{t('pg.adv.agent')}</option><option value="user">{t('pg.adv.user')}</option><option value="project">{t('pg.adv.project')}</option><option value="team">{t('pg.adv.team')}</option></select>
              <input className="input" aria-label={t('pg.adv.scope_id')} placeholder={t('pg.adv.scope_id_ph')} value={f.scope_id} onChange={(e) => setF({ ...f, scope_id: e.target.value })} />
              <select className="input" aria-label={t('pg.adv.period')} value={f.period} onChange={(e) => setF({ ...f, period: e.target.value })}><option value="daily">{t('pg.adv.daily')}</option><option value="monthly">{t('pg.adv.monthly')}</option></select>
              <input className="input num" style={{ width: 80 }} aria-label={t('pg.adv.limit_usd')} value={f.limit_usd} onChange={(e) => setF({ ...f, limit_usd: e.target.value })} />
              <Switch checked={f.hard_stop} onChange={(v) => setF({ ...f, hard_stop: v })} label={t('pg.adv.hard_stop')} />
              <button className="btn sm primary" disabled={!f.scope_id.trim() || !(Number(f.limit_usd) > 0)} onClick={() => void act(() => mutate('budget.save', { scope_type: f.scope_type, scope_id: f.scope_id.trim(), period: f.period, limit_usd: Number(f.limit_usd), hard_stop: f.hard_stop }), t('pg.adv.budget_saved'))}>{t('pg.adv.add_budget')}</button>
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
  const confirm = useConfirm();
  return (
    <div className="grid" style={{ gap: 14 }}>
      {banner}{confirm.dialog}
      <Guard q={q}>
        {!q.data?.ok && <div className="banner warn" role="alert"><strong>{t('sandbox.unavailable')}</strong> <span className="dim">{q.data?.detail}</span></div>}
        <Card title={t('sandbox.title')} sub={t('pg.adv.sandbox_sub', { mechanism: q.data?.mechanism ?? '', profile: q.data?.default_profile })}>
          <p className="dim" style={{ marginTop: 0 }}>{t('sandbox.defence')}</p>
          <Segmented label={t('pg.adv.profile')} value={profile} options={[{ id: 'relaxed', label: t('pg.adv.relaxed') }, { id: 'standard', label: t('pg.adv.standard') }, { id: 'strict', label: t('pg.adv.strict') }]} onChange={setProfile} />
          <div className="dim" style={{ margin: '6px 0 10px' }}>{profile === 'relaxed' ? t('pg.adv.relaxed_desc') : profile === 'standard' ? t('pg.adv.standard_desc') : t('pg.adv.strict_desc')}</div>
          <div className="toolbar" style={{ flexWrap: 'wrap' }}>
            <input className="input" style={{ minWidth: 260 }} aria-label={t('pg.adv.project_folder')} placeholder={t('pg.adv.project_folder')} value={project} onChange={(e) => setProject(e.target.value)} />
            <button className="btn sm" onClick={() => void invoke<string | null>('pick.folder').then((p) => p && setProject(p))}>{t('pg.adv.browse')}</button>
            <input className="input" style={{ minWidth: 300, flex: 1 }} aria-label={t('pg.adv.command')} placeholder={t('pg.adv.command_ph')} value={command} onChange={(e) => setCommand(e.target.value)} />
            <button className="btn primary sm" data-testid="sandbox-run" disabled={!q.data?.ok || !project.trim() || !command.trim()} onClick={() => void act(() => invoke('sandbox.run', { profile, project: project.trim(), command: splitCommand(command), reason: t('pg.adv.run_reason') }), t('pg.adv.run_started'))}>{t('sandbox.run')}</button>
          </div>
        </Card>
        <Card title={t('pg.adv.runs')} flush>
          {!q.data?.runs?.length ? <NoData title={t('sandbox.title')} text={t('sandbox.empty')} onRefresh={q.refetch} /> : (
            <table className="table"><thead><tr><th>{t('pg.adv.started')}</th><th>{t('pg.adv.profile')}</th><th>{t('pg.adv.command')}</th><th>{t('pg.adv.c_status')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{q.data.runs.map((r: any) => (
                <tr key={r.run_id}><td>{fmtDateTime(r.started_at)}</td><td><span className="badge"><Icon name="gate" size={12} /> {t('sandbox.badge')} · {r.profile}</span></td><td className="mono">{String(r.command).slice(0, 80)}</td>
                  <td>{r.status}{r.exit_code != null ? ` (${t('pg.adv.exit', { code: r.exit_code })})` : ''}</td>
                  <td style={{ textAlign: 'right' }}>
                    {r.status === 'running' && <button className="btn sm danger" onClick={() => void act(() => invoke('sandbox.stop', { run_id: r.run_id }), t('pg.adv.run_stopped'))}>{t('pg.adv.stop')}</button>}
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
  const confirm = useConfirm();
  const merge = async () => {
    const reason = await confirm.ask({ title: t('pg.adv.merge_title', { count: accept.size }), impact: [t('pg.adv.merge_impact')], typedConfirmation: 'MERGE', reasonRequired: true, destructive: true, confirmLabel: t('pg.adv.merge_label') });
    if (reason == null) return;
    try { const r: any = await mutate('sandbox.merge', { run_id: run.run_id, reason, accept: [...accept] }); if (r) setMsg(t('pg.adv.merged', { applied: r.applied.length, skipped: r.skipped.length })); } catch (e) { setMsg(ipcMessage(e)); }
  };
  return (
    <Drawer title={`${t('sandbox.review')}: ${run.command.slice(0, 40)}`} onClose={onClose}
      actions={<button className="btn primary" disabled={!accept.size} onClick={() => void merge()}>{t('pg.adv.merge_n', { count: accept.size })}</button>}>
      {msg && <div className="banner" role="status">{msg}</div>}{confirm.dialog}
      <Guard q={q}>
        {!q.data?.length ? <NoData title={t('pg.adv.no_changes')} text={t('pg.adv.no_changes_text')} onRefresh={q.refetch} /> : q.data.map((c) => (
          <label key={c.path} className="check-row"><input type="checkbox" checked={accept.has(c.path)} onChange={(e) => setAccept((s) => { const n = new Set(s); if (e.target.checked) n.add(c.path); else n.delete(c.path); return n; })} />
            <span className="badge">{c.change}</span> <span className="mono">{c.path}</span> <span className="dim">{t('pg.adv.bytes', { n: c.size })}</span></label>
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
        {q.data?.air_gapped && <div className="banner" role="status"><Icon name="health" size={14} /> <strong>{t('updates.air_gapped')}</strong> <span className="dim">{t('pg.adv.air_gapped_note')}</span></div>}
        <Card title={t('updates.title')} right={<button className="btn primary sm" data-testid="bundle-import" onClick={() => void act(() => mutate('offline.import', {}), t('pg.adv.bundle_imported'))}>{t('updates.import')}</button>} flush>
          <table className="table"><thead><tr><th>{t('pg.adv.content')}</th><th>{t('pg.adv.version')}</th><th>{t('pg.adv.content_age')}</th><th>{t('pg.adv.imported')}</th></tr></thead>
            <tbody>{q.data?.bundles.map((b: any) => (
              <tr key={b.type}><td>{b.type.replace('_', ' ')}</td><td>{b.version ?? '—'}</td>
                <td>{b.age_days == null ? <span className="dim">{t('pg.adv.never_imported')}</span> : b.stale ? <span className="badge sev sev-MEDIUM"><Icon name="threats" size={12} /> {t('pg.adv.days', { n: b.age_days })} · {t('updates.stale')}</span> : t('pg.adv.days', { n: b.age_days })}</td>
                <td>{b.imported_at ? fmtDateTime(b.imported_at) : '—'}</td></tr>
            ))}</tbody></table>
        </Card>
        <p className="dim">{t('pg.adv.bundles_note')}</p>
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
        <Card title={t('browser.title')} sub={t('pg.adv.browser_sub')}>
          <div className="toolbar">
            <input className="input" aria-label={t('pg.adv.domain')} placeholder={t('pg.adv.domain_ph')} value={site} onChange={(e) => setSite(e.target.value)} />
            <button className="btn sm primary" disabled={!/^[a-z0-9*.-]+$/i.test(site.trim())} onClick={() => void act(() => set([...new Set([...list, site.trim().toLowerCase()])]).then((r) => { setSite(''); return r; }), t('pg.adv.domain_added'))}>{t('pg.adv.add')}</button>
            <Switch checked={!!cfg.data?.config?.browser?.block_automation_on_sensitive} label={t('pg.adv.block_auto')} onChange={(v) => void act(() => mutate('config.update', { patch: { browser: { block_automation_on_sensitive: v } } }), t('pg.adv.saved'))} />
          </div>
          {!list.length ? <NoData title={t('browser.title')} text={t('browser.empty')} onRefresh={cfg.refetch} /> : list.map((d) => (
            <div key={d} className="check-row"><span className="mono">{d}</span><button className="btn sm ghost" style={{ marginLeft: 'auto' }} aria-label={t('pg.adv.remove_domain', { d })} onClick={() => void act(() => set(list.filter((x) => x !== d)), t('pg.adv.domain_removed'))}>{t('pg.adv.remove')}</button></div>
          ))}
        </Card>
        <Card title={t('pg.adv.browser_actions')} flush>
          {!events?.length ? <NoData title={t('pg.adv.no_browser')} text={t('pg.adv.no_browser_text')} onRefresh={cfg.refetch} /> : (
            <table className="table"><thead><tr><th>{t('pg.adv.time')}</th><th>{t('pg.adv.agent')}</th><th>{t('pg.adv.host')}</th><th>{t('pg.adv.action')}</th><th>{t('pg.adv.automation')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{events.map((e) => <tr key={e.event_id}><td>{fmtDateTime(e.timestamp)}</td><td><AgentChip type={e.agent_type} /></td><td className="mono">{e.payload.url_host || '—'}</td><td>{e.payload.action}</td><td>{e.payload.automation}</td><td>{e.payload.sensitive_domain && <span className="badge sev sev-HIGH">{t('pg.adv.sensitive')}</span>}</td></tr>)}</tbody></table>
          )}
        </Card>
      </Guard>
    </div>
  );
}

// ---------- item 37 ----------
const FEATURE_LABEL = {
  binary: 'pg.adv.f_binary', file_area: 'pg.adv.f_file_area', destination: 'pg.adv.f_destination', tool: 'pg.adv.f_tool',
} as const;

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
        <Card title={t('behaviour.title')} sub={t('pg.adv.behaviour_sub')}
          right={scopes.data?.scopes?.length ? <select className="input" aria-label={t('pg.adv.scope')} value={scope} onChange={(e) => setScope(e.target.value)}>{scopes.data.scopes.map((x: any) => <option key={x.scope} value={x.scope}>{x.scope}</option>)}</select> : null}>
          {!scopes.data?.scopes?.length ? <NoData title={t('behaviour.title')} text={t('behaviour.empty')} onRefresh={scopes.refetch} /> : queryGate(s) ?? (
            <>
              <div className="dim">{t('pg.adv.baseline_line', { sessions: s.data.sessions, first: fmtDateTime(s.data.first_seen), state: s.data.warm ? t('pg.adv.alerting') : t('pg.adv.learning') })}</div>
              <div className="grid cols-2" style={{ marginTop: 10, alignItems: 'start' }}>
                {(['binary', 'file_area', 'destination', 'tool'] as const).map((f) => (
                  <div key={f}><div className="section-title">{t(FEATURE_LABEL[f])}</div>
                    {s.data.features[f]?.length ? <BarList items={s.data.features[f].slice(0, 8).map((v: any) => ({ key: v.value, n: v.count }))} /> : <div className="dim">{t('pg.adv.nothing_yet')}</div>}</div>
                ))}
              </div>
            </>
          )}
        </Card>
        <Card title={t('pg.adv.anomalies')} flush>
          {!anomalies.length ? <NoData title={t('pg.adv.no_anomalies')} text={t('pg.adv.no_anomalies_text')} onRefresh={refetch} /> : (
            <table className="table"><thead><tr><th>{t('pg.adv.time')}</th><th>{t('pg.adv.agent')}</th><th>{t('pg.adv.what')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{anomalies.map((d) => (
                <tr key={d.detection_id}><td>{fmtDateTime(d.timestamp)}</td><td><AgentChip type={d.agent_type} /></td><td>{d.reason}<div className="dim">{d.evidence?.[0]}</div></td>
                  <td style={{ textAlign: 'right' }}>{d.evidence?.[0] && <button className="btn sm" onClick={() => void act(() => mutate('anomaly.feedback', { scope: `agent:${d.agent_type}`, feature: String(d.rule_id).replace('anomaly.', ''), value: String(d.evidence[0]).slice(0, 200) }), t('pg.adv.marked_expected'))}>{t('behaviour.expected')}</button>}</td></tr>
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
      {session.sandbox_profile && <div className="banner" role="status"><Icon name="gate" size={14} /> {t('sandbox.badge')}: {t('pg.adv.profile_is', { profile: session.sandbox_profile })}</div>}
      {session.status === 'killed' && ready && <div className="banner warn" role="alert" data-testid="kill-restore-banner">{t('pg.adv.killed')} <button className="btn sm primary" onClick={() => setOpen(true)}>{t('rollback.restore')}</button></div>}
      <Card title={t('rollback.title')} right={<button className="btn sm" data-testid="restore-open" disabled={!ready} onClick={() => setOpen(true)}>{t('rollback.restore')}</button>}>
        {queryGate(snaps) ?? (!ready ? <div className="dim">{t('rollback.none')}</div> : <div className="dim">{snaps.data!.map((s) => t('pg.adv.snap_line', { files: s.files, since: fmtDateTime(s.created_at) })).join(' · ')}. {t('pg.adv.snap_expire', { when: fmtDateTime(snaps.data![0].expires_at) })}</div>)}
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
  const confirm = useConfirm();
  const items: any[] = q.data?.plan ?? [];
  const sel = scope === 'session' ? items : items.filter((i) => picked.has(i.rel_path));
  const run = async () => {
    const reason = await confirm.ask({ title: t('pg.adv.restore_title', { count: sel.length }), impact: [t('pg.adv.restore_impact'), t('rollback.conflict')], typedConfirmation: 'RESTORE', reasonRequired: true, destructive: true, confirmLabel: t('pg.adv.restore_label') });
    if (reason == null) return;
    setBusy(true);
    try {
      const r: any = await mutate('rollback.run', { session_id: sessionId, scope, reason, ...(scope === 'files' ? { files: [...picked] } : {}), confirm: true });
      if (r) setMsg(t('pg.adv.restored', { count: r.files_count }) + (r.conflicts ? ` ${t('pg.adv.restored_conflicts', { count: r.conflicts })}` : ''));
    } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Drawer title={t('rollback.title')} onClose={onClose}
      actions={<button className="btn primary" data-testid="restore-run" disabled={busy || !sel.length} onClick={() => void run()}>{t('pg.adv.restore_n', { count: sel.length })}</button>}>
      {msg && <div className="banner" role="status">{msg}</div>}{confirm.dialog}
      <Segmented label={t('pg.adv.what_restore')} value={scope} options={[{ id: 'session', label: t('pg.adv.whole_session') }, { id: 'files', label: t('pg.adv.selected_files') }]} onChange={setScope} />
      <Guard q={q}>
        {!items.length ? <NoData title={t('pg.adv.nothing_restore')} text={t('pg.adv.nothing_restore_text')} onRefresh={q.refetch} /> : (
          <div style={{ marginTop: 10 }}>
            <div className="dim">{t('pg.adv.preview')}</div>
            {items.map((i) => (
              <label key={i.rel_path} className="check-row">
                {scope === 'files' && <input type="checkbox" checked={picked.has(i.rel_path)} onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(i.rel_path); else n.delete(i.rel_path); return n; })} />}
                <span className="badge">{i.action}</span> <span className="mono">{i.rel_path}</span> <span className="dim">{t('pg.adv.bytes', { n: i.size })}</span>
                {i.conflict && <span className="badge sev sev-MEDIUM" title={t('rollback.conflict')}><Icon name="threats" size={12} /> {t('pg.adv.conflict')}</span>}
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
    <Card title={t('adv.replay.title')} sub={q.data ? t('pg.adv.replay_sub', { steps: steps.length, level: q.data.content_level }) : undefined}>
      <Guard q={q}>
        {!steps.length ? <NoData title={t('adv.replay.title')} text={t('adv.replay.empty')} onRefresh={q.refetch} /> : (
          <div>
            <div className="toolbar" role="group" aria-label={t('pg.adv.playback')}>
              <button className="btn sm" data-testid="replay-play" onClick={() => setPlaying((p) => !p)} aria-pressed={playing}>{playing ? t('pg.adv.pause') : t('pg.adv.play')}</button>
              <button className="btn sm" onClick={() => nextOf((s) => s.kind === 'tool' || s.kind === 'command')}>{t('pg.adv.next_tool')}</button>
              <button className="btn sm" disabled={!q.data.detection_indexes.length} onClick={() => nextOf((s) => s.detection)}>{t('pg.adv.jump_detection')}</button>
              <select className="input" aria-label={t('pg.adv.speed')} value={speed} onChange={(e) => setSpeed(Number(e.target.value) as (typeof SPEEDS)[number])}>{SPEEDS.map((x) => <option key={x} value={x}>{x}x</option>)}</select>
            </div>
            <input type="range" aria-label={t('pg.adv.replay_pos')} min={0} max={Math.max(0, steps.length - 1)} value={idx} style={{ width: '100%' }} onChange={(e) => setIdx(Number(e.target.value))} />
            <div aria-hidden="true" style={{ position: 'relative', height: 8 }}>{q.data.detection_indexes.map((d: number) => <span key={d} title={t('pg.adv.detection')} style={{ position: 'absolute', left: `${(d / Math.max(1, steps.length - 1)) * 100}%`, width: 3, height: 8, background: 'var(--sev-critical, #d33)' }} />)}</div>
            <div className="grid cols-2" style={{ alignItems: 'start', marginTop: 8 }}>
              <div style={{ maxHeight: 260, overflow: 'auto' }} role="list" aria-label={t('pg.adv.steps')}>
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
      const get = async (b: string | null) => (b ? ((await mutate<any>('replay.content', { session_id: sessionId, blob: b }))?.text ?? t('pg.adv.binary')) : null);
      setText({ before: await get(refs.before), after: await get(refs.after) });
    } catch (e) { setErr(ipcMessage(e)); }
  };
  if (err) return <div className="banner warn" role="alert">{err}</div>;
  if (!text) return <button className="btn sm" onClick={() => void load()}>{t('pg.adv.view_change', { path: refs.path })}</button>;
  return <div className="grid cols-2"><pre className="mono" aria-label={t('pg.adv.before')}>{text.before ?? t('pg.adv.did_not_exist')}</pre><pre className="mono" aria-label={t('pg.adv.after')}>{text.after ?? t('pg.adv.deleted')}</pre></div>;
}
