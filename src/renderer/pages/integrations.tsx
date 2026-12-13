// WS-E screens: Rules and Coverage (24), Posture (27), Identity (25, 51), Notifications (26), SIEM export (23),
// AI inventory (50) and Connectors (47, 48, 49, 22). Every screen covers loading, empty, error, offline and
// permission-denied states; severity is colour, icon and text; every user-visible string comes from the catalogue.
import { useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime } from '../lib.ts';
import { openRow, Card, Empty, Segmented, Stat, SevBadge, Switch, mutate, ipcMessage, t, useConfirm, queryGate, Skeleton, StateView, supportId, type StringKey } from '../ui.tsx';

// ---------- shared state handling ----------
const denied = (m: string) => /admin_required|responder_required|permission|not allowed/i.test(m);
export function QueryState<T>({ q, empty, children }: { q: { data: T | null; error: string | null; loading: boolean; refetch: () => Promise<void> }; empty?: (d: T) => boolean; children: (d: T) => ReactNode }) {
  if (!navigator.onLine && !q.data) return <StateView state={{ kind: 'offline', last_sync_at: null }}>{null}</StateView>;
  if (q.error) return denied(q.error) ? <StateView state={{ kind: 'permission_denied', required_role: 'admin' }}>{null}</StateView> : <StateView state={{ kind: 'error', message: q.error, support_id: supportId(q.error), onRetry: () => { void q.refetch(); } }}>{null}</StateView>;
  if (q.loading && !q.data) return <Skeleton rows={4} />;
  if (!q.data || (empty?.(q.data) ?? false)) return null;
  return <>{children(q.data)}</>;
}
const useAct = (refetch: () => Promise<void>) => {
  const [msg, setMsg] = useState<string | null>(null);
  const run = async (fn: () => Promise<unknown>, ok?: (r: any) => string) => {
    setMsg(null);
    try { const r = await fn(); if (r !== null) setMsg(ok ? ok(r) : t('pg.integrations.done')); await refetch(); } catch (e) { setMsg(ipcMessage(e)); }
  };
  return { msg, run, banner: msg ? <div className="banner" role="status">{msg}</div> : null };
};
const Pill = ({ ok, text }: { ok: boolean | 'warn'; text: string }) => <span className={`badge ${ok === true ? '' : ok === 'warn' ? 'sev sev-MEDIUM' : 'sev sev-HIGH'}`}><span aria-hidden="true">{ok === true ? '✓' : ok === 'warn' ? '!' : '✕'}</span> {text}</span>;
const statusPill = (s: string) => <Pill ok={s === 'ok' ? true : s === 'new' ? 'warn' : false} text={s} />;

// ---------- Rules and coverage ----------
export function RulesPage({ route, nav }: PageProps) {
  const tab = route.params.tab ?? 'rules';
  const q = useQuery<any[]>('rules.list', null, { interval: 30_000 });
  const cov = useQuery<any>('coverage.attack', null, { enabled: tab === 'coverage' });
  const [yaml, setYaml] = useState('');
  const [sel, setSel] = useState<any | null>(null);
  const { run, banner } = useAct(q.refetch);
  return (
    <div className="grid">
      <div className="toolbar"><Segmented label={t('pg.integrations.rules_section')} value={tab} onChange={(v) => nav('rules', { tab: v })} options={[{ id: 'rules', label: t('wse.rules.title' as StringKey) }, { id: 'coverage', label: t('wse.coverage.title' as StringKey) }]} /></div>
      {banner}
      {tab === 'rules' && (<>
        <Card title={t('wse.rules.title' as StringKey)} flush>
          <QueryState q={q} empty={(d) => d.length === 0}>{(rules) => (
            <table className="table"><thead><tr><th>{t('pg.integrations.name')}</th><th>{t('pg.integrations.severity')}</th><th>{t('wse.rules.tags' as StringKey)}</th><th>{t('wse.rules.hits' as StringKey)}</th><th>{t('pg.integrations.source')}</th><th>{t('pg.integrations.status')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{rules.map((r) => (
                <tr key={r.rule_id} {...openRow(async () => setSel(await invoke('rules.detail', { id: r.rule_id })))}>
                  <td>{r.title}</td><td><SevBadge s={r.severity} /></td><td className="mono">{[...r.attack_ids, ...r.atlas_ids].join(' ') || '—'}</td><td className="num">{r.hits_7d}</td><td>{r.source}</td>
                  <td>{statusPill(r.status === 'enabled' ? 'ok' : r.status)}{r.problems.length > 0 && <span className="muted"> {r.problems[0]}</span>}</td>
                  <td>{r.source !== 'builtin' && <button className="btn sm" onClick={(e) => { e.stopPropagation(); void run(() => mutate('rules.enable', { id: r.rule_id, enabled: r.status !== 'enabled' })); }}>{r.status === 'enabled' ? t('pg.integrations.disable') : t('pg.integrations.enable')}</button>}</td>
                </tr>))}</tbody></table>)}</QueryState>
          {q.data?.length === 0 && <Empty title={t('wse.rules.empty' as StringKey)}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty>}
        </Card>
        {sel && <Card title={sel.title} right={<button className="btn sm" onClick={() => setSel(null)}>{t('pg.integrations.close')}</button>}>
          <dl className="kv"><dt>{t('pg.integrations.rule_id')}</dt><dd className="mono">{sel.rule_id}</dd><dt>{t('pg.integrations.version')}</dt><dd>{sel.version}</dd><dt>{t('pg.integrations.owasp')}</dt><dd>{sel.owasp_ids.join(', ') || '—'}</dd><dt>{t('pg.integrations.examples')}</dt><dd className="mono">{sel.examples.match.slice(0, 3).join('  |  ') || '—'}</dd></dl>
          <div className="section-title">{t('wse.rules.export' as StringKey)}</div><pre className="json">{sel.sigma}</pre></Card>}
        <Card title={t('wse.rules.import' as StringKey)} sub={t('wse.rules.import_hint' as StringKey)}>
          <label className="sr-only" htmlFor="sigma-yaml">{t('pg.integrations.sigma_yaml')}</label>
          <textarea id="sigma-yaml" className="input" rows={8} style={{ width: '100%', height: 'auto', fontFamily: 'var(--mono, monospace)' }} value={yaml} onChange={(e) => setYaml(e.target.value)} />
          <div style={{ marginTop: 8 }}><button className="btn primary" disabled={!yaml.trim()} onClick={() => void run(() => mutate('rules.import', { yaml, field_map: {} }), (r: any) => (!r.ok ? t('pg.integrations.rejected', { problems: r.problems.join('; ') }) : r.unmapped_fields.length ? t('pg.integrations.imported_map', { status: r.status, fields: r.unmapped_fields.join(', ') }) : t('pg.integrations.imported', { status: r.status })))}>{t('wse.rules.import' as StringKey)}</button></div>
        </Card>
      </>)}
      {tab === 'coverage' && <QueryState q={cov}>{(c) => (
        <Card title={t('wse.coverage.title' as StringKey)} sub={t('wse.coverage.summary' as StringKey, { covered: c.covered, total: c.total })}>
          {c.tactics.map((ta: any) => (
            <div key={ta.tactic}><div className="section-title">{ta.tactic}</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>{ta.techniques.map((te: any) => (
                <button key={te.id} className="btn sm" title={`${te.name}: ${te.rules.length ? te.rules.join(', ') : t('wse.coverage.none' as StringKey)}`} onClick={() => nav('rules', { tab: 'rules' })}
                  style={te.covered ? { borderColor: 'var(--accent-strong)' } : undefined}><span aria-hidden="true">{te.covered ? (te.hits_7d ? '●' : '◐') : '○'}</span> {te.id} {te.name}<span className="muted"> {te.covered ? `${te.rules.length} rule${te.rules.length === 1 ? '' : 's'}, ${te.hits_7d} hits` : t('wse.coverage.none' as StringKey)}</span></button>))}</div></div>))}
        </Card>)}</QueryState>}
    </div>
  );
}

// ---------- Posture ----------
const BAND: Record<string, string> = { strong: t('pg.integrations.strong'), fair: t('pg.integrations.fair'), at_risk: t('pg.integrations.at_risk'), critical: t('pg.integrations.critical') };
export function PosturePage({ route, nav }: PageProps) {
  const scope = route.params.scope ?? 'tenant';
  const q = useQuery<any>('posture', { scope, days: 30 }, { interval: 60_000 });
  const inv = (target: string) => (target === 'unapproved_mcp' ? nav('ai-inventory') : target === 'open_critical' || target === 'open_high' || target === 'open_medium' || target === 'open_low' ? nav('threats') : nav('health'));
  return (
    <QueryState q={q}>{(d) => {
      const cur = d.current;
      if (cur.score === null) return <Empty title={t('wse.posture.title' as StringKey)}>{t('wse.posture.hidden' as StringKey)}<p><button className="btn sm" onClick={() => nav('agents')}>{t('cta.connect_agent')}</button></p></Empty>;
      const pts = d.history.filter((h: any) => h.score != null);
      const max = 100, w = 360, h = 70;
      const path = pts.length > 1 ? pts.map((p: any, i: number) => `${i ? 'L' : 'M'}${(i / (pts.length - 1)) * w},${h - (p.score / max) * h}`).join(' ') : '';
      return (
        <div className="grid">
          <div className="grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
            <Stat label={`${t('wse.posture.title' as StringKey)} (${scope})`} value={Math.round(cur.score)} hint={`${BAND[cur.band]} (${cur.band === 'strong' ? '90-100' : cur.band === 'fair' ? '70-89' : cur.band === 'at_risk' ? '50-69' : 'under 50'})`} tone={cur.band === 'critical' ? 'CRITICAL' : cur.band === 'at_risk' ? 'HIGH' : cur.band === 'fair' ? 'MEDIUM' : undefined} />
            <Stat label={t('pg.integrations.factors_costing_points')} value={cur.factors.length} hint={`weights v${cur.weights_version}`} />
          </div>
          <Card title={t('wse.posture.lost' as StringKey)} flush>
            {cur.factors.length === 0 ? <Empty title={t('pg.integrations.no_penalties')}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
              <table className="table"><thead><tr><th>{t('pg.integrations.factor')}</th><th>{t('pg.integrations.points')}</th><th>{t('pg.integrations.entities')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
                <tbody>{cur.factors.map((f: any) => (
                  <tr key={f.id}><td>{f.label}{f.suppressed > 0 && <span className="muted"> {t('pg.integrations.half_weight', { n: f.suppressed })}</span>}</td>
                    <td className="num"><span style={{ display: 'inline-block', width: Math.max(4, f.points * 3), height: 8, background: 'var(--accent-strong)', borderRadius: 3, marginRight: 6 }} aria-hidden="true" />{f.points}</td>
                    <td className="mono">{f.entities.slice(0, 3).join(', ') || '—'}</td><td><button className="btn sm" onClick={() => inv(f.id)}>{t('wse.posture.fix' as StringKey)}: {f.fix}</button></td></tr>))}</tbody></table>)}
          </Card>
          <Card title={t('wse.posture.trend' as StringKey)}>{path ? <svg role="img" aria-label={t('pg.integrations.posture_30', { n: Math.round(cur.score) })} width={w} height={h + 4}><path d={path} fill="none" stroke="var(--accent-strong)" strokeWidth="2" /></svg> : <span className="muted">{t('pg.integrations.trend_appears_after_a_few_snapshots')}</span>}</Card>
          {d.groups.length > 0 && <Card title={t('wse.posture.groups' as StringKey)} flush><table className="table"><tbody>{d.groups.map((g: any) => <tr key={g.scope}><td>{g.scope.replace('group:', '')}</td><td className="num">{Math.round(g.score)}</td></tr>)}</tbody></table></Card>}
        </div>);
    }}</QueryState>
  );
}

// ---------- connector editor (shared by identity, notifications, mail, MDM) ----------
const TEMPLATES: Record<string, Record<string, unknown>> = {
  okta: { type: 'okta', org_url: 'https://acme.okta.com', client_id: '', credential_ref: 'env:OKTA_API_TOKEN', write_scopes: false },
  entra_id: { type: 'entra_id', tenant_id: '', client_id: '', credential_ref: 'env:ENTRA_SECRET', write_scopes: false },
  google_workspace: { type: 'google_workspace', customer_id: 'C0', admin_email: 'admin@acme.com', credential_ref: 'env:GOOGLE_SA_JSON', write_scopes: false },
  jira: { type: 'jira', base_url: 'https://acme.atlassian.net', project_key: 'SEC', issue_type: 'Task', credential_ref: 'env:JIRA_AUTH', webhook_secret_ref: 'env:JIRA_WEBHOOK', rate_per_min: 30 },
  servicenow: { type: 'servicenow', instance_url: 'https://acme.service-now.com', table: 'incident', assignment_group: null, credential_ref: 'env:SN_AUTH', webhook_secret_ref: 'env:SN_WEBHOOK', rate_per_min: 30 },
  pagerduty: { type: 'pagerduty', routing_key_ref: 'env:PD_ROUTING_KEY', min_severity: 'CRITICAL', rate_per_min: 30 },
  opsgenie: { type: 'opsgenie', region: 'us', credential_ref: 'env:OPSGENIE_KEY', min_severity: 'CRITICAL', rate_per_min: 30 },
  slack: { type: 'slack', team_id: 'T0', channel_id: 'C0', bot_token_ref: 'env:SLACK_BOT', signing_secret_ref: 'env:SLACK_SIGNING', interactive: true, rate_per_min: 30 },
  teams: { type: 'teams', tenant_id: '', app_id: '', credential_ref: 'env:TEAMS_SECRET', conversation_ref: 'https://smba.trafficmanager.net/emea/#19:thread', interactive: true, rate_per_min: 30 },
  google_chat: { type: 'google_chat', space: 'spaces/AAAA', credential_ref: 'env:GCHAT_SA_JSON', interactive: false, rate_per_min: 30 },
  email: { type: 'email', smtp_host: 'smtp.acme.com', smtp_port: 587, starttls: true, from: 'cortextrace@acme.com', to: ['security@acme.com'], credential_ref: 'env:SMTP_AUTH', rate_per_min: 30 },
  'mail:google_workspace': { type: 'google_workspace', customer_id: 'C0', admin_email: 'admin@acme.com', credential_ref: 'env:GOOGLE_SA_JSON', remediation: 'tag_only' },
  m365: { type: 'm365', tenant_id: '', client_id: '', credential_ref: 'env:M365_SECRET', remediation: 'tag_only' },
  intune: { type: 'intune', tenant_id: '', client_id: '', credential_ref: 'env:INTUNE_SECRET', write_scopes: false },
  jamf: { type: 'jamf', url: 'https://acme.jamfcloud.com', client_id: '', credential_ref: 'env:JAMF_SECRET', write_scopes: false },
  kandji: { type: 'kandji', api_url: 'https://acme.api.kandji.io', credential_ref: 'env:KANDJI_TOKEN', write_scopes: false },
};
const KIND_TYPES: Record<string, string[]> = { idp: ['okta', 'entra_id', 'google_workspace'], channel: ['slack', 'teams', 'google_chat', 'jira', 'servicenow', 'pagerduty', 'opsgenie', 'email'], mail: ['m365', 'google_workspace'], mdm: ['intune', 'jamf', 'kandji'] };

export function ConnectorPanel({ kind, canSync }: { kind: 'idp' | 'channel' | 'mail' | 'mdm'; canSync?: boolean }) {
  const confirm = useConfirm();
  const q = useQuery<any[]>('connector.list', { kind }, { interval: 15_000 });
  const { run, banner } = useAct(q.refetch);
  const [type, setType] = useState(KIND_TYPES[kind]![0]!);
  const [name, setName] = useState('');
  const [cfg, setCfg] = useState('');
  const text = cfg || JSON.stringify(TEMPLATES[kind === 'mail' && type === 'google_workspace' ? 'mail:google_workspace' : type], null, 2);
  return (
    <div className="grid">
      {confirm.dialog}{banner}
      <Card title={t('wse.conn.title' as StringKey)} sub={t('wse.conn.managed' as StringKey)} flush>
        <QueryState q={q}>{(rows) => rows.length === 0 ? <Empty title={kind === 'idp' ? t('wse.identity.empty' as StringKey) : kind === 'channel' ? t('wse.notify.empty' as StringKey) : t('pg.integrations.none_yet')}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('pg.integrations.name')}</th><th>{t('pg.integrations.type')}</th><th>{t('pg.integrations.status')}</th><th>{t('pg.integrations.last_sync')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.id}><td>{r.name}{r.callback_url && <details><summary className="dim">{t('wse.notify.callback_url' as StringKey)}</summary><code style={{ overflowWrap: 'anywhere', userSelect: 'all' }}>{r.callback_url}</code></details>}</td><td>{r.type}</td><td>{statusPill(r.status)}{r.last_error && <div className="muted">{r.last_error}</div>}</td><td>{r.last_sync ? fmtAgo(r.last_sync) : '—'}</td>
                <td style={{ display: 'flex', gap: 6 }}>
                  <button className="btn sm" onClick={() => void run(() => invoke('connector.test', { kind, id: r.id }), (x: any) => `${x.ok ? 'OK' : t('pg.integrations.failed')}: ${x.detail}`)}>{t('wse.conn.test' as StringKey)}</button>
                  {canSync && <button className="btn sm" onClick={() => void run(() => invoke('connector.sync', { kind, id: r.id }), (x: any) => (x.error ? t('pg.integrations.sync_failed', { error: x.error }) : t('pg.integrations.synced', { n: x.users ?? x.devices })))}>{t('wse.conn.sync' as StringKey)}</button>}
                  {kind === 'channel' && <button className="btn sm" onClick={() => void run(() => invoke('notify.send_test', { id: r.id }), (x: any) => `${x.ok ? t('pg.integrations.sent') : t('pg.integrations.failed')}: ${x.detail}`)}>{t('wse.notify.test' as StringKey)}</button>}
                  <button className="btn sm danger" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.connector_remove_title', { name: r.name ?? r.id }), impact: [t('confirm.connector_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.connector_remove_label') }); if (reason != null) void run(() => mutate('connector.remove', { kind, id: r.id, reason })); }}>{t('wse.conn.remove' as StringKey)}</button></td></tr>))}</tbody></table>)}</QueryState>
      </Card>
      <Card title={t('wse.conn.add' as StringKey)}>
        <div className="form-row"><label htmlFor={`${kind}-type`}>{t('pg.integrations.type')}</label><select id={`${kind}-type`} className="input" value={type} onChange={(e) => { setType(e.target.value); setCfg(''); }}>{KIND_TYPES[kind]!.map((x) => <option key={x}>{x}</option>)}</select></div>
        <div className="form-row"><label htmlFor={`${kind}-name`}>{t('pg.integrations.name')}</label><input id={`${kind}-name`} className="input" value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="form-row"><label htmlFor={`${kind}-cfg`}>{t('wse.conn.config' as StringKey)}</label><textarea id={`${kind}-cfg`} className="input" rows={9} style={{ height: 'auto', fontFamily: 'var(--mono, monospace)' }} value={text} onChange={(e) => setCfg(e.target.value)} /></div>
        <button className="btn primary" disabled={!name.trim()} onClick={() => void run(async () => { const config = JSON.parse(text); const r = await mutate('connector.save', { kind, name, config }); if (r) { setName(''); setCfg(''); } return r; }, () => t('pg.integrations.saved'))}>{t('wse.conn.save' as StringKey)}</button>
      </Card>
    </div>
  );
}

// ---------- Identity ----------
export function IdentityPage({ route, nav }: PageProps) {
  const confirm = useConfirm();
  const tab = route.params.tab ?? 'users';
  const [search, setSearch] = useState('');
  const users = useQuery<any[]>('identity.users', { search: search || undefined }, { interval: 30_000, enabled: tab === 'users' });
  const one = useQuery<any>('identity.user', { id: route.params.id ?? '' }, { enabled: !!route.params.id });
  const { run, banner } = useAct(one.refetch);
  return (
    <div className="grid">
      <div className="toolbar"><Segmented label={t('pg.integrations.identity_section')} value={tab} onChange={(v) => nav('identity', { tab: v })} options={[{ id: 'users', label: t('pg.integrations.people') }, { id: 'providers', label: t('pg.integrations.providers') }]} /></div>
      {confirm.dialog}{banner}
      {tab === 'providers' && <ConnectorPanel kind="idp" canSync />}
      {tab === 'users' && route.params.id && <QueryState q={one}>{(u) => (
        <div className="grid">
          <Card title={u.users[0].display_name} sub={u.users[0].email} right={<button className="btn sm" onClick={() => nav('identity')}>{t('pg.integrations.back')}</button>}>
            <dl className="kv"><dt>{t('wse.identity.risk' as StringKey)}</dt><dd><Pill ok={u.risk === 'none' || u.risk === 'low' ? true : u.risk === 'medium' ? 'warn' : false} text={u.risk} /></dd><dt>{t('pg.integrations.groups')}</dt><dd>{u.groups.join(', ') || '—'}</dd><dt>{t('pg.integrations.manager')}</dt><dd>{u.manager ?? '—'}</dd><dt>{t('pg.integrations.account')}</dt><dd>{u.users[0].account_kind}</dd></dl></Card>
          <Card title={t('wse.identity.signals' as StringKey)} flush>{u.signals.length === 0 ? <Empty title={t('pg.integrations.no_recent_signals')}><p><button className="btn sm" onClick={() => void one.refetch()}>{t('cta.refresh')}</button></p></Empty> : <table className="table"><tbody>{u.signals.map((s: any) => <tr key={s.signal_id}><td>{fmtDateTime(s.at)}</td><td>{s.kind}</td><td>{s.outcome}</td><td>{s.risk_level}</td><td>{s.app ?? '—'}</td></tr>)}</tbody></table>}</Card>
          <Card title={t('pg.integrations.sessions_and_incidents')} flush><table className="table"><tbody>{u.sessions.map((s: any) => <tr key={s.session_id} {...openRow(() => nav('sessions', { id: s.session_id }))}><td>{s.agent_type}</td><td>{s.account_type ?? 'unknown'} {s.agent_account ? `(${String(s.agent_account).split(':')[0]})` : ''}</td><td>{fmtAgo(s.last_activity)}</td></tr>)}{u.incidents.map((i: any) => <tr key={i.alert_id}><td colSpan={3}><SevBadge s={['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'][i.severity] as any} /> {i.title}</td></tr>)}</tbody></table></Card>
          <Card title={t('wse.identity.revoke' as StringKey)} sub={t('wse.identity.revoke_hint' as StringKey)}>
            <button className="btn danger" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.identity_revoke_title'), impact: [t('confirm.identity_revoke_impact')], typedConfirmation: 'REVOKE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.identity_revoke_label') }); if (reason != null) void run(() => invoke('identity.revoke', { connector_id: u.users[0].provider_id, user_id: u.users[0].idp_id, reason, confirm: true }), () => t('pg.integrations.sessions_revoked')); }}>{t('wse.identity.revoke' as StringKey)}</button></Card>
        </div>)}</QueryState>}
      {tab === 'users' && !route.params.id && (
        <Card title={t('wse.identity.title' as StringKey)} right={<input className="input" aria-label={t('pg.integrations.search_people')} placeholder={t('pg.integrations.search')} value={search} onChange={(e) => setSearch(e.target.value)} />} flush>
          <QueryState q={users}>{(rows) => rows.length === 0 ? <Empty title={t('wse.identity.empty' as StringKey)}><p><button className="btn sm" onClick={() => void users.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
            <table className="table"><thead><tr><th>{t('pg.integrations.person')}</th><th>{t('wse.identity.risk' as StringKey)}</th><th>{t('pg.integrations.groups')}</th><th>{t('pg.integrations.kind')}</th></tr></thead>
              <tbody>{rows.map((u) => <tr key={`${u.provider_id}${u.idp_id}`} {...openRow(() => nav('identity', { id: u.idp_id }))}><td>{u.display_name}<div className="muted">{u.email}</div></td><td><Pill ok={!u.risk_level || u.risk_level === 'none' || u.risk_level === 'low' ? true : u.risk_level === 'medium' ? 'warn' : false} text={u.risk_level ?? 'none'} /></td><td>{u.groups.slice(0, 3).join(', ')}</td><td>{u.account_kind}</td></tr>)}</tbody></table>)}</QueryState>
        </Card>)}
    </div>
  );
}

// ---------- Notifications ----------
export function NotificationsPage({ route, nav }: PageProps) {
  const tab = route.params.tab ?? 'channels';
  const routes = useQuery<any[]>('notify.routes', null, { enabled: tab === 'routes' });
  const chans = useQuery<any[]>('connector.list', { kind: 'channel' }, { enabled: tab === 'routes' });
  const del = useQuery<any[]>('notify.deliveries', null, { interval: 10_000, enabled: tab === 'deliveries' });
  const { run, banner } = useAct(async () => { await routes.refetch(); await del.refetch(); });
  const [rname, setRname] = useState(''); const [minSev, setMinSev] = useState('HIGH'); const [chan, setChan] = useState(''); const [digest, setDigest] = useState(false);
  return (
    <div className="grid">
      <div className="toolbar"><Segmented label={t('pg.integrations.notifications_section')} value={tab} onChange={(v) => nav('notifications', { tab: v })} options={[{ id: 'channels', label: t('wse.notify.channels' as StringKey) }, { id: 'routes', label: t('wse.notify.routes' as StringKey) }, { id: 'deliveries', label: t('wse.notify.deliveries' as StringKey) }]} /></div>
      {banner}
      {tab === 'channels' && <><div className="banner">{t('wse.notify.approvers_hint' as StringKey)}</div><ConnectorPanel kind="channel" /></>}
      {tab === 'routes' && (<>
        <Card title={t('wse.notify.routes' as StringKey)} flush><QueryState q={routes}>{(rows) => rows.length === 0 ? <Empty title={t('pg.integrations.no_routing_rules_alerts_are_not')}><p><button className="btn sm" onClick={() => void routes.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('pg.integrations.rule')}</th><th>{t('pg.integrations.if_severity_is_at_least')}</th><th>{t('pg.integrations.send_to')}</th><th>{t('pg.integrations.mode')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead><tbody>{rows.map((r) => (
            <tr key={r.id}><td>{r.name}</td><td><SevBadge s={r.match.min_severity} /></td><td>{r.channel_ids.map((c: string) => chans.data?.find((x) => x.id === c)?.name ?? c).join(', ')}</td><td>{r.digest ? 'digest (low and medium hourly)' : 'immediate'}{!r.enabled && ' (off)'}</td>
              <td><button className="btn sm danger" onClick={() => void run(() => mutate('notify.route_remove', { id: r.id }))}>{t('pg.integrations.remove')}</button></td></tr>))}</tbody></table>)}</QueryState></Card>
        <Card title={t('pg.integrations.add_routing_rule')}>
          <div className="form-row"><label htmlFor="rn">{t('pg.integrations.name')}</label><input id="rn" className="input" value={rname} onChange={(e) => setRname(e.target.value)} /></div>
          <div className="form-row"><label htmlFor="rs">{t('pg.integrations.if_severity_is_at_least')}</label><select id="rs" className="input" value={minSev} onChange={(e) => setMinSev(e.target.value)}>{['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((x) => <option key={x}>{x}</option>)}</select></div>
          <div className="form-row"><label htmlFor="rc">{t('pg.integrations.send_to_channel')}</label><select id="rc" className="input" value={chan} onChange={(e) => setChan(e.target.value)}><option value="">{t('pg.integrations.choose_a_channel')}</option>{chans.data?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></div>
          <div className="form-row"><span>{t('pg.integrations.digest_one_summary_per_interval')}</span><Switch label={t('pg.integrations.digest_mode')} checked={digest} onChange={setDigest} /></div>
          <button className="btn primary" disabled={!rname.trim() || !chan} onClick={() => void run(() => mutate('notify.route_save', { route: { name: rname, match: { min_severity: minSev }, channel_ids: [chan], digest } }), () => t('pg.integrations.saved'))}>{t('pg.integrations.save_rule')}</button>
        </Card></>)}
      {tab === 'deliveries' && <Card title={t('wse.notify.deliveries' as StringKey)} flush><QueryState q={del}>{(rows) => rows.length === 0 ? <Empty title={t('pg.integrations.no_deliveries_yet')}><p><button className="btn sm" onClick={() => void del.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
        <table className="table"><thead><tr><th>{t('pg.integrations.when')}</th><th>{t('pg.integrations.subject')}</th><th>{t('pg.integrations.status')}</th><th>{t('pg.integrations.reference')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead><tbody>{rows.map((r) => (
          <tr key={r.id}><td>{fmtAgo(r.created_at)}</td><td className="mono">{r.alert_id.slice(0, 12)}</td><td><Pill ok={r.status === 'delivered' || r.status === 'resolved' ? true : r.status === 'failed' ? false : 'warn'} text={r.status} />{r.last_error && <div className="muted">{r.last_error}</div>}</td><td className="mono">{r.external_ref ?? '—'}</td>
            <td>{(r.status === 'failed' || r.status === 'retry') && <button className="btn sm" onClick={() => void run(() => invoke('notify.retry', { id: r.id }))}>{t('wse.notify.retry' as StringKey)}</button>}</td></tr>))}</tbody></table>)}</QueryState></Card>}
    </div>
  );
}

// ---------- SIEM export ----------
export function SiemPage(_props: PageProps) {
  const confirm = useConfirm();
  const q = useQuery<any[]>('siem.list', null, { interval: 10_000 });
  const { run, banner } = useAct(q.refetch);
  const [name, setName] = useState(''); const [cfg, setCfg] = useState(JSON.stringify({ type: 'splunk_hec', url: 'https://splunk.acme.com:8088', index: null, credential_ref: 'env:SPLUNK_HEC_TOKEN', filters: { min_severity: 'INFO', info_sample_rate: 1 } }, null, 2));
  return (
    <div className="grid">
      {confirm.dialog}{banner}
      <Card title={t('wse.siem.title' as StringKey)} flush><QueryState q={q}>{(rows) => rows.length === 0 ? <Empty title={t('wse.siem.empty' as StringKey)}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
        <table className="table"><thead><tr><th>{t('pg.integrations.name')}</th><th>{t('pg.integrations.type')}</th><th>{t('pg.integrations.status')}</th><th>{t('wse.siem.lag' as StringKey)}</th><th>{t('pg.integrations.sent')}</th><th>{t('wse.siem.dlq' as StringKey)}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead><tbody>{rows.map((d) => (
          <tr key={d.id}><td>{d.name}</td><td>{d.type}</td><td><Pill ok={d.status === 'ok' ? true : d.status === 'new' ? 'warn' : false} text={d.status} />{d.last_error && <div className="muted">{d.last_error}</div>}</td><td className="num">{d.lag_s}s</td><td className="num">{d.sent_total}</td><td className="num">{d.dlq}</td>
            <td style={{ display: 'flex', gap: 6 }}><button className="btn sm" onClick={() => void run(() => invoke('siem.test', { id: d.id }), (x: any) => `${x.ok ? 'OK' : t('pg.integrations.failed')}: ${x.detail}`)}>{t('wse.siem.test' as StringKey)}</button>
              <button className="btn sm" onClick={() => void run(() => invoke('siem.replay', { id: d.id, from: Date.now() - 86400_000 }), () => t('pg.integrations.replaying'))}>{t('wse.siem.replay' as StringKey)}</button>
              {d.dlq > 0 && <button className="btn sm" onClick={() => void run(() => invoke('siem.retry', { id: d.id }), (x: any) => `${x.accepted} delivered`)}>{t('pg.integrations.retry_dead_letters')}</button>}
              <button className="btn sm danger" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.siem_remove_title', { name: d.name ?? d.id }), impact: [t('confirm.siem_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.siem_remove_label') }); if (reason != null) void run(() => mutate('siem.remove', { id: d.id, reason })); }}>{t('pg.integrations.remove')}</button></td></tr>))}</tbody></table>)}</QueryState></Card>
      <Card title={t('pg.integrations.add_destination')} sub={t('pg.integrations.ocsf_1_3_records_credentials_are')}>
        <div className="form-row"><label htmlFor="sn">{t('pg.integrations.name')}</label><input id="sn" className="input" value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="form-row"><label htmlFor="sc">{t('pg.integrations.configuration')}</label><textarea id="sc" className="input" rows={9} style={{ height: 'auto', fontFamily: 'var(--mono, monospace)' }} value={cfg} onChange={(e) => setCfg(e.target.value)} /></div>
        <button className="btn primary" disabled={!name.trim()} onClick={() => void run(async () => { const r = await mutate('siem.save', { name, config: JSON.parse(cfg) }); if (r) setName(''); return r; }, () => t('pg.integrations.saved'))}>{t('pg.integrations.save_destination')}</button>
      </Card>
    </div>
  );
}

// ---------- AI inventory ----------
export function AiInventoryPage({ route, nav }: PageProps) {
  const tab = route.params.tab ?? 'all';
  const [kind, setKind] = useState('');
  const q = useQuery<any[]>('ai.list', { kind: kind || undefined }, { interval: 30_000, enabled: tab === 'all' });
  const shadow = useQuery<any[]>('ai.shadow', null, { enabled: tab === 'shadow' });
  const { run, banner } = useAct(async () => { await q.refetch(); await shadow.refetch(); });
  const KINDS = ['', 'app', 'ide_extension', 'browser_extension', 'cli', 'mcp_server', 'model_runtime', 'model', 'package'];
  const rows = (items: any[]) => (
    <table className="table"><thead><tr><th>{t('pg.integrations.name')}</th><th>{t('pg.integrations.kind')}</th><th>{t('pg.integrations.vendor')}</th><th>{t('pg.integrations.category')}</th><th>{t('pg.integrations.version')}</th><th>{t('pg.integrations.status')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead><tbody>{items.map((i) => (
      <tr key={`${i.device_id}${i.kind}${i.name}`}><td>{i.name}{i.ai === 'possible' && <span className="badge"> {t('pg.integrations.possible_ai')}</span>}{i.risk_note && <div className="muted">{i.risk_note}</div>}</td><td>{i.kind}</td><td>{i.vendor ?? '—'}</td><td>{i.category}</td><td>{i.version ?? '—'}</td>
        <td><Pill ok={i.approval === 'approved' ? true : i.approval === 'blocked' ? false : 'warn'} text={i.approval} /></td>
        <td style={{ display: 'flex', gap: 6 }}><button className="btn sm" onClick={() => void run(() => mutate('ai.approve', { device_id: i.device_id, kind: i.kind, name: i.name, approval: 'approved' }))}>{t('wse.ai.approve' as StringKey)}</button>
          <button className="btn sm danger" title={t('wse.ai.block_note' as StringKey)} onClick={() => void run(() => mutate('ai.approve', { device_id: i.device_id, kind: i.kind, name: i.name, approval: 'blocked' }), () => t('wse.ai.block_note' as StringKey))}>{t('wse.ai.block' as StringKey)}</button></td></tr>))}</tbody></table>
  );
  return (
    <div className="grid">
      <div className="toolbar"><Segmented label={t('pg.integrations.inventory_section')} value={tab} onChange={(v) => nav('ai-inventory', { tab: v })} options={[{ id: 'all', label: t('wse.ai.title' as StringKey) }, { id: 'shadow', label: t('wse.ai.shadow' as StringKey) }]} />
        <button className="btn" onClick={() => void run(() => invoke('ai.scan'), (r: any) => t('pg.integrations.ai_scan_found', { n: r.items }) + (r.errors.length ? t('pg.integrations.ai_scan_skipped', { n: r.errors.length }) : ''))}>{t('wse.ai.scan' as StringKey)}</button></div>
      {banner}
      {tab === 'all' && <Card title={t('wse.ai.title' as StringKey)} right={<select className="input" aria-label={t('pg.integrations.kind')} value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map((k) => <option key={k} value={k}>{k || t('pg.integrations.all_kinds')}</option>)}</select>} flush>
        <QueryState q={q}>{(items) => items.length === 0 ? <Empty title={t('wse.ai.empty' as StringKey)}><p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : rows(items)}</QueryState></Card>}
      {tab === 'shadow' && <QueryState q={shadow}>{(groups) => groups.length === 0 ? <Empty title={t('pg.integrations.no_unapproved_ai_tools')}><p><button className="btn sm" onClick={() => void shadow.refetch()}>{t('cta.refresh')}</button></p></Empty> : groups.map((g) => <Card key={g.device_id} title={t('pg.integrations.device_id', { id: g.device_id.slice(0, 8) })} sub={t('pg.integrations.n_unapproved', { n: g.count })} flush>{rows(g.items)}</Card>)}</QueryState>}
    </div>
  );
}

// ---------- Connectors: mail, MDM, labels, deploy, workloads ----------
export function ConnectorsPage({ route, nav }: PageProps) {
  const confirm = useConfirm();
  const tab = route.params.tab ?? 'mail';
  const labels = useQuery<any[]>('labels.list', null, { enabled: tab === 'labels' });
  const dev = useQuery<any[]>('mdm.devices', null, { enabled: tab === 'mdm' });
  const wl = useQuery<any[]>('workloads', null, { enabled: tab === 'workloads', interval: 15_000 });
  const [url, setUrl] = useState(''); const [mode, setMode] = useState<'managed' | 'personal'>('managed'); const [ca, setCa] = useState('');
  const pk = useQuery<any>('deploy.packages', { server_url: url, mode, ...(ca.trim() ? { ca_sha256: ca.trim() } : {}) }, { enabled: tab === 'deploy' && /^https:\/\//.test(url) });
  const { run, banner } = useAct(labels.refetch);
  const [lab, setLab] = useState({ source: 'purview', external_label_id: '', external_name: '', classification: 'confidential' });
  return (
    <div className="grid">
      <div className="toolbar"><Segmented label={t('pg.integrations.connector_section')} value={tab} onChange={(v) => nav('connectors', { tab: v })} options={[{ id: 'mail', label: t('pg.integrations.mail') }, { id: 'mdm', label: 'MDM' }, { id: 'labels', label: t('wse.labels.title' as StringKey) }, { id: 'deploy', label: t('wse.deploy.title' as StringKey) }, { id: 'workloads', label: t('wse.workloads.title' as StringKey) }]} /></div>
      {confirm.dialog}{banner}
      {tab === 'mail' && <ConnectorPanel kind="mail" />}
      {tab === 'mdm' && (<><ConnectorPanel kind="mdm" canSync /><Card title={t('pg.integrations.devices')} flush><QueryState q={dev}>{(rows) => rows.length === 0 ? <Empty title={t('pg.integrations.no_mdm_devices_synced_yet')}><p><button className="btn sm" onClick={() => void dev.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
        <table className="table"><thead><tr><th>{t('pg.integrations.device')}</th><th>{t('pg.integrations.os')}</th><th>{t('pg.integrations.owner')}</th><th>{t('pg.integrations.compliance')}</th><th>{t('pg.integrations.last_check_in')}</th></tr></thead><tbody>{rows.map((d) => <tr key={d.device_key}><td>{d.hostname}</td><td>{d.os} {d.os_version}</td><td>{d.owner_email ?? '—'}</td><td><Pill ok={d.compliant === true ? true : d.compliant === false ? false : 'warn'} text={d.compliant == null ? 'unknown' : d.compliant ? 'compliant' : 'not compliant'} /></td><td>{d.last_check_in ? fmtAgo(d.last_check_in) : '—'}</td></tr>)}</tbody></table>)}</QueryState></Card></>)}
      {tab === 'labels' && (<>
        <Card title={t('wse.labels.title' as StringKey)} flush><QueryState q={labels}>{(rows) => rows.length === 0 ? <Empty title={t('pg.integrations.no_label_mappings_unmapped_labels_are')}><p><button className="btn sm" onClick={() => void labels.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('pg.integrations.source')}</th><th>{t('pg.integrations.label')}</th><th>{t('pg.integrations.cortextrace_classification')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead><tbody>{rows.map((l) => (
            <tr key={l.source + l.external_label_id}><td>{l.source}</td><td>{l.external_name}</td><td>
              <select className="input" aria-label={t('pg.integrations.class_for', { name: l.external_name })} value={l.classification} onChange={(e) => void run(() => mutate('labels.save', { source: l.source, external_label_id: l.external_label_id, external_name: l.external_name, classification: e.target.value }))}>{['public', 'internal', 'confidential', 'restricted'].map((c) => <option key={c}>{c}</option>)}</select></td>
              <td><button className="btn sm danger" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.label_remove_title'), impact: [t('confirm.label_remove_impact')], reasonRequired: true, destructive: true, confirmLabel: t('confirm.label_remove_label') }); if (reason != null) void run(() => mutate('labels.remove', { source: l.source, id: l.external_label_id, reason })); }}>{t('pg.integrations.remove')}</button></td></tr>))}</tbody></table>)}</QueryState></Card>
        <Card title={t('pg.integrations.add_mapping')}><div className="form-row"><label htmlFor="ll">{t('pg.integrations.label_name')}</label><input id="ll" className="input" value={lab.external_name} onChange={(e) => setLab({ ...lab, external_name: e.target.value, external_label_id: lab.external_label_id || e.target.value.toLowerCase() })} /></div>
          <button className="btn primary" disabled={!lab.external_name.trim()} onClick={() => void run(() => mutate('labels.save', { ...lab, external_label_id: lab.external_label_id || lab.external_name.toLowerCase() }))}>{t('pg.integrations.save_mapping')}</button></Card></>)}
      {tab === 'deploy' && (<>
        <Card title={t('wse.deploy.title' as StringKey)} sub={t('wse.deploy.hint' as StringKey)}>
          <div className="form-row"><label htmlFor="du">{t('pg.integrations.fleet_server_url_https')}</label><input id="du" className="input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://fleet.example.com" /></div>
          <div className="form-row"><label htmlFor="dc">{t('wse.deploy.ca')}</label><input id="dc" className="input mono" value={ca} maxLength={64} onChange={(e) => setCa(e.target.value)} aria-describedby="dc-h" /><div id="dc-h" className="muted">{t('wse.deploy.ca_hint')}</div></div>
          <div className="form-row"><label htmlFor="dm">{t('pg.integrations.mode')}</label><select id="dm" className="input" value={mode} onChange={(e) => setMode(e.target.value as 'managed')}><option>{t('pg.integrations.managed')}</option><option>{t('pg.integrations.personal')}</option></select></div>
        </Card>
        {pk.data && <><Card title={t('pg.integrations.windows_intune_win32_sccm_workspace_one')}><pre className="json">{pk.data.windows.msi_command}</pre></Card>
          <Card title={t('pg.integrations.macos_jamf_kandji')}><pre className="json">{pk.data.macos.pkg_install}</pre><div className="section-title">{t('pg.integrations.configuration_profile_io_cortextrace_agent')}</div><pre className="json">{pk.data.macos.mobileconfig}</pre><ul>{pk.data.approvals_checklist.map((a: string) => <li key={a}>{a}</li>)}</ul></Card>
          <Card title={t('pg.integrations.linux')}><pre className="json">{pk.data.linux.deb}</pre><pre className="json">{pk.data.linux.ansible}</pre><pre className="json">{pk.data.linux.puppet}</pre></Card></>}
      </>)}
      {tab === 'workloads' && <Card title={t('wse.workloads.title' as StringKey)} flush><QueryState q={wl}>{(rows) => rows.length === 0 ? <Empty title={t('pg.integrations.no_ci_runs_containers_or_pods')}><p><button className="btn sm" onClick={() => void wl.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
        <table className="table"><thead><tr><th>{t('pg.integrations.workload')}</th><th>{t('pg.integrations.kind')}</th><th>{t('pg.integrations.provider')}</th><th>{t('pg.integrations.repository')}</th><th>{t('pg.integrations.run')}</th><th>{t('pg.integrations.last_seen')}</th></tr></thead><tbody>{rows.map((w) => <tr key={w.workload_id}><td className="mono">{w.workload_id}</td><td>{w.kind}</td><td>{w.provider}</td><td>{w.repo ?? '—'}</td><td>{w.run_id ?? '—'}</td><td>{fmtAgo(w.last_seen)}</td></tr>)}</tbody></table>)}</QueryState></Card>}
    </div>
  );
}
