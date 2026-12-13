import { useEffect, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtDateTime, fmtAgo, agentName } from '../lib.ts';
import { Card, Empty, SevBadge, AgentChip, Segmented, Switch, mutate, ipcMessage, t, useConfirm, queryGate, Skeleton, StateView, supportId, type StringKey } from '../ui.tsx';

type Tab = 'refs' | 'tokens' | 'vaults' | 'findings' | 'redaction' | 'exposure';

/** Expiry countdown that re-renders every second; severity is never colour alone (text carries the state). */
function Countdown({ until }: { until: number }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(i); }, []);
  const s = Math.max(0, Math.round((until - now) / 1000));
  return <span className="mono" aria-live="off">{s <= 0 ? t('secrets.expired') : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`}</span>;
}

/** A shared state wrapper: loading, error, offline (engine unreachable) and permission-denied are all explained. */
function State({ q, children }: { q: { data: unknown; error: string | null; loading: boolean; refetch: () => unknown }; children: ReactNode }) {
  if (q.error) {
    if (/untrusted sender|permission|denied/i.test(q.error)) return <StateView state={{ kind: 'permission_denied', required_role: 'admin' }}>{null}</StateView>;
    if (/closed|ECONNREFUSED|offline|not running/i.test(q.error)) return <StateView state={{ kind: 'offline', last_sync_at: null }}>{null}</StateView>;
    return <StateView state={{ kind: 'error', message: q.error, support_id: supportId(q.error), onRetry: () => { void q.refetch(); } }}>{null}</StateView>;
  }
  if (q.loading && !q.data) return <Skeleton rows={4} />;
  return <>{children}</>;
}

export function SecretsPage(_: PageProps) {
  const [tab, setTab] = useState<Tab>('refs');
  const status = useQuery<any>('broker.status', null, { interval: 3000 });
  const [msg, setMsg] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const act = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); setMsg(ok); } catch (e) { setMsg(ipcMessage(e)); } await status.refetch(); };
  const st = status.data;
  return (
    <div className="grid" style={{ gap: 14 }}>
      {msg && <div className="banner" role="status">{msg}</div>}
      {st && !st.enabled && <div className="banner warn"><strong>{t('secrets.broker_off')}</strong></div>}
      {st && st.vaults.some((v: any) => v.status === 'error') && <div className="banner warn" role="alert" data-testid="vault-health">{t('secrets.vault_failing')}</div>}
      <Segmented<Tab> label={t('secrets.sections')} value={tab} onChange={setTab} options={[
        { id: 'refs', label: t('secrets.tab.refs') }, { id: 'tokens', label: t('secrets.tab.tokens') }, { id: 'vaults', label: t('secrets.tab.vaults') },
        { id: 'findings', label: t('secrets.tab.findings') }, { id: 'redaction', label: t('secrets.tab.redaction') }, { id: 'exposure', label: t('secrets.tab.exposure') },
      ]} />
      {tab === 'refs' && <State q={status}>{st && <RefsTab st={st} act={act} />}</State>}
      {tab === 'tokens' && <State q={status}>{st && <TokensTab st={st} act={act} reason={reason} setReason={setReason} />}</State>}
      {tab === 'vaults' && <State q={status}>{st && <VaultsTab st={st} act={act} />}</State>}
      {tab === 'findings' && <State q={status}>{st && <FindingsTab st={st} act={act} />}</State>}
      {tab === 'redaction' && <RedactionTab />}
      {tab === 'exposure' && <ExposureTab reason={reason} setReason={setReason} act={act} />}
    </div>
  );
}

type Act = (fn: () => Promise<unknown>, ok: string) => Promise<void>;

function RefsTab({ st, act }: { st: any; act: Act }) {
  const [f, setF] = useState({ ref_id: '', vault_id: '', path: '', kind: 'dynamic', agents: '*', purpose: '', ttl: '900' });
  const [usage, setUsage] = useState<{ ref: string; rows: any[] } | null>(null);
  return (
    <>
      <Card title={t('secrets.refs.title')} sub={t('secrets.refs.sub')} flush>
        {!st.refs.length ? <Empty title={t('secrets.refs.empty')}>{t('secrets.refs.empty_hint')}<p><button className="btn sm" onClick={() => void act(async () => undefined, t('cta.refreshed'))}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('secrets.col.name')}</th><th>{t('secrets.col.vault')}</th><th>{t('secrets.col.scope')}</th><th>{t('secrets.col.lifetime')}</th><th>{t('secrets.col.last_used')}</th><th>{t('secrets.col.uses')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{st.refs.map((r: any) => (
              <tr key={r.ref_id}>
                <td><span className="mono">{r.ref_id}</span>{r.status === 'broken' && <> <span className="badge sev sev-HIGH">{t('secrets.broken')}</span></>}<div className="dim">{r.purpose}</div></td>
                <td>{st.vaults.find((v: any) => v.vault_id === r.vault_id)?.display_name ?? r.vault_id}<div className="dim">{r.kind === 'dynamic' ? t('secrets.kind.dynamic') : t('secrets.kind.static')}</div></td>
                <td>{r.scope_agents.map((a: string) => (a === '*' ? t('secrets.any_agent') : agentName(a))).join(', ')}</td>
                <td>{t('secrets.max_ttl', { s: r.max_ttl_s })}</td>
                <td>{r.last_used_at ? fmtAgo(r.last_used_at) : t('secrets.never')}</td><td className="num">{r.use_count}</td>
                <td style={{ textAlign: 'right' }}>
                  <button className="btn sm ghost" onClick={() => void invoke('broker.usage', { ref_id: r.ref_id }).then((rows) => setUsage({ ref: r.ref_id, rows }))}>{t('secrets.usage')}</button>
                  <button className="btn sm ghost" aria-label={t('secrets.remove_ref', { id: r.ref_id })} onClick={() => void act(() => mutate('broker.ref_remove', { ref_id: r.ref_id }), t('secrets.ref_removed'))}>{t('secrets.remove')}</button>
                </td>
              </tr>
            ))}</tbody></table>
        )}
      </Card>
      {usage && (
        <Card title={t('secrets.usage_title', { id: usage.ref })} right={<button className="btn sm ghost" onClick={() => setUsage(null)}>{t('secrets.close')}</button>}>
          {!usage.rows.length ? <div className="dim">{t('secrets.usage_empty')}</div> : usage.rows.map((u) => (
            <div key={u.token_id} className="check-row"><AgentChip type={u.agent_type} /> <span className="mono">{u.session_id}</span> <span className="dim">{fmtDateTime(u.issued_at)}</span>
              {u.destinations.length ? <span> {t('secrets.then_connected')} {u.destinations.map((d: any) => d.host).filter(Boolean).join(', ')}</span> : <span className="dim"> {t('secrets.no_destination')}</span>}</div>
          ))}
        </Card>
      )}
      <Card title={t('secrets.add_ref')} sub={t('secrets.never_values')}>
        <div className="toolbar" style={{ flexWrap: 'wrap' }}>
          <input className="input" aria-label={t('secrets.col.name')} placeholder={t('pg.secrets.gh_ci')} value={f.ref_id} onChange={(e) => setF({ ...f, ref_id: e.target.value })} />
          <select className="input" aria-label={t('secrets.col.vault')} value={f.vault_id} onChange={(e) => setF({ ...f, vault_id: e.target.value })}><option value="">{t('secrets.pick_vault')}</option>{st.vaults.map((v: any) => <option key={v.vault_id} value={v.vault_id}>{v.display_name}</option>)}</select>
          <input className="input" aria-label={t('secrets.path')} placeholder={t('secrets.path')} value={f.path} onChange={(e) => setF({ ...f, path: e.target.value })} />
          <select className="input" aria-label={t('secrets.kind')} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}><option value="dynamic">{t('secrets.kind.dynamic')}</option><option value="static" disabled={!st.limits.allow_static}>{t('secrets.kind.static')}</option></select>
          <input className="input" aria-label={t('secrets.col.scope')} placeholder={t('secrets.agents_hint')} value={f.agents} onChange={(e) => setF({ ...f, agents: e.target.value })} />
          <input className="input" aria-label={t('secrets.purpose')} placeholder={t('secrets.purpose')} value={f.purpose} onChange={(e) => setF({ ...f, purpose: e.target.value })} />
          <input className="input num" style={{ width: 90 }} aria-label={t('secrets.col.lifetime')} value={f.ttl} onChange={(e) => setF({ ...f, ttl: e.target.value })} />
          <button className="btn primary" disabled={!f.ref_id || !f.vault_id || !f.path || !f.purpose} onClick={() => void act(() => mutate('broker.ref_save', { ref_id: f.ref_id, vault_id: f.vault_id, path: f.path, kind: f.kind, scope_agents: f.agents.split(',').map((x) => x.trim()).filter(Boolean), scope_users: [], purpose: f.purpose, max_ttl_s: Number(f.ttl) || 900 }), t('secrets.ref_saved'))}>{t('secrets.save')}</button>
        </div>
      </Card>
    </>
  );
}

function TokensTab({ st, act, reason, setReason }: { st: any; act: Act; reason: string; setReason: (s: string) => void }) {
  return (
    <>
      <Card title={t('secrets.tokens.title')} sub={t('secrets.tokens.sub')} right={<input className="input" style={{ width: 220 }} aria-label={t('confirm.reason')} placeholder={t('confirm.reason')} value={reason} onChange={(e) => setReason(e.target.value)} />} flush>
        {!st.tokens.length ? <Empty title={t('secrets.tokens.empty')}>{t('secrets.tokens.empty_hint')}<p><button className="btn sm" onClick={() => void act(async () => undefined, t('cta.refreshed'))}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('secrets.col.name')}</th><th>{t('secrets.col.agent')}</th><th>{t('secrets.col.fingerprint')}</th><th>{t('secrets.col.expires')}</th><th>{t('secrets.col.revocable')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{st.tokens.map((k: any) => (
              <tr key={k.token_id}><td className="mono">{k.ref_id}</td><td><AgentChip type={k.agent_type} /></td><td className="mono">{k.fingerprint}</td><td><Countdown until={k.expires_at} /></td>
                <td>{k.revocable ? t('secrets.revocable') : <span title={t('secrets.lease_only_hint')}>{t('secrets.lease_only')}</span>}</td>
                <td style={{ textAlign: 'right' }}><button className="btn sm danger" disabled={!reason.trim()} title={reason.trim() ? undefined : t('secrets.reason_needed')} onClick={() => void act(() => mutate('broker.revoke', { token_id: k.token_id, reason: reason.trim() }), t('secrets.revoked'))}>{t('secrets.revoke_now')}</button></td></tr>
            ))}</tbody></table>
        )}
      </Card>
      <Card title={t('secrets.recent')} flush>
        {!st.recent_tokens.length ? <Empty title={t('secrets.tokens.empty')}><p><button className="btn sm" onClick={() => void act(async () => undefined, t('cta.refreshed'))}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><tbody>{st.recent_tokens.map((k: any) => (
            <tr key={k.token_id}><td>{fmtDateTime(k.issued_at)}</td><td className="mono">{k.ref_id}</td><td className="mono">{k.fingerprint}</td><td>{k.revoked_at ? t('secrets.ended', { cause: k.revoke_cause }) : t('secrets.live')}</td></tr>
          ))}</tbody></table>
        )}
      </Card>
    </>
  );
}

const VAULT_TEMPLATES: Record<string, any> = {
  os_keychain: { type: 'os_keychain', display_name: 'OS keychain', service_prefix: 'cortextrace' },
  hashicorp_vault: { type: 'hashicorp_vault', display_name: t('pg.secrets.hashicorp_vault'), address: 'https://vault.example.com:8200', namespace: null, auth_method: 'token', mount: 'secret', engine: 'kv2', role: null, credential_ref: 'keychain:vault-token' },
  aws_secrets_manager: { type: 'aws_secrets_manager', display_name: 'AWS Secrets Manager', region: 'ap-south-1', auth_method: 'iam_role', role_arn: null, profile: null },
  aws_sts: { type: 'aws_sts', display_name: 'AWS STS', region: 'ap-south-1', auth_method: 'iam_role', role_arn: 'arn:aws:iam::123456789012:role/agent', profile: null },
  azure_key_vault: { type: 'azure_key_vault', display_name: t('pg.secrets.azure_key_vault'), vault_url: 'https://example.vault.azure.net', auth_method: 'managed_identity', tenant_id: null, client_id: null, credential_ref: null },
  gcp_secret_manager: { type: 'gcp_secret_manager', display_name: t('pg.secrets.google_secret_manager'), project_id: 'my-project', auth_method: 'workload_identity', credential_ref: null },
  onepassword: { type: 'onepassword', display_name: '1Password', mode: 'connect', connect_url: 'https://connect.example.com', credential_ref: 'keychain:op-token' },
};

function VaultsTab({ st, act }: { st: any; act: Act }) {
  const confirm = useConfirm();
  const [kind, setKind] = useState('os_keychain');
  const [id, setId] = useState('main');
  const [json, setJson] = useState(JSON.stringify(VAULT_TEMPLATES.os_keychain, null, 2));
  const [cred, setCred] = useState({ name: '', value: '' });
  const [tests, setTests] = useState<Record<string, any>>({});
  const pick = (k: string) => { setKind(k); setJson(JSON.stringify(VAULT_TEMPLATES[k], null, 2)); };
  return (
    <>
      {confirm.dialog}<Card title={t('secrets.vaults.title')} flush>
        {!st.vaults.length ? <Empty title={t('secrets.vaults.empty')}>{t('secrets.vaults.empty_hint')}<p><button className="btn sm" onClick={() => void act(async () => undefined, t('cta.refreshed'))}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('secrets.col.name')}</th><th>{t('secrets.col.status')}</th><th>{t('secrets.col.last_ok')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{st.vaults.map((v: any) => {
              const r = tests[v.vault_id];
              return (
                <tr key={v.vault_id}><td>{v.display_name}<div className="dim mono">{v.type} · {v.vault_id}</div></td>
                  <td>{v.status === 'ok' ? t('secrets.v.ok') : v.status === 'error' ? <span><SevBadge s="HIGH" /> {t('secrets.v.error')}</span> : t('secrets.v.unknown')}
                    {(v.last_error || (r && !r.ok)) && <div className="dim">{r?.detail ?? v.last_error}</div>}
                    {(v.wider_than_needed || r?.wider_than_needed) && <div className="banner warn">{t('secrets.v.wider')}</div>}</td>
                  <td>{v.last_ok_at ? fmtAgo(v.last_ok_at) : t('secrets.never')}</td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="btn sm" onClick={() => void invoke('broker.vault_test', { vault_id: v.vault_id }).then((x) => { setTests((o) => ({ ...o, [v.vault_id]: x })); void act(async () => undefined, t('secrets.tested')); })}>{t('secrets.test')}</button>
                    <button className="btn sm ghost" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.vault_remove_title', { name: v.display_name }), impact: [t('confirm.vault_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.vault_remove_label') }); if (reason != null) void act(() => mutate('broker.vault_remove', { vault_id: v.vault_id, reason }), t('secrets.vault_removed')); }}>{t('secrets.remove')}</button></td></tr>
              );
            })}</tbody></table>
        )}
      </Card>
      <Card title={t('secrets.vaults.add')} sub={t('secrets.vaults.add_hint')}>
        <div className="toolbar" style={{ flexWrap: 'wrap' }}>
          <select className="input" aria-label={t('secrets.vaults.type')} value={kind} onChange={(e) => pick(e.target.value)}>{Object.keys(VAULT_TEMPLATES).map((k) => <option key={k} value={k}>{k}</option>)}</select>
          <input className="input" aria-label={t('pg.secrets.vault_id')} value={id} onChange={(e) => setId(e.target.value)} />
        </div>
        <textarea className="input mono" rows={9} style={{ width: '100%', marginTop: 8 }} aria-label={t('secrets.vaults.config')} value={json} onChange={(e) => setJson(e.target.value)} />
        <button className="btn primary" style={{ marginTop: 8 }} onClick={() => void act(async () => mutate('broker.vault_save', { vault_id: id, config: JSON.parse(json) }), t('secrets.vault_saved'))}>{t('secrets.save')}</button>
      </Card>
      <Card title={t('secrets.creds.title')} sub={t('secrets.creds.sub', { where: st.credentials.storage === 'safe_storage' ? t('secrets.creds.keychain') : t('secrets.creds.file') })}>
        {st.credentials.storage === 'file' && <div className="banner warn">{t('secrets.creds.file_warning')}</div>}
        <div className="dim">{st.credentials.names.length ? st.credentials.names.map((n: string) => `keychain:${n}`).join(', ') : t('secrets.creds.none')}</div>
        <div className="toolbar" style={{ marginTop: 8 }}>
          <input className="input" aria-label={t('secrets.col.name')} placeholder={t('pg.secrets.vault_token')} value={cred.name} onChange={(e) => setCred({ ...cred, name: e.target.value })} />
          <input className="input" type="password" autoComplete="off" aria-label={t('secrets.creds.value')} placeholder={t('secrets.creds.value')} value={cred.value} onChange={(e) => setCred({ ...cred, value: e.target.value })} />
          <button className="btn" disabled={!cred.name || !cred.value} onClick={() => void act(async () => { await mutate('broker.credential_set', { name: cred.name, value: cred.value }); setCred({ name: '', value: '' }); }, t('secrets.creds.saved'))}>{t('secrets.save')}</button>
        </div>
      </Card>
    </>
  );
}

function FindingsTab({ st, act }: { st: any; act: Act }) {
  const [ref, setRef] = useState<Record<string, string>>({});
  return (
    <Card title={t('secrets.findings.title')} sub={t('secrets.findings.sub')} right={<button className="btn sm" onClick={() => void act(() => invoke('broker.scan'), t('secrets.scanned'))}>{t('secrets.scan_now')}</button>} flush>
      {!st.findings.length ? <Empty title={t('secrets.findings.empty')}>{t('secrets.findings.empty_hint')}<p><button className="btn sm" onClick={() => void act(async () => undefined, t('cta.refreshed'))}>{t('cta.refresh')}</button></p></Empty> : (
        <table className="table"><thead><tr><th>{t('secrets.col.where')}</th><th>{t('secrets.col.name')}</th><th>{t('secrets.col.type')}</th><th>{t('secrets.col.fingerprint')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
          <tbody>{st.findings.map((f: any) => (
            <tr key={f.finding_id}><td className="mono">{f.location}</td><td className="mono">{f.name}</td><td>{f.key_type}</td><td className="mono">{f.fingerprint}</td>
              <td style={{ textAlign: 'right' }}>{f.status === 'migrated' ? <span className="dim">{t('secrets.migrated', { ref: f.ref_id ?? '' })}</span> : <>
                <select className="input" aria-label={t('secrets.migrate_to')} value={ref[f.finding_id] ?? ''} onChange={(e) => setRef({ ...ref, [f.finding_id]: e.target.value })}><option value="">{t('secrets.migrate_to')}</option>{st.refs.map((r: any) => <option key={r.ref_id} value={r.ref_id}>{r.ref_id}</option>)}</select>
                <button className="btn sm" disabled={!ref[f.finding_id]} onClick={() => void act(() => mutate('broker.rawkey_migrate', { finding_id: f.finding_id, ref_id: ref[f.finding_id] }), t('secrets.migrate_done'))}>{t('secrets.migrate')}</button></>}</td></tr>
          ))}</tbody></table>
      )}
    </Card>
  );
}

function RedactionTab() {
  const confirm = useConfirm();
  const log = useQuery<any[]>('redaction.log', { limit: 200 }, { interval: 4000 });
  const settings = useQuery<any>('redaction.settings', null, { interval: 10_000 });
  const ca = useQuery<any>('redaction.ca', null, { interval: 15_000 });
  const [text, setText] = useState('');
  const [out, setOut] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!text) { setOut(null); return; }
    const h = setTimeout(() => void invoke('redaction.test', { text }).then((r) => { setOut(r); setErr(null); }).catch((e) => setErr(ipcMessage(e))), 250);
    return () => clearTimeout(h);
  }, [text]);
  return (
    <>
      {confirm.dialog}<Card title={t('secrets.red.test')} sub={t('secrets.red.test_hint')}>
        <textarea className="input mono" rows={4} style={{ width: '100%' }} aria-label={t('secrets.red.input')} placeholder={t('pg.secrets.akia_4111_1111_1111_1111_user')} value={text} onChange={(e) => setText(e.target.value)} />
        {err && <div className="banner warn">{err}</div>}
        {out && <pre className="mono" style={{ whiteSpace: 'pre-wrap' }} aria-label={t('secrets.red.output')}>{out.blocked ? `${t('secrets.red.would_block')}\n` : ''}{out.text}</pre>}
      </Card>
      <Card title={t('secrets.red.settings')} sub={settings.data ? t('secrets.red.hosts', { n: settings.data.hosts.length }) : undefined}>
        <State q={settings}>{settings.data && (
          <div className="grid cols-2">{settings.data.ids.map((d: string) => (
            <label key={d} className="check-row"><span className="mono">{d}</span>
              <select className="input" aria-label={t('secrets.red.mode', { d })} value={settings.data.modes[d] ?? 'redact'} onChange={(e) => void mutate('config.update', { patch: { redaction: { detectors: { ...settings.data.modes, [d]: e.target.value } } } }).then(() => settings.refetch())}>
                <option value="redact">{t('secrets.red.m.redact')}</option><option value="block">{t('secrets.red.m.block')}</option><option value="log_only">{t('secrets.red.m.log_only')}</option></select></label>
          ))}</div>
        )}</State>
        <Switch checked={!!settings.data?.reversible} label={t('secrets.red.reversible')} onChange={(v) => void mutate('config.update', { patch: { redaction: { reversible: v } } }).then(() => settings.refetch())} />
      </Card>
      <Card title={t('secrets.red.ca')} sub={t('secrets.red.ca_hint')}>
        <State q={ca}>{ca.data ? (
          <div><div className="mono">SHA-256 {ca.data.sha256}</div><div className="dim">{t('secrets.red.ca_hosts', { n: ca.data.hosts.length })}</div>
            {ca.data.warning && <div className="banner warn">{ca.data.warning}</div>}
            <button className="btn sm danger" style={{ marginTop: 8 }} onClick={async () => { const reason = await confirm.ask({ title: t('confirm.ca_remove_title'), impact: [t('confirm.ca_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.ca_remove_label') }); if (reason != null) void mutate('redaction.ca_remove', { reason }).then(() => ca.refetch()); }}>{t('secrets.red.ca_remove')}</button></div>
        ) : <div className="dim">{t('secrets.red.ca_none')}</div>}</State>
      </Card>
      <Card title={t('secrets.red.log')} flush>
        <State q={log}>{!log.data?.length ? <Empty title={t('secrets.red.empty')}>{t('secrets.red.empty_hint')}<p><button className="btn sm" onClick={() => void log.refetch()}>{t('cta.refresh')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('secrets.col.time')}</th><th>{t('secrets.col.agent')}</th><th>{t('secrets.col.destination')}</th><th>{t('secrets.col.type')}</th><th>{t('secrets.col.placeholder')}</th></tr></thead>
            <tbody>{log.data.map((e: any) => (
              <tr key={e.event_id}><td>{fmtDateTime(e.timestamp)}</td><td><AgentChip type={e.agent_type} /></td><td className="mono">{e.payload.destination}</td>
                <td>{e.payload.detector} ×{e.payload.count} <span className="dim">{e.payload.mode} · {e.payload.direction}</span></td>
                <td className="mono">{e.payload.placeholder_ids.slice(0, 3).map((p: string) => `[REDACTED:${p}]`).join(' ')}</td></tr>
            ))}</tbody></table>
        )}</State>
      </Card>
    </>
  );
}

function ExposureTab({ reason, setReason, act }: { reason: string; setReason: (s: string) => void; act: Act }) {
  const confirm = useConfirm();
  const q = useQuery<any[]>('exposure.list', null, { interval: 4000 });
  const run = (fn: () => Promise<unknown>, ok: string) => act(async () => { await fn(); await q.refetch(); }, ok);
  return (
    <>{confirm.dialog}<Card title={t('secrets.exp.title')} sub={t('secrets.exp.sub')} right={<input className="input" style={{ width: 220 }} aria-label={t('confirm.reason')} placeholder={t('confirm.reason')} value={reason} onChange={(e) => setReason(e.target.value)} />}>
      <State q={q}>{!q.data?.length ? <Empty title={t('secrets.exp.empty')}>{t('secrets.exp.empty_hint')}<p><button className="btn sm" onClick={() => void q.refetch()}>{t('cta.refresh')}</button></p></Empty> : q.data.map((d) => {
        const x = d.payload.details;
        return (
          <article key={d.event_id} className="card" style={{ marginBottom: 10 }} aria-label={t('secrets.exp.card', { host: x.destination })}>
            <div><SevBadge s={d.severity} /> <strong>{t('secrets.exp.then', { host: x.destination })}</strong> <span className="dim">{fmtDateTime(d.ts)} · {t('secrets.exp.score', { n: x.score })}</span></div>
            <ol className="timeline" aria-label={t('secrets.exp.timeline')}>
              <li>T: {t('secrets.exp.secret_touched')}</li><li>T+{x.delta_s} s: {t('secrets.exp.connected', { host: x.destination })} →</li>
            </ol>
            <div className="dim">{t(`secrets.exp.rep.${x.reputation}` as StringKey)}{x.bytes_out != null ? ` · ${x.bytes_out} B` : ''}</div>
            <div className="toolbar">
              <button className="btn sm danger" disabled={!reason.trim()} onClick={() => void run(() => mutate('destination.block', { host: x.destination, reason: reason.trim() }), t('secrets.exp.blocked'))}>{t('secrets.exp.block')}</button>
              <button className="btn sm danger" disabled={!d.session_id} onClick={async () => { const why = await confirm.ask({ title: t('incident.kill_title'), impact: [t('incident.kill_impact1', { id: d.session_id }), t('incident.kill_impact2')], typedConfirmation: 'KILL', reasonRequired: true, destructive: true, confirmLabel: t('incident.kill') }); if (why != null) void run(() => mutate('session.kill', { session_id: d.session_id, reason: why, confirm: true }), t('secrets.exp.killed')); }}>{t('secrets.exp.kill')}</button>
              <button className="btn sm" disabled={!reason.trim()} onClick={() => void run(() => mutate('detection.mark_expected', { secret: d.payload.evidence?.[0]?.split(' ')[0] ?? 'secret', host: x.destination, agent_type: d.agent_type, detection_id: d.payload.detection_id, reason: reason.trim() }), t('secrets.exp.expected'))}>{t('secrets.exp.mark')}</button>
              <span className="dim">{t('secrets.exp.rotate')}</span>
            </div>
          </article>
        );
      })}</State>
    </Card></>
  );
}

/** Developer toast: "2 secrets were removed from your prompt", with a Learn why link to the redaction log. Polite live region, auto-dismisses. */
export function RedactionToast() {
  const [n, setN] = useState(0);
  useEffect(() => window.cortex.onToast((m) => { if (m.kind === 'redaction') { setN((x) => x + m.count); } }), []);
  useEffect(() => { if (!n) return; const h = setTimeout(() => setN(0), 8000); return () => clearTimeout(h); }, [n]);
  if (!n) return null;
  return (
    <div className="banner" role="status" aria-live="polite" style={{ position: 'fixed', right: 16, bottom: 16, zIndex: 50 }}>
      {t('secrets.toast', { n })} <a href="#/secrets">{t('pg.secrets.learn_why')}</a> <button className="btn sm ghost" onClick={() => setN(0)}>{t('secrets.close')}</button>
    </div>
  );
}

/** Request prompt for a secret (item 5): "This session only" or a shorter duration, sent before the developer allows. */
export function SecretLifetime({ approvalId, asked }: { approvalId: string; asked: number }) {
  const [v, setV] = useState('session');
  const [err, setErr] = useState<string | null>(null);
  const opts = [300, 900, 3600].filter((s) => s < asked);
  const pick = (x: string) => {
    setV(x);
    void invoke('broker.choose_ttl', { approval_id: approvalId, ttl_s: x === 'session' ? asked : Number(x) }).then(() => setErr(null)).catch((e) => setErr(ipcMessage(e)));
  };
  return (
    <label className="dim" style={{ display: 'block', margin: '6px 0' }}>{t('secrets.lifetime')}{' '}
      <select className="input" value={v} onChange={(e) => pick(e.target.value)} aria-label={t('secrets.lifetime')}>
        <option value="session">{t('secrets.lifetime.session', { s: asked })}</option>
        {opts.map((s) => <option key={s} value={s}>{t('secrets.lifetime.minutes', { m: s / 60 })}</option>)}
      </select>
      {err && <span role="alert"> {err}</span>}
    </label>
  );
}
