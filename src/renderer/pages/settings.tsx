import { createContext, useContext, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, SEVERITIES, agentName, fmtAgo, fmtDateTime } from '../lib.ts';
import { VerifyBadge } from './audit.tsx';
import { GateSettings } from './gate.tsx';
import { PrivacyConsent, BackupsTab } from './governance.tsx';
import { Card, Switch, Segmented, AgentChip, Logo, Empty, mutate, ipcMessage, ThemePicker, LOCALES, t, queryGate, useConfirm } from '../ui.tsx';

/** Per-user display preferences kept on this device (item 59). */
function Display({ kind }: { kind: 'density' | 'shortcuts' | 'language' }) {
  const key = `ct.${kind}`;
  const [v, setV] = useState(() => localStorage.getItem(key) ?? (kind === 'density' ? 'comfortable' : kind === 'shortcuts' ? 'on' : 'en'));
  const set = (x: string) => { setV(x); localStorage.setItem(key, x); if (kind === 'density') document.documentElement.dataset.density = x; window.dispatchEvent(new Event('storage')); };
  if (kind === 'language') return <select className="input" aria-label={t('language.label')} value={v} onChange={(e) => set(e.target.value)}>{LOCALES.map((l) => <option key={l} value={l}>{t(`language.${l}` as 'language.en')}</option>)}</select>;
  if (kind === 'shortcuts') return <Switch label={t('settings.shortcuts')} checked={v !== 'off'} onChange={(on) => set(on ? 'on' : 'off')} />;
  return <Segmented label={t('density.label')} value={v} onChange={set} options={[{ id: 'comfortable', label: t('density.comfortable') }, { id: 'compact', label: t('density.compact') }]} />;
}

const RowLabel = createContext(t('pg.settings.value'));
function Row({ label, desc, children }: { label: string; desc?: ReactNode; children: ReactNode }) {
  return <RowLabel.Provider value={label}><div className="form-row"><div><div>{label}</div>{desc && <div className="desc">{desc}</div>}</div><div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>{children}</div></div></RowLabel.Provider>;
}

function NumberField({ value, onCommit, min, max, suffix }: { value: number; onCommit: (v: number) => void; min?: number; max?: number; suffix?: string }) {
  const [v, setV] = useState(String(value));
  const label = useContext(RowLabel);
  return <><input className="input num" aria-label={label} style={{ width: 100 }} type="number" min={min} max={max} value={v} onChange={(e) => setV(e.target.value)} onBlur={() => { const n = Number(v); if (Number.isFinite(n) && n !== value) onCommit(n); }} />{suffix && <span className="muted">{suffix}</span>}</>;
}

function ListField({ value, onCommit, placeholder, label }: { value: string[]; onCommit: (v: string[]) => void; placeholder?: string; label: string }) {
  const [text, setText] = useState(value.join('\n'));
  return <textarea className="input" style={{ width: '100%', minHeight: 110 }} placeholder={placeholder} aria-label={label} value={text} onChange={(e) => setText(e.target.value)} onBlur={() => onCommit(text.split('\n').map((s) => s.trim()).filter(Boolean))} spellCheck={false} />;
}

const TABS = [
  { id: 'general', label: t('pg.settings.general_2') }, { id: 'integrations', label: t('pg.settings.integrations') }, { id: 'privacy', label: t('pg.settings.privacy_2') }, { id: 'backups', label: t('pg.settings.backups') },
  { id: 'gate', label: t('pg.settings.gate') }, { id: 'detection', label: t('pg.settings.detection_alerts') }, { id: 'security', label: t('pg.settings.security_2') }, { id: 'data', label: t('pg.settings.data_2') }, { id: 'custom', label: t('pg.settings.custom_agents_2') }, { id: 'about', label: t('pg.settings.about_2') },
];

export function SettingsPage({ route, nav }: PageProps) {
  const tab = route.params.tab ?? 'general';
  const cq = useQuery<any>('config.get', null);
  const { data, refetch } = cq;
  const [error, setError] = useState<string | null>(null);
  if (!data) return queryGate(cq);
  const c = data.config;
  const update = async (patch: unknown) => {
    try { await mutate('config.update', { patch: patch as Record<string, unknown> }); setError(null); } catch (e) { setError(ipcMessage(e)); }
    await refetch();
  };

  return (
    <div style={{ maxWidth: 980 }}>
      <div className="toolbar"><Segmented label={t('pg.settings.settings_section')} value={tab} onChange={(t) => nav('settings', { tab: t })} options={TABS} /></div>
      {error && <div className="banner warn" style={{ margin: '0 0 12px' }}>Could not save: {error}</div>}
      {data.error && <div className="banner warn" style={{ margin: '0 0 12px' }}>{data.error}</div>}
      {tab === 'general' && (
        <Card title={t('pg.settings.general')}>
          <Row label={t('settings.appearance')}><ThemePicker value={c.ui.theme} onChange={(v) => void update({ ui: { theme: v } })} /></Row>
          <Row label={t('density.label')} desc={t('settings.density_desc')}><Display kind="density" /></Row>
          <Row label={t('settings.shortcuts')} desc={t('settings.shortcuts_desc')}><Display kind="shortcuts" /></Row>
          <Row label={t('language.label')} desc={t('settings.language_desc')}><Display kind="language" /></Row>
          <Row label={t('pg.settings.start_at_login')} desc={t('pg.settings.launch_minimized_to_the_tray')}><Switch label={t('pg.settings.start_at_login')} checked={c.ui.start_on_login} onChange={(v) => void update({ ui: { start_on_login: v } })} /></Row>
          <Row label={t('pg.settings.keep_running_in_tray_when')} desc={t('pg.settings.monitoring_continues_quit_from_the')}><Switch label={t('pg.settings.minimize_to_tray')} checked={c.ui.minimize_to_tray} onChange={(v) => void update({ ui: { minimize_to_tray: v } })} /></Row>
          <Row label={t('pg.settings.monitoring')} desc={t('pg.settings.pausing_stops_all_collectors_and')}><Switch label={t('pg.settings.pause_monitoring')} checked={!c.monitoring.paused} onChange={(v) => void update({ monitoring: { paused: !v } })} /><span className="dim">{c.monitoring.paused ? t('pg.settings.paused') : t('pg.settings.active')}</span></Row>
          <Row label={t('pg.settings.process_discovery')} desc={t('pg.settings.reads_the_os_process_list')}><Switch label={t('pg.settings.process_discovery')} checked={c.monitoring.process.enabled} onChange={(v) => void update({ monitoring: { process: { enabled: v } } })} /><NumberField value={c.monitoring.process.interval_ms / 1000} min={1} onCommit={(v) => void update({ monitoring: { process: { interval_ms: v * 1000 } } })} suffix="s interval" /></Row>
          <Row label={t('pg.settings.network_metadata')} desc={t('pg.settings.reads_connection_tables_remote_address')}><Switch label={t('pg.settings.network_metadata')} checked={c.monitoring.network.enabled} onChange={(v) => void update({ monitoring: { network: { enabled: v } } })} /></Row>
          <Row label={t('pg.settings.workspace_file_changes')} desc={t('pg.settings.watches_directories_of_active_agent')}><Switch label={t('pg.settings.file_watching')} checked={c.monitoring.filesystem.enabled} onChange={(v) => void update({ monitoring: { filesystem: { enabled: v } } })} /><NumberField value={c.monitoring.filesystem.max_workspaces} min={0} max={128} onCommit={(v) => void update({ monitoring: { filesystem: { max_workspaces: v } } })} suffix="max workspaces" /></Row>
        </Card>
      )}
      {tab === 'integrations' && <IntegrationsTab data={data} update={update} />}
      {tab === 'privacy' && <PrivacyConsent cfg={c} />}
      {tab === 'backups' && <BackupsTab />}
      {tab === 'privacy' && (
        <Card title={t('pg.settings.privacy')} sub={t('pg.settings.everything_stays_on_this_device')}>
          <Row label={t('pg.settings.prompts')} desc={t('pg.settings.metadata_keeps_length_and_a')}>
            <Segmented label={t('pg.settings.prompt_retention')} value={c.privacy.prompts} onChange={(v) => void update({ privacy: { prompts: v } })} options={[{ id: 'metadata', label: t('pg.settings.metadata_only') }, { id: 'redacted', label: t('pg.settings.redacted_text') }, { id: 'full', label: t('pg.settings.full_text') }]} />
          </Row>
          <Row label={t('pg.settings.tool_output')} desc={t('pg.settings.redacted_keeps_the_first_2')}><Segmented label={t('pg.settings.tool_output_retention')} value={c.privacy.tool_output} onChange={(v) => void update({ privacy: { tool_output: v } })} options={[{ id: 'metadata', label: t('pg.settings.metadata_only') }, { id: 'redacted', label: t('pg.settings.redacted_truncated') }]} /></Row>
          <Row label={t('pg.settings.command_lines')} desc={t('pg.settings.metadata_keeps_the_binary_name')}><Segmented label={t('pg.settings.command_line_retention')} value={c.privacy.command_lines} onChange={(v) => void update({ privacy: { command_lines: v } })} options={[{ id: 'redacted', label: t('pg.settings.redacted') }, { id: 'metadata', label: t('pg.settings.binary_only') }]} /></Row>
          <div className="section-title">{t('pg.settings.always_applied')}</div>
          <ul className="dim" style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }}>
            <li>{t('pg.settings.secret_redaction_for_api_keys')}</li>
            <li>{t('pg.settings.file_contents_are_never_stored')}</li>
            <li>{t('pg.settings.no_telemetry_account_or_network')}</li>
            <li>{t('pg.settings.files_user_only')}</li>
          </ul>
          <div className="section-title">{t('pg.settings.custom_redaction_patterns')}</div>
          <div className="dim" style={{ fontSize: 12, marginBottom: 6 }}>{t('pg.settings.one_per_line_as')} <span className="mono">label=regex</span>{t('pg.settings.for_example')}<span className="mono">employee_id=EMP-\d{'{6}'}</span>.</div>
          <ListField label={t('pg.settings.custom_redaction_patterns')} value={c.privacy.custom_patterns.map((p: any) => `${p.label}=${p.regex}`)} onCommit={(lines) => void update({ privacy: { custom_patterns: lines.filter((l) => l.includes('=')).map((l) => ({ label: l.slice(0, l.indexOf('=')), regex: l.slice(l.indexOf('=') + 1) })) } })} />
        </Card>
      )}
      {tab === 'detection' && (
        <>
          <Card title={t('pg.settings.risk_thresholds')} sub={t('pg.settings.score_boundaries_for_levels')}>
            {(['low', 'medium', 'high', 'critical'] as const).map((k) => (
              <Row key={k} label={k[0]!.toUpperCase() + k.slice(1)}><NumberField value={c.risk.thresholds[k]} min={0} max={100} onCommit={(v) => void update({ risk: { thresholds: { [k]: v } } })} suffix="and above" /></Row>
            ))}
          </Card>
          <div style={{ height: 14 }} />
          <Card title={t('pg.settings.behavioral_detection')}>
            <Row label={t('pg.settings.mass_file_modification')} desc={t('pg.settings.file_changes_by_one_session')}><NumberField value={c.detection.mass_file_threshold} min={5} onCommit={(v) => void update({ detection: { mass_file_threshold: v } })} suffix="changes in" /><NumberField value={c.detection.mass_file_window_sec} min={5} onCommit={(v) => void update({ detection: { mass_file_window_sec: v } })} suffix="seconds" /></Row>
            <Row label={t('pg.settings.activity_anomaly')} desc={t('pg.settings.standard_deviations_above_an_agent')}><NumberField value={c.detection.anomaly_z} min={1} onCommit={(v) => void update({ detection: { anomaly_z: v } })} suffix="σ" /></Row>
            <Row label={t('pg.settings.network_allowlist')} desc={t('pg.settings.destinations_never_flagged_as_unexpected')}><ListField label={t('pg.settings.network_allowlist')} value={c.detection.network_allowlist} onCommit={(v) => void update({ detection: { network_allowlist: v } })} /></Row>
            <Row label={t('pg.settings.known_mcp_servers')} desc={t('pg.settings.in_addition_to_servers_found')}><ListField label={t('pg.settings.known_mcp_servers')} value={c.detection.known_mcp_servers} onCommit={(v) => void update({ detection: { known_mcp_servers: v } })} placeholder={t('pg.settings.github')} /></Row>
          </Card>
          <div style={{ height: 14 }} />
          <Card title={t('pg.settings.alerts')}>
            <Row label={t('pg.settings.create_alerts_at')} desc={t('pg.settings.detections_below_this_severity_are')}><select className="input" value={c.alerts.min_severity} onChange={(e) => void update({ alerts: { min_severity: e.target.value } })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Row>
            <Row label={t('pg.settings.desktop_notifications')}><Switch label={t('pg.settings.desktop_notifications')} checked={c.alerts.desktop_notifications} onChange={(v) => void update({ alerts: { desktop_notifications: v } })} /><span className="muted">{t('pg.settings.for')}</span><select className="input" value={c.alerts.notify_min_severity} onChange={(e) => void update({ alerts: { notify_min_severity: e.target.value } })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select><span className="muted">{t('pg.settings.and_above')}</span></Row>
            <Row label={t('pg.settings.deduplication_window')} desc={t('pg.settings.identical_alerts_within_the_window')}><NumberField value={c.alerts.dedup_window_sec} min={0} onCommit={(v) => void update({ alerts: { dedup_window_sec: v } })} suffix="seconds" /></Row>
            <Row label={t('pg.settings.webhook')} desc={t('pg.settings.optional_sends_alert_metadata_never')}>
              <WebhookField value={c.alerts.webhook_url} onCommit={(v) => void update({ alerts: { webhook_url: v } })} />
            </Row>
            <Row label={t('pg.settings.suppressions')} desc={t('pg.settings.alerts_from_these_rules_are')}>
              {c.alerts.suppressions.length === 0 ? <span className="muted">{t('pg.settings.none')}</span> : c.alerts.suppressions.map((s: any, i: number) => (
                <span key={i} className="badge">{s.rule_id}{s.agent_type ? ` · ${agentName(s.agent_type)}` : ''}<button className="btn ghost sm" style={{ height: 16, padding: '0 3px' }} aria-label={t('pg.settings.remove_suppression')} onClick={() => void update({ alerts: { suppressions: c.alerts.suppressions.filter((_: any, j: number) => j !== i) } })}>×</button></span>
              ))}
            </Row>
          </Card>
        </>
      )}
      {tab === 'data' && (
        <Card title={t('pg.settings.data')}>
          <Row label={t('pg.settings.retention')} desc={t('pg.settings.older_events_detections_and_closed')}><NumberField value={c.retention.days} min={1} onCommit={(v) => void update({ retention: { days: v } })} suffix="days" /></Row>
          <Row label={t('pg.settings.maximum_stored_events')}><NumberField value={c.retention.max_events} min={10000} onCommit={(v) => void update({ retention: { max_events: v } })} suffix="events" /></Row>
          <Row label={t('pg.settings.export_events')}><button className="btn" onClick={() => void invoke('export.events', { query: {}, format: 'jsonl' })}>{t('pg.settings.all_events_jsonl')}</button><button className="btn" onClick={() => void invoke('export.events', { query: {}, format: 'csv' })}>{t('pg.settings.all_events_csv')}</button></Row>
          <Row label={t('pg.settings.opentelemetry_export')} desc={t('pg.settings.optional_forwards_normalized_events_as')}>
            <WebhookField value={c.export.otlp_endpoint} placeholder="http://collector.internal:4318" onCommit={(v) => void update({ export: { otlp_endpoint: v } })} />
          </Row>
          <Row label={t('pg.settings.data_directory')}><span className="mono dim">{data.data_dir}</span><button className="btn sm" onClick={() => void invoke('open.dataDir')}>{t('pg.settings.open')}</button></Row>
          <Row label={t('pg.settings.diagnostics')} desc={t('pg.settings.health_collector_state_and_config')}><button className="btn" onClick={() => void invoke('export.diagnostics')}>{t('pg.settings.export_diagnostics_bundle')}</button></Row>
        </Card>
      )}
      {tab === 'security' && <SecurityTab data={data} update={update} nav={nav} />}
      {tab === 'gate' && <GateSettings c={c} update={update} />}
      {tab === 'custom' && <CustomAgentsTab agents={c.custom_agents} update={update} />}
      {tab === 'about' && (
        <Card title={t('pg.settings.about')}>
          <div style={{ display: 'flex', gap: 14, alignItems: 'center', marginBottom: 12 }}><Logo size={48} /><div><div style={{ fontSize: 17, fontWeight: 650 }}>{t('pg.settings.cortextrace')}</div><div className="dim">{t('pg.settings.version_line', { version: data.version, platform: data.platform })}</div><div className="dim">{t('pg.settings.device_id')} <span className="mono">{data.device_id}</span></div></div></div>
          <p className="dim">{t('pg.settings.local_first_observability_and_threat')}</p>
          <p className="dim">{t('pg.settings.third_party_components_and_their')}</p>
        </Card>
      )}
    </div>
  );
}

function SecurityTab({ data, update, nav }: { data: any; update: (p: unknown) => Promise<void>; nav: PageProps['nav'] }) {
  const secQ = useQuery<any>('security.status', null, { interval: 10_000 });
  const { data: sec, refetch } = secQ;
  if (!sec) return queryGate(secQ);
  const c = data.config;
  const i = sec.interfaces;
  const state = (enabled: boolean, listening: boolean) => !enabled
    ? <span className="dim">{t('pg.settings.off')}</span>
    : listening ? <span className="chip"><span className="dot" />{t('pg.settings.listening')}</span>
      : <span className="chip" style={{ color: 'var(--sev-high-text)' }}><span aria-hidden="true">!</span> {t('pg.settings.not_listening')}</span>;
  const remote = sec.audit.remote;
  const delivery = remote?.status ? t('pg.settings.delivery_line', { status: remote.status.status, sent: remote.status.sent, ago: fmtAgo(remote.status.at), detail: remote.status.detail ? ` (${remote.status.detail})` : '' }) : t('pg.settings.nothing_sent_yet');
  return (
    <>
      <Card title={t('pg.settings.interfaces')} sub={t('pg.settings.how_local_programs_can_reach')}>
        <Row label={t('pg.settings.loopback_tcp_api')} desc={`127.0.0.1:${i.tcp.port}. Hooks, OTLP and SDKs submit events here. Turning it off moves hooks to the user-only socket (macOS and Linux). Applies after a restart.`}>
          {state(i.tcp.enabled, i.tcp.listening)}<Switch label={t('pg.settings.loopback_tcp_api')} checked={c.api.tcp_enabled} onChange={(v) => void update({ api: { tcp_enabled: v } })} />
        </Row>
        <Row label={t('pg.settings.user_only_socket')} desc={<span className="mono">{i.socket.path}</span>}>
          {state(i.socket.enabled, i.socket.listening)}<Switch label={t('pg.settings.user_only_socket')} checked={c.api.socket_enabled} onChange={(v) => void update({ api: { socket_enabled: v } })} />
        </Row>
        <Row label={t('pg.settings.read_api')} desc={t('pg.settings.get_routes_for_headless_and')}>
          <Switch label={t('pg.settings.read_api')} checked={c.api.read_enabled} onChange={(v) => void update({ api: { read_enabled: v } })} /><span className="dim">{c.api.read_enabled ? t('pg.settings.on') : t('pg.settings.off_2')}</span>
        </Row>
        <Row label={t('pg.settings.control_api')} desc={t('pg.settings.approving_acknowledging_and_changing_settings')}>
          <span className="dim">{t('pg.settings.desktop_app_only')}</span>
        </Row>
        <Row label={t('pg.settings.tokens')} desc={t('pg.settings.rotated_on_every_launch')}><span className="dim" title={new Date(sec.token_issued_at).toISOString()}>Issued {fmtAgo(sec.token_issued_at)}</span></Row>
      </Card>
      <div style={{ height: 14 }} />
      <Card title={t('pg.settings.audit_log')} right={<button className="btn sm" onClick={() => nav('audit')}>{t('pg.settings.open_audit_log')}</button>}>
        <Row label={t('pg.settings.verification')}><VerifyBadge v={sec.audit.last_verify} /><span className="dim">{t('pg.settings.head_entry', { seq: sec.audit.head.seq })}</span></Row>
        <Row label={t('pg.settings.anchor_interval')} desc={t('pg.settings.how_often_the_chain_head')}>
          <NumberField value={c.audit.anchor_interval_s} min={10} max={3600} onCommit={(v) => void update({ audit: { anchor_interval_s: v } })} suffix="seconds · applies after restart" />
        </Row>
        <div className="section-title">{t('pg.settings.remote_anchor_receiver')}</div>
        <div className="dim" style={{ fontSize: 12.5, marginBottom: 6 }}>{t('pg.settings.optional_signed_write_once_copies')}</div>
        <Row label={t('pg.settings.device_id')} desc={t('pg.settings.random_id_of_this_installation')}>
          <span className="mono" style={{ userSelect: 'all' }}>{sec.device_id}</span>
        </Row>
        <Row label={t('pg.settings.device_token_file')} desc={t('pg.settings.json_file_with_device_id')}>
          <WebhookField value={c.audit.remote_anchor_token_file} placeholder={t('pg.settings.path_to_anchor_token_json')} onCommit={(v) => void update({ audit: { remote_anchor_token_file: v } })} />
        </Row>
        <Row label={t('pg.settings.receiver_key_fingerprint')} desc={t('pg.settings.sha_256_printed_at_provisioning')}>
          <WebhookField value={c.audit.remote_anchor_key_sha256} placeholder={t('pg.settings.64_hex_characters')} onCommit={(v) => void update({ audit: { remote_anchor_key_sha256: v?.toLowerCase() ?? null } })} />
        </Row>
        <Row label={t('pg.settings.receiver_url')} desc={t('pg.settings.https_url_of_the_anchor')}>
          <WebhookField value={c.audit.remote_anchor_url} placeholder="https://anchors.example.com" onCommit={(v) => void update({ audit: { remote_anchor_url: v } })} />
        </Row>
        {remote && <Row label={t('pg.settings.last_delivery')}><span className="dim">{delivery}</span></Row>}
      </Card>
      <div style={{ height: 14 }} />
      <Card title={t('pg.settings.recent_rejected_requests')} sub={t('pg.settings.last_50_since_launch_tokens')} flush>
        {!sec.rejected.length ? <Empty title={t('pg.settings.no_rejected_requests')}>{t('pg.settings.requests_refused_for_a_bad')}<p><button className="btn sm primary" onClick={() => nav('health')}>{t('cta.health_check')}</button></p></Empty> : (
          <table className="table">
            <thead><tr><th>{t('pg.settings.time')}</th><th>{t('pg.settings.via')}</th><th>{t('pg.settings.request')}</th><th>{t('pg.settings.status')}</th><th>{t('pg.settings.reason')}</th></tr></thead>
            <tbody>{sec.rejected.map((r: any, n: number) => (
              <tr key={n}><td title={new Date(r.ts).toISOString()}>{fmtDateTime(r.ts)}</td><td>{r.via}</td><td className="mono">{r.method} {r.path}</td><td className="num">{r.status}</td><td className="dim">{r.reason}</td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function WebhookField({ value, onCommit, placeholder = 'https://…' }: { value: string | null; onCommit: (v: string | null) => void; placeholder?: string }) {
  const [v, setV] = useState(value ?? '');
  return <input className="input" style={{ width: 380 }} value={v} placeholder={placeholder} onChange={(e) => setV(e.target.value)} onBlur={() => { const t = v.trim(); if ((t || null) !== value) onCommit(t || null); }} />;
}

function IntegrationsTab({ data, update }: { data: any; update: (p: unknown) => Promise<void> }) {
  const { data: integrations, refetch } = useQuery<any[]>('integrations', null);
  const [msg, setMsg] = useState<string | null>(null);
  const confirm = useConfirm();
  const toggle = async (i: any) => {
    try {
      const reason = i.installed ? await confirm.ask({ title: t('confirm.integration_remove_title', { name: i.adapter }), impact: [t('confirm.integration_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.remove') }) : undefined;
      if (reason === null) return;
      const r = await mutate<any>('integration.set', { adapter_id: i.adapter_id, integration_id: i.id, install: !i.installed, ...(reason ? { reason } : {}) });
      if (r) setMsg(`${i.label}: ${r.message}${r.backup ? ` (backup: ${r.backup})` : ''}`);
    } catch (e) {
      setMsg((e as Error).message);
    }
    await refetch();
  };
  return (
    <>
      {confirm.dialog}
      <Card title={t('pg.settings.agent_integrations')} sub={t('pg.settings.hooks_and_opentelemetry_give_full')}>
        <div className="dim" style={{ fontSize: 12.5, marginBottom: 8 }}>
          Enabling an integration edits that agent's own configuration file, after saving a backup next to it. Hooks call the local API with a write-only token and time out after 3 seconds; if Cortextrace is not running the agent continues normally. Restart the agent after changing integrations.
        </div>
        {msg && <div className="banner" style={{ margin: '0 0 10px' }}>{msg}</div>}
        {!data.api_port && <div className="banner warn" style={{ margin: '0 0 10px' }}>{t('pg.settings.the_local_api_is_not')}</div>}
        <table className="table">
          <thead><tr><th>{t('pg.settings.agent')}</th><th>{t('pg.settings.integration')}</th><th>{t('pg.settings.config_file')}</th><th>{t('pg.settings.status')}</th><th /></tr></thead>
          <tbody>
            {(integrations ?? []).map((i) => (
              <tr key={i.adapter_id + i.id}>
                <td><AgentChip type={i.adapter_id} /></td>
                <td>{i.kind === 'hooks' ? t('pg.settings.hooks') : t('pg.settings.opentelemetry')}</td>
                <td className="mono dim ellipsis" style={{ maxWidth: 300 }} title={i.file}>{i.file}</td>
                <td className="dim">{i.installed ? <span className="chip"><span className="dot" />{i.detail}</span> : i.detail}</td>
                <td style={{ textAlign: 'right' }}><button className={`btn sm ${i.installed ? '' : 'primary'}`} onClick={() => void toggle(i)}>{i.installed ? t('pg.settings.remove') : t('pg.settings.enable')}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <div style={{ height: 14 }} />
      <Card title={t('pg.settings.endpoints')} sub={t('pg.settings.for_any_agent_that_can')}>
        <Row label={t('pg.settings.local_api')} desc={t('pg.settings.bearer_token_authenticated_tokens_are')}><span className="mono">{data.api_port ? `http://127.0.0.1:${data.api_port}` : 'not listening'}</span></Row>
        <Row label={t('pg.settings.otlp_http_receiver')} desc={t('pg.settings.json_encoding_set_protocol_to')}>
          <span className="mono">{data.otlp_port ? `http://127.0.0.1:${data.otlp_port}` : 'not listening'}</span>
          <Switch label={t('pg.settings.otlp_receiver')} checked={data.config.monitoring.otlp.enabled} onChange={(v) => void update({ monitoring: { otlp: { enabled: v } } })} />
        </Row>
        <Row label={t('pg.settings.api_reference')} desc={t('pg.settings.openapi_3_1_document')}><span className="mono">{t('pg.settings.get_api_v2_openapi_json')}</span></Row>
      </Card>
    </>
  );
}

const CUSTOM_TEMPLATE = [{
  id: 'research-bot', name: 'Research Bot', process_names: ['research-bot'], command_line_regex: 'python.*research_bot\\.py', // i18n-ok: sample config data, not UI text
  config_paths: ['~/.research-bot/config.yaml'], telemetry: ['process', 'api'], event_mappings: { 'shell.run': 'command_execution', 'fs.write': 'file_modified' },
  capabilities: ['tool_calls'], policies: [],
}];

function CustomAgentsTab({ agents, update }: { agents: any[]; update: (p: unknown) => Promise<void> }) {
  const [text, setText] = useState(JSON.stringify(agents.length ? agents : [], null, 2));
  const [err, setErr] = useState<string | null>(null);
  return (
    <Card title={t('pg.settings.custom_agents')} sub={t('pg.settings.identify_in_house_or_unlisted')} right={<button className="btn sm" onClick={() => setText(JSON.stringify(CUSTOM_TEMPLATE, null, 2))}>{t('pg.settings.insert_example')}</button>}>
      <div className="dim" style={{ fontSize: 12.5, marginBottom: 8 }}>
        {t('pg.settings.each_entry_becomes_an_adapter')} <span className="mono">custom.&lt;id&gt;</span>{t('pg.settings.processes_matching_a_name_or')} <span className="mono">POST /v1/hooks/custom.&lt;id&gt;/&lt;event&gt;</span>; <span className="mono">{t('pg.settings.event_mappings')}</span> {t('pg.settings.translates_your_event_names_into')}
      </div>
      {agents.length === 0 && text === '[]' && <Empty title={t('pg.settings.no_custom_agents')}><p><button className="btn sm primary" onClick={() => setText(JSON.stringify(CUSTOM_TEMPLATE, null, 2))}>{t('cta.use_template')}</button></p></Empty>}
      <textarea className="input" style={{ width: '100%', minHeight: 360 }} value={text} onChange={(e) => { setText(e.target.value); setErr(null); }} spellCheck={false} aria-label={t('pg.settings.custom_agents_json')} />
      {err && <div className="banner warn" style={{ margin: '8px 0 0' }}>{err}</div>}
      <div style={{ marginTop: 8 }}><button className="btn primary" onClick={async () => { try { await update({ custom_agents: JSON.parse(text) }); } catch (e) { setErr((e as Error).message); } }}>{t('pg.settings.save_custom_agents')}</button></div>
    </Card>
  );
}

export function Onboarding({ cfg, done }: { cfg: any; done: () => Promise<void> }) {
  const [step, setStep] = useState(0);
  const { data: agents } = useQuery<any[]>('agents', null, { interval: 4000 });
  const { data: integrations, refetch } = useQuery<any[]>('integrations', null);
  const confirm = useConfirm();
  const [startOnLogin, setStartOnLogin] = useState(cfg.config.ui.start_on_login);
  // Personal default stays observe; asking before risky actions is recommended and one click away.
  const [askOnRisky, setAskOnRisky] = useState(false);
  const [selfTest, setSelfTest] = useState<{ ok: boolean; text: string } | null>(null);
  const found = (agents ?? []).filter((a) => a.installed || a.running);
  const relevant = (integrations ?? []).filter((i) => found.some((a) => a.agent_type === i.adapter_id));

  return (
    <div className="content" style={{ height: '100%' }}>
      {confirm.dialog}
      <div className="onboard">
        <div className="steps">{[0, 1, 2, 3].map((i) => <span key={i} className={i <= step ? 'on' : ''} />)}</div>
        {step === 0 && (
          <>
            <Logo size={52} />
            <h2 style={{ marginTop: 16 }}>{t('pg.settings.see_what_ai_agents_are')}</h2>
            <p>{t('pg.settings.cortextrace_discovers_coding_agents_and')}</p>
            <div className="check-list">
              {[
                [t('pg.settings.process_list'), t('pg.settings.names_and_command_lines_of')],
                [t('pg.settings.network_metadata_2'), t('pg.settings.remote_address_and_port_of')],
                [t('pg.settings.workspace_file_changes_2'), t('pg.settings.paths_and_sizes_of_files')],
                [t('pg.settings.agent_hooks_telemetry_opt_in'), t('pg.settings.tool_calls_commands_and_prompts')],
              ].map(([t, d]) => <div key={t} className="check-item"><span className="dot" style={{ marginTop: 5 }} /><div><strong>{t}</strong><div className="dim">{d}</div></div></div>)}
            </div>
            <p>{t('pg.settings.everything_stays_on_this_device_2')}</p>
            <button className="btn primary" onClick={() => setStep(1)}>{t('pg.settings.continue')}</button>
          </>
        )}
        {step === 1 && (
          <>
            <h2>{t('pg.settings.agents_found_on_this_machine')}</h2>
            <p>{t('pg.settings.detected_from_running_processes_and')}</p>
            <div className="check-list">
              {found.length === 0 && <div className="check-item"><div className="dim">{t('pg.settings.no_known_agents_detected_yet')}</div></div>}
              {found.map((a) => (
                <div key={a.agent_id} className="check-item" style={{ alignItems: 'center' }}>
                  <AgentChip type={a.agent_type} />
                  <span className="muted">{a.running ? 'running' : 'installed'}</span>
                  <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
                    {relevant.filter((i) => i.adapter_id === a.agent_type).map((i) => (
                      <button key={i.id} className={`btn sm ${i.installed ? '' : 'primary'}`} onClick={async () => { const reason = i.installed ? await confirm.ask({ title: t('confirm.integration_remove_title', { name: i.adapter }), impact: [t('confirm.integration_remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.remove') }) : undefined; if (reason === null) return; await mutate('integration.set', { adapter_id: i.adapter_id, integration_id: i.id, install: !i.installed, ...(reason ? { reason } : {}) }); await refetch(); }}>
                        {i.installed ? `✓ ${i.kind === 'hooks' ? t('pg.settings.hooks') : t('pg.settings.telemetry')} connected` : `Connect ${i.kind === 'hooks' ? 'hooks' : 'telemetry'}`}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 8 }}><button className="btn" onClick={() => setStep(0)}>{t('pg.settings.back')}</button><button className="btn primary" onClick={() => setStep(2)}>{t('pg.settings.continue')}</button></div>
          </>
        )}
        {step === 2 && (
          <>
            <h2>{t('pg.settings.background_monitoring')}</h2>
            <p>{t('pg.settings.closing_keeps_running', { place: t(navigator.platform.startsWith('Mac') ? 'pg.settings.menu_bar' : 'pg.settings.system_tray') })}</p>
            <div className="check-item" style={{ alignItems: 'center', marginBottom: 16 }}>
              <Switch label={t('pg.settings.start_at_login')} checked={startOnLogin} onChange={setStartOnLogin} /><div><strong>{t('pg.settings.start_at_login')}</strong><div className="dim">{t('pg.settings.recommended_so_agent_activity_is')}</div></div>
            </div>
            <div className="check-item" style={{ alignItems: 'center', marginBottom: 16 }} data-testid="onboard-gate">
              <Switch label={t('pg.settings.ask_before_risky_actions')} checked={askOnRisky} onChange={setAskOnRisky} /><div><strong>{t('pg.settings.ask_before_risky_actions')} <span className="badge">{t('pg.settings.recommended')}</span></strong><div className="dim">{t('pg.settings.commands_file_writes_and_network')}</div></div>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn" onClick={() => setStep(1)}>{t('pg.settings.back')}</button>
              <button className="btn primary" onClick={async () => { await invoke('config.update', { patch: { ui: { start_on_login: startOnLogin }, ...(askOnRisky ? { gate: { mode: 'ask_on_risky' } } : {}) } }); setStep(3); }}>{t('pg.settings.continue')}</button>
            </div>
          </>
        )}
        {step === 3 && (
          <>
            <h2>{t('settings.check_title')}</h2>
            <p>{t('settings.check_body')}{askOnRisky ? ` ${t('settings.check_approval')}` : ''} {t('settings.check_tail')}</p>
            {selfTest && <div className={`banner ${selfTest.ok ? '' : 'warn'}`} role="status">{selfTest.text}</div>}
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn" onClick={() => setStep(2)}>{t('settings.back')}</button>
              <button className="btn" disabled={selfTest?.ok} onClick={async () => { try { await invoke('selftest.run'); setSelfTest({ ok: true, text: t('settings.selftest_passed') }); } catch (e) { setSelfTest({ ok: false, text: ipcMessage(e) }); } }}>{t('onboarding.selftest')}</button>
              <button className="btn primary" onClick={() => void done()}>{t('settings.open_dashboard')}</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
