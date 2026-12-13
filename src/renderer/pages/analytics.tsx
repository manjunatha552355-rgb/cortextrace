import { HealthCheck } from './health-check.tsx';
import { useMemo } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, seriesColor, agentName, fmtDuration, fmtNum, fmtAgo, DIM_LABEL, TYPE_LABEL, SEVERITIES } from '../lib.ts';
import { openRow, Card, Stat, SevBadge, AgentChip, RiskMeter, t, queryGate, useConfirm } from '../ui.tsx';
import { StackedColumns, BarList, Heatmap, Histogram } from '../charts.tsx';
import type { Severity } from '../../core/schema.ts';

const DAYS = [t('pg.analytics.sun'), t('pg.analytics.mon'), t('pg.analytics.tue'), t('pg.analytics.wed'), t('pg.analytics.thu'), t('pg.analytics.fri'), t('pg.analytics.sat')];

function categorize(cmd: string) {
  const bin = cmd.trim().replace(/^(sudo|env)\s+/, '').split(/\s+/)[0]?.split(/[\\/]/).pop()?.toLowerCase().replace(/\.exe$/, '') ?? '';
  if (/^(git|gh|hg|svn)$/.test(bin)) return t('pg.analytics.version_control');
  if (/^(npm|pnpm|yarn|bun|pip3?|uv|cargo|go|gem|brew|apt|apt-get|dnf|choco|winget|poetry)$/.test(bin)) return t('pg.analytics.package_build');
  if (/^(pytest|jest|vitest|mocha|tsc|eslint|ruff|mypy|make|gradle|mvn|dotnet)$/.test(bin)) return t('pg.analytics.test_lint');
  if (/^(ls|dir|cat|type|head|tail|find|rg|grep|sed|awk|wc|tree|pwd|echo|cd|mkdir|cp|mv|rm|touch|less|more)$/.test(bin)) return t('pg.analytics.filesystem_text');
  if (/^(curl|wget|ssh|scp|rsync|nc|ping|dig|nslookup|iwr|invoke-webrequest)$/.test(bin)) return t('pg.analytics.network');
  if (/^(docker|kubectl|helm|terraform|aws|gcloud|az)$/.test(bin)) return t('pg.analytics.cloud_containers');
  if (/^(python\d?|node|deno|ruby|perl|bash|sh|zsh|pwsh|powershell|cmd)$/.test(bin)) return t('pg.analytics.interpreters_shells');
  return t('pg.analytics.other');
}

export function AnalyticsPage({ from, to, nav }: PageProps) {
  const aq = useQuery<any>('analytics', { from, to });
  const a = aq.data;
  const offsetHours = -new Date().getTimezoneOffset() / 60;
  const heat = useMemo(() => {
    const m = new Map<string, number>();
    for (const c of a?.hour_of_week ?? []) {
      let hour = c.hour + offsetHours;
      let dow = c.dow;
      if (hour < 0) { hour += 24; dow = (dow + 6) % 7; }
      if (hour >= 24) { hour -= 24; dow = (dow + 1) % 7; }
      const k = `${dow}:${Math.floor(hour)}`;
      m.set(k, (m.get(k) ?? 0) + c.n);
    }
    return m;
  }, [a, offsetHours]);
  const categories = useMemo(() => {
    const m = new Map<string, number>();
    for (const c of a?.command_binaries ?? []) m.set(categorize(c.key ?? ''), (m.get(categorize(c.key ?? '')) ?? 0) + c.n);
    return [...m.entries()].map(([key, n]) => ({ key, n })).sort((x, y) => y.n - x.n);
  }, [a]);
  if (!a) return queryGate(aq, 6);
  const durations = a.session_durations.map((s: any) => s.d).filter((d: number) => d > 0);
  const totalEvents = a.agent_compare.reduce((s: number, r: any) => s + r.events, 0);

  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="stats">
        <Stat label={t('pg.analytics.events')} value={fmtNum(totalEvents)} />
        <Stat label={t('pg.analytics.agent_types_active')} value={a.agent_compare.length} />
        <Stat label={t('pg.analytics.sessions_started')} value={a.session_durations.length} />
        <Stat label={t('pg.analytics.median_session')} value={durations.length ? fmtDuration([...durations].sort((x: number, y: number) => x - y)[Math.floor(durations.length / 2)]) : '—'} />
      </div>
      <div className="grid cols-2">
        <Card title={t('pg.analytics.agent_usage_trend')}><StackedColumns data={a.by_agent} from={from} to={to} bucketMs={a.bucket_ms} color={seriesColor} label={agentName} /></Card>
        <Card title={t('pg.analytics.activity_by_type')}><StackedColumns data={a.by_type} from={from} to={to} bucketMs={a.bucket_ms} color={(t) => seriesColor(t, 'type')} label={(t) => TYPE_LABEL[t] ?? t} /></Card>
      </div>
      <Card title={t('pg.analytics.agent_comparison')}>
        <table className="table">
          <thead><tr><th>{t('pg.analytics.agent')}</th><th>{t('pg.analytics.events')}</th><th>{t('pg.analytics.sessions')}</th><th>{t('pg.analytics.commands')}</th><th>{t('pg.analytics.file_changes')}</th><th>{t('pg.analytics.mcp_calls')}</th><th>{t('pg.analytics.detections')}</th><th style={{ width: 150 }}>{t('pg.analytics.peak_event_risk')}</th></tr></thead>
          <tbody>
            {a.agent_compare.map((r: any) => (
              <tr key={r.agent_type} {...openRow(() => nav('timeline', { agent_type: r.agent_type }))}>
                <td><AgentChip type={r.agent_type} /></td><td className="num">{fmtNum(r.events)}</td><td className="num">{r.sessions}</td><td className="num">{fmtNum(r.commands)}</td>
                <td className="num">{fmtNum(r.file_changes)}</td><td className="num">{fmtNum(r.mcp)}</td><td className="num">{fmtNum(r.detections)}</td><td><RiskMeter score={r.max_risk} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <div className="grid cols-3">
        <Card title={t('pg.analytics.risk_trend')} sub={t('pg.analytics.detections_by_dimension')} className="span-2">
          <StackedColumns data={a.risk_trend} from={from} to={to} bucketMs={a.bucket_ms} height={170} color={(d) => seriesColor(d, 'dimension')} label={(d) => DIM_LABEL[d] ?? d} />
        </Card>
        <Card title={t('pg.analytics.threat_frequency')} sub={t('pg.analytics.top_rules')}>
          <BarList items={a.top_rules.map((r: any) => ({ key: r.rule_id, n: r.n, extra: <SevBadge s={SEVERITIES[r.severity] as Severity} /> }))}
            render={(id) => <span style={{ fontFamily: 'system-ui' }}>{a.top_rules.find((r: any) => r.rule_id === id)?.rule_name}</span>} onClick={(r) => nav('threats', { rule: r })} />
        </Card>
      </div>
      <div className="grid cols-3">
        <Card title={t('pg.analytics.activity_by_time')} sub={t('pg.analytics.local_time_hour_of_week')} className="span-2">
          <Heatmap cells={heat} rows={7} cols={24} rowLabel={(r) => DAYS[r]!} colLabel={(c) => String(c).padStart(2, '0')} />
        </Card>
        <Card title={t('pg.analytics.command_categories')}><BarList items={categories} /></Card>
      </div>
      <div className="grid cols-3">
        <Card title={t('pg.analytics.session_duration')} sub={t('pg.analytics.log_scale')}><Histogram values={durations} fmt={(v) => fmtDuration(v)} /></Card>
        <Card title={t('pg.analytics.workspace_activity')}>
          <BarList items={a.workspaces.map((w: any) => ({ key: w.key, n: w.n, extra: <span className="muted" style={{ fontSize: 11.5 }}>{t('pg.analytics.n_sessions', { n: w.sessions })}</span> }))} />
        </Card>
        <Card title={t('pg.analytics.behavioral_baselines')} sub={t('pg.analytics.events_per_active_minute')}>
          {a.baselines.length === 0 ? <div className="muted">{t('pg.analytics.baselines_build_after_30_active')}</div> : (
            <table className="table">
              <thead><tr><th>{t('pg.analytics.agent')}</th><th>{t('pg.analytics.mean')}</th><th>σ</th><th>{t('pg.analytics.samples')}</th></tr></thead>
              <tbody>{a.baselines.map((b: any) => <tr key={b.agent_type + b.metric}><td><AgentChip type={b.agent_type} /></td><td className="num">{b.mean.toFixed(1)}</td><td className="num">{Math.sqrt(b.var).toFixed(1)}</td><td className="num">{b.n}{b.n < 30 && <span className="muted"> {t('pg.analytics.learning')}</span>}</td></tr>)}</tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}

export function HealthPage({ nav }: PageProps) {
  const sq = useQuery<any>('system', null, { interval: 3000 });
  const confirm = useConfirm();
  const { data: s, refetch } = sq;
  if (!s) return queryGate(sq, 6);
  const c = s.metrics.counters;
  const lat = s.metrics.latency;
  const samples = s.samples as any[];
  const align = (ts: number) => Math.floor(ts / 10_000) * 10_000;
  const eventSeries = samples.map((x) => ({ bucket: align(x.ts), series: 'events stored', n: x.events }));
  const dropSeries = samples.filter((x) => x.dropped).map((x) => ({ bucket: align(x.ts), series: 'dropped', n: x.dropped }));
  const first = Math.min(samples[0]?.ts ?? Date.now(), Date.now() - 600_000);
  const p = (name: string) => (lat[name] ? `${lat[name].p50.toFixed(1)} / ${lat[name].p95.toFixed(1)} ms` : '—');

  return (
    <div className="grid" style={{ gap: 14 }}>
      {confirm.dialog}
      <HealthCheck nav={nav} />
      <div className="stats">
        <Stat label={t('pg.analytics.events_stored')} value={fmtNum(c['events.stored'] ?? 0)} hint={`${fmtNum(c['events.received'] ?? 0)} received`} />
        <Stat label={t('pg.analytics.dropped')} value={fmtNum(c['events.dropped'] ?? 0)} hint={t('pg.analytics.backpressure_failed_batches')} tone={c['events.dropped'] ? 'HIGH' : undefined} />
        <Stat label={t('pg.analytics.deduplicated')} value={fmtNum(c['events.deduplicated'] ?? 0)} hint={t('pg.analytics.hook_otlp_process_overlap')} />
        <Stat label={t('pg.analytics.queue_depth')} value={`${s.queue.depth}`} hint={`limit ${fmtNum(s.queue.limit)}`} />
        <Stat label={t('pg.analytics.cpu')} value={`${s.metrics.cpu_percent}%`} hint={t('pg.analytics.engine_process')} />
        <Stat label={t('pg.analytics.memory')} value={`${s.metrics.rss_mb} MB`} hint={`heap ${s.metrics.heap_mb} MB`} />
        <Stat label={t('pg.analytics.database')} value={`${s.database.size_mb} MB`} hint={`${fmtNum(s.database.events)} events`} tone={s.database.ok ? undefined : 'CRITICAL'} />
        <Stat label={t('pg.analytics.uptime')} value={fmtDuration(s.metrics.uptime_ms)} />
      </div>
      <div className="grid cols-2">
        <Card title={t('pg.analytics.ingestion')} sub={t('pg.analytics.events_stored_per_10_s')}>
          <StackedColumns data={[...eventSeries, ...dropSeries]} from={first} to={Date.now()} bucketMs={10_000} height={150} order={['events stored', 'dropped']}
            color={(k) => (k === 'dropped' ? 'var(--sev-critical)' : 'var(--s1)')} />
        </Card>
        <Card title={t('pg.analytics.latency')} sub={t('pg.analytics.p50_p95')}>
          <dl className="kv" style={{ gridTemplateColumns: '200px 1fr' }}>
            <dt>{t('pg.analytics.pipeline_batch')}</dt><dd className="num">{p('pipeline.batch')}</dd>
            <dt>{t('pg.analytics.detection_per_batch')}</dt><dd className="num">{p('detection.batch')}</dd>
            <dt>{t('pg.analytics.database_write_per_batch')}</dt><dd className="num">{p('storage.batch')}</dd>
            <dt>{t('pg.analytics.api_request')}</dt><dd className="num">{p('api.request')}</dd>
            <dt>{t('pg.analytics.process_snapshot')}</dt><dd className="num">{p('collector.process')}</dd>
            <dt>{t('pg.analytics.network_snapshot')}</dt><dd className="num">{p('collector.network')}</dd>
          </dl>
        </Card>
      </div>
      <Card title={t('pg.analytics.collectors')} right={<span className="muted">{s.paused ? 'monitoring paused' : ''}</span>}>
        <table className="table">
          <thead><tr><th>{t('pg.analytics.collector')}</th><th>{t('pg.analytics.state')}</th><th>{t('pg.analytics.runs')}</th><th>{t('pg.analytics.failures')}</th><th>{t('pg.analytics.last_run')}</th><th>{t('pg.analytics.duration')}</th><th>{t('pg.analytics.last_error')}</th></tr></thead>
          <tbody>
            {s.collectors.map((col: any) => (
              <tr key={col.name}>
                <td>{col.name}</td>
                <td><span className="chip"><span className={`dot ${col.state === 'degraded' ? 'degraded' : col.state === 'running' ? '' : 'paused'}`} />{col.state}</span></td>
                <td className="num">{col.runs}</td><td className="num">{col.failures}</td><td className="dim">{fmtAgo(col.last_run_at)}</td>
                <td className="num">{col.last_duration_ms != null ? `${col.last_duration_ms} ms` : '—'}</td><td className="mono dim ellipsis" style={{ maxWidth: 360 }}>{col.last_error ?? '—'}</td>
              </tr>
            ))}
            {s.collectors.length === 0 && <tr><td colSpan={7} className="muted">{t('pg.analytics.os_collectors_disabled_ingest_only')}</td></tr>}
          </tbody>
        </table>
        {s.watched_workspaces.length > 0 && <><div className="section-title">{t('pg.analytics.watched_workspaces')}</div><div className="mono dim">{s.watched_workspaces.join('\n')}</div></>}
      </Card>
      <div className="grid cols-2">
        <Card title={t('pg.analytics.agent_adapters')}>
          <table className="table">
            <thead><tr><th>{t('pg.analytics.adapter')}</th><th>{t('pg.analytics.capabilities')}</th><th>{t('pg.analytics.events')}</th><th>{t('pg.analytics.errors')}</th><th>{t('pg.analytics.last_event')}</th></tr></thead>
            <tbody>
              {s.adapters.map((ad: any) => (
                <tr key={ad.id}>
                  <td>{ad.display_name}{ad.custom && <span className="badge" style={{ marginLeft: 6 }}>{t('pg.analytics.custom')}</span>}</td>
                  <td className="dim" style={{ fontSize: 11.5 }}>{ad.capabilities.join(', ')}</td>
                  <td className="num">{ad.events}</td>
                  <td className="num" title={ad.last_error ?? ''}>{ad.errors ? <span className="badge sev sev-HIGH">{t('pg.analytics.errors_badge', { n: ad.errors })}</span> : 0}</td>
                  <td className="dim">{fmtAgo(ad.last_event_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title={t('pg.analytics.database_maintenance')} right={<>
          <button className="btn sm" onClick={async () => { await invoke('maintenance.integrity'); await refetch(); }}>{t('pg.analytics.check_integrity')}</button>
          <button className="btn sm" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.retention_title'), impact: [t('confirm.retention_impact')], typedConfirmation: 'DELETE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.delete_now') }); if (reason == null) return; await invoke('maintenance.retention', { reason }); await refetch(); }}>{t('pg.analytics.apply_retention')}</button>
          <button className="btn sm" onClick={() => void invoke('export.diagnostics')}>{t('pg.analytics.export_diagnostics')}</button>
        </>}>
          <dl className="kv">
            <dt>{t('pg.analytics.integrity')}</dt><dd>{s.database.ok ? 'OK' : <span className="badge sev sev-CRITICAL">{s.database.detail}</span>}</dd>
            <dt>{t('pg.analytics.rows')}</dt><dd className="num">{t('pg.analytics.rows_line', { events: fmtNum(s.database.events), sessions: fmtNum(s.database.sessions), detections: fmtNum(s.database.detections), alerts: fmtNum(s.database.alerts) })}</dd>
            <dt>{t('pg.analytics.data_directory')}</dt><dd className="mono">{s.data_dir} <button className="btn sm" onClick={() => void invoke('open.dataDir')}>{t('pg.analytics.open')}</button></dd>
            <dt>{t('pg.analytics.platform')}</dt><dd>{t('pg.analytics.platform_line', { platform: s.platform, node: s.node, electron: s.electron ? ` · Electron ${s.electron}` : '', cpus: s.host.cpus, memory: s.host.memory_gb })}</dd>
            <dt>{t('pg.analytics.api_requests')}</dt><dd className="num">{fmtNum(c['api.requests'] ?? 0)} {t('pg.analytics.api_errors', { a: c['api.status_401'] ?? 0, b: c['api.status_429'] ?? 0 })}</dd>
          </dl>
        </Card>
      </div>
      <Card title={t('pg.analytics.diagnostic_log')} sub={t('pg.analytics.most_recent_100_entries')}>
        <div style={{ maxHeight: 300, overflow: 'auto' }}>
          {[...s.logs].reverse().map((l: any, i: number) => (
            <div key={i} className="mono" style={{ display: 'grid', gridTemplateColumns: '90px 50px 110px 1fr', gap: 8, padding: '2px 0', color: l.level === 'error' ? 'var(--sev-critical)' : l.level === 'warn' ? 'var(--text)' : 'var(--text-2)' }}>
              <span className="muted">{new Date(l.ts).toLocaleTimeString()}</span><span>{l.level}</span><span>{l.component}</span><span>{l.msg}</span>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
