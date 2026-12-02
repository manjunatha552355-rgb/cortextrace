import { useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { useQuery, useStream, seriesColor, agentName, fmtNum, fmtTimeMs, TYPE_LABEL, SEVERITIES, sevRank, type EventRow } from '../lib.ts';
import { Card, Stat, SevBadge, AgentChip, EventInspector, VirtualList, SearchInput, Segmented, Empty, t } from '../ui.tsx';
import { StackedColumns, BarList } from '../charts.tsx';
import type { Severity } from '../../core/schema.ts';

export function OverviewPage({ nav, from, to }: PageProps) {
  const { data: o, error } = useQuery<any>('overview', { from, to });
  if (error) return <Empty title={t('pg.overview.could_not_load_overview')}>{error}</Empty>;
  if (!o) return <div className="muted">{t('pg.overview.loading')}</div>;
  const k = o.kpis;
  const riskOrder = ['critical', 'high', 'medium', 'low', 'none'];
  const riskItems = riskOrder.map((r) => ({ key: r, n: o.risk_distribution[r] ?? 0 })).filter((x) => x.n > 0);
  const sevData = o.severity_series.map((d: any) => ({ ...d, series: SEVERITIES[d.series as number] }));
  const noData = k.events === 0;

  return (
    <div className="grid" style={{ gap: 14 }}>
      {noData && (
        <div className="card"><div className="card-b" style={{ display: 'flex', gap: 14, alignItems: 'center' }}>
          <div style={{ flex: 1 }}>
            <strong>{t('pg.overview.no_agent_activity_in_this')}</strong>
            <div className="dim">{t('pg.overview.process_discovery_runs_automatically_for')}</div>
          </div>
          <button className="btn primary" onClick={() => nav('settings', { tab: 'integrations' })}>{t('pg.overview.connect_agents')}</button>
        </div></div>
      )}
      <div className="stats">
        <Stat label={t('pg.overview.active_agents')} value={k.active_agents} hint={`${k.known_agents} known`} onClick={() => nav('agents')} />
        <Stat label={t('pg.overview.active_sessions')} value={k.active_sessions} hint={`${fmtNum(k.sessions)} in range`} onClick={() => nav('sessions')} />
        <Stat label={t('pg.overview.events_min')} value={k.events_per_minute} hint={`${fmtNum(k.events)} total`} onClick={() => nav('live')} />
        <Stat label={t('pg.overview.commands')} value={fmtNum(k.commands)} onClick={() => nav('commands')} />
        <Stat label={t('pg.overview.file_changes')} value={fmtNum(k.files_modified)} onClick={() => nav('files')} />
        <Stat label={t('pg.overview.tool_calls')} value={fmtNum(k.tools)} onClick={() => nav('tools')} />
        <Stat label={t('pg.overview.mcp_calls')} value={fmtNum(k.mcp_calls)} onClick={() => nav('mcp')} />
        <Stat label={t('pg.overview.network_connections')} value={fmtNum(k.network)} onClick={() => nav('network')} />
        <Stat label={t('pg.overview.detections')} value={fmtNum(k.detections)} hint={`${k.open_alerts} open alerts`} onClick={() => nav('threats')} />
        <Stat label={t('pg.overview.critical_high')} value={`${k.critical} / ${k.high}`} tone={k.critical ? 'CRITICAL' : k.high ? 'HIGH' : undefined} onClick={() => nav('threats')} />
      </div>

      <div className="grid cols-3">
        <Card title={t('pg.overview.activity_by_agent')} sub={t('pg.overview.events_per_interval')} className="span-2">
          <StackedColumns data={o.activity} from={from} to={to} bucketMs={o.range.bucket_ms} color={seriesColor} label={agentName}
            onBucketClick={(b) => nav('timeline', { from: String(b), to: String(b + o.range.bucket_ms) })} />
        </Card>
        <Card title={t('pg.overview.session_risk')} sub={t('pg.overview.sessions_in_range')}>
          {riskItems.length ? (
            <BarList items={riskItems} onClick={() => nav('sessions')}
              color={(key) => key === 'none' ? 'var(--axis)' : `var(--sev-${key})`}
              render={(key) => <span className="chip" style={{ fontFamily: 'system-ui' }}><span className="swatch" style={{ background: key === 'none' ? 'var(--axis)' : `var(--sev-${key})` }} />{key === 'none' ? t('pg.overview.no_risk') : key[0]!.toUpperCase() + key.slice(1)}</span>} />
          ) : <div className="muted">{t('pg.overview.no_sessions')}</div>}
          <div className="section-title">{t('pg.overview.agents')}</div>
          <BarList items={o.agent_distribution} onClick={(t) => nav('timeline', { agent_type: t })} color={seriesColor} render={(t) => <span style={{ fontFamily: 'system-ui' }}>{agentName(t)}</span>} />
        </Card>
      </div>

      <div className="grid cols-3">
        <Card title={t('pg.overview.security_detections')} sub={t('pg.overview.by_severity')} className="span-2">
          {sevData.length ? <StackedColumns data={sevData} from={from} to={to} bucketMs={o.range.bucket_ms} height={150} order={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']}
            color={(s) => `var(--sev-${s.toLowerCase()})`} label={(s) => s} onBucketClick={() => nav('threats')} /> : <div className="muted" style={{ padding: 20 }}>{t('pg.overview.no_detections_in_range')}</div>}
        </Card>
        <Card title={t('pg.overview.top_detection_rules')}>
          <BarList items={o.detection_counts.filter((d: any) => d.severity > 0).slice(0, 8).map((d: any) => ({ key: d.rule_id, n: d.n, extra: <SevBadge s={SEVERITIES[d.severity] as Severity} /> }))}
            onClick={(r) => nav('threats', { rule: r })} render={(r) => <span style={{ fontFamily: 'system-ui' }}>{o.detection_counts.find((d: any) => d.rule_id === r)?.rule_name}</span>} />
        </Card>
      </div>

      <div className="grid cols-3">
        <Card title={t('pg.overview.top_commands')}><BarList items={o.top_commands.slice(0, 10)} onClick={(c) => nav('commands', { search: c })} /></Card>
        <Card title={t('pg.overview.top_tools')}><BarList items={o.top_tools.slice(0, 10)} onClick={(t) => nav('tools', { search: t })} /></Card>
        <Card title={t('pg.overview.top_workspaces')}><BarList items={o.top_workspaces.slice(0, 10)} onClick={(w) => nav('timeline', { search: '', workspace: w })} /></Card>
      </div>
      <Card title={t('pg.overview.event_types')} sub={t('pg.overview.in_range')}>
        <BarList items={o.type_distribution.slice(0, 14)} onClick={(t) => nav('timeline', { types: t })} render={(t) => <span style={{ fontFamily: 'system-ui' }}>{TYPE_LABEL[t] ?? t}</span>} />
      </Card>
    </div>
  );
}
