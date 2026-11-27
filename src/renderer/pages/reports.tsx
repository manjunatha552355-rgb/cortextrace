// Executive reports (item 61), desktop edition: a live preview and exports (Markdown, CSV data appendix, print to PDF)
// built from this device's data. PPTX, scheduled email delivery, branding and recipients need the fleet server
// (POST /v2/reports, /v2/report-schedules, WS-C) and are shown as unavailable here instead of as dead controls.
import { useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { useQuery } from '../lib.ts';
import { Card, Segmented, Skeleton, StateView, saveFile, stamp, buildReport, reportMarkdown, reportCsv, reportHtml, REPORT_TYPES, t, supportId, type ReportType } from '../ui.tsx';
import { useLocalPosture } from './use-posture.ts';

const DAY = 86400_000;
const median = (xs: number[]) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2; };

export function ReportsPage(_: PageProps) {
  const [type, setType] = useState<ReportType>('weekly');
  const days = REPORT_TYPES.find((x) => x.id === type)!.days;
  const [now] = useState(Date.now());
  const { posture, error, refetch } = useLocalPosture();
  const alerts = useQuery<any[]>('alerts', { from: now - days * DAY }, {});
  const ov = useQuery<any>('overview', { from: now - days * DAY, to: now + 1000 }, {});
  const agents = useQuery<any[]>('agents', null, {});
  const denied = useQuery<{ items: any[] }>('gate.decisions', { decision: 'deny', limit: 500 }, {});
  const report = useMemo(() => {
    if (!posture || !alerts.data || !ov.data || !agents.data) return null;
    const groups = new Map<string, any[]>();
    for (const a of alerts.data) (groups.get(a.incident_id) ?? groups.set(a.incident_id, []).get(a.incident_id)!).push(a);
    const by: Record<string, number> = {};
    const resp: number[] = [];
    for (const g of groups.values()) {
      const top = g.reduce((x, y) => (['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(y.severity) > ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(x.severity) ? y : x));
      by[top.severity] = (by[top.severity] ?? 0) + 1;
      const acked = g.filter((a) => a.acked_at).map((a) => a.acked_at as number);
      if (acked.length) resp.push((Math.min(...acked) - Math.min(...g.map((a) => a.first_ts))) / 60_000);
    }
    let history: { at: number; score: number }[] = [];
    try { history = (JSON.parse(localStorage.getItem('ct.posture.history') ?? '[]') as { at: number; score: number }[]).filter((h) => h.at >= now - days * DAY); } catch { /* no history */ }
    const m = median(resp);
    return buildReport({
      type, period: { from: now - days * DAY, to: now }, generated_at: now, posture, posture_trend: history, scope: 'This device',
      incidents: { total: groups.size, by_severity: by, median_response_minutes: m == null ? null : Math.round(m) },
      adoption: { agents: agents.data.length, sessions: ov.data.kpis.sessions, users: null }, shadow_ai: agents.data.filter((a) => a.trust !== 'trusted').length,
      blocked: (denied.data?.items ?? []).filter((x) => x.ts >= now - days * DAY).length,
    });
  }, [posture, alerts.data, ov.data, agents.data, denied.data, type, days, now]);

  if (error && !posture) return <StateView state={{ kind: 'error', message: error, support_id: supportId(error), onRetry: refetch }}>{null}</StateView>;
  if (!report) return <Skeleton rows={6} />;
  const name = `${type}-report-${stamp()}`;
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="toolbar no-print">
        <Segmented label="Report type" value={type} onChange={setType} options={REPORT_TYPES.map((x) => ({ id: x.id, label: x.label }))} />
        <div className="grow" />
        <button className="btn sm" onClick={() => void saveFile(`${name}.md`, reportMarkdown(report), 'text/markdown')}>{t('report.md')}</button>
        <button className="btn sm" onClick={() => void saveFile(`${name}.csv`, reportCsv(report), 'text/csv')}>{t('report.csv')}</button>
        <button className="btn sm" onClick={() => void saveFile(`${name}.html`, reportHtml(report), 'text/html')}>Print layout (HTML)</button>
        <button className="btn sm primary" onClick={() => window.print()}>{t('report.pdf')}</button>
      </div>
      <div className="grid cols-3" style={{ alignItems: 'start' }}>
        <article className="report-preview span-2" aria-label={t('report.preview')}>
          <h1>{report.title}</h1><p className="meta">{report.scope} · {report.period}</p>
          {report.sections.map((s) => <section key={s.heading}><h2>{s.heading}</h2><ul>{s.lines.map((l) => <li key={l}>{l}</li>)}</ul></section>)}
        </article>
        <div className="grid no-print" style={{ gap: 14 }}>
          <Card title={t('report.schedule')} sub="needs the fleet server"><p className="dim" style={{ margin: 0 }}>Scheduled delivery by email or shared drive, PowerPoint (PPTX) export, tenant branding and the history of sent reports are part of the fleet server (items 61 and 14). On this device you can export the report now.</p></Card>
          <Card title="What the report never contains"><p className="dim" style={{ margin: 0 }}>Raw commands, file contents, secrets or personal data. Only counts, rule names and plain-language lines.</p></Card>
        </div>
      </div>
    </div>
  );
}
