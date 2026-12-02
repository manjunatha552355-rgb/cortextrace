// Executive reports (item 61), desktop edition: a live preview and exports (Markdown, CSV data appendix, print to PDF)
// built from this device's data, with branding, PPTX and scheduled delivery to a folder. Email recipients and the history of
// sent reports need the fleet server (POST /v2/reports, /v2/report-schedules, WS-C) and are shown as unavailable.
import { useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { useQuery } from '../lib.ts';
import { Card, Segmented, Skeleton, StateView, saveFile, stamp, buildReport, reportMarkdown, reportCsv, reportHtml, reportPptx, resolveBranding, incidentStats, readableOn, textAccent, toBase64, REPORT_TYPES, t, supportId, type ReportType } from '../ui.tsx';
import { useLocalPosture } from './use-posture.ts';
import { ReportSettings } from './report-settings.tsx';

const DAY = 86400_000;
export function ReportsPage(_: PageProps) {
  const [type, setType] = useState<ReportType>('weekly');
  const days = REPORT_TYPES.find((x) => x.id === type)!.days;
  const [now] = useState(Date.now());
  const { posture, error, refetch } = useLocalPosture();
  const cfg = useQuery<any>('config.get', null, {});
  const alerts = useQuery<any[]>('alerts', { from: now - days * DAY }, {});
  const ov = useQuery<any>('overview', { from: now - days * DAY, to: now + 1000 }, {});
  const agents = useQuery<any[]>('agents', null, {});
  const denied = useQuery<{ items: any[] }>('gate.decisions', { decision: 'deny', limit: 500 }, {});
  const report = useMemo(() => {
    if (!posture || !alerts.data || !ov.data || !agents.data) return null;
    const inc = incidentStats(alerts.data);
    let history: { at: number; score: number }[] = [];
    try { history = (JSON.parse(localStorage.getItem('ct.posture.history') ?? '[]') as { at: number; score: number }[]).filter((h) => h.at >= now - days * DAY); } catch { /* no history */ }
    return buildReport({
      type, period: { from: now - days * DAY, to: now }, generated_at: now, posture, posture_trend: history, scope: t('report.scope_device'),
      incidents: inc,
      adoption: { agents: agents.data.length, sessions: ov.data.kpis.sessions, users: null }, shadow_ai: agents.data.filter((a) => a.trust !== 'trusted').length,
      blocked: (denied.data?.items ?? []).filter((x) => x.ts >= now - days * DAY).length,
    });
  }, [posture, alerts.data, ov.data, agents.data, denied.data, type, days, now]);

  if (error && !posture) return <StateView state={{ kind: 'error', message: error, support_id: supportId(error), onRetry: refetch }}>{null}</StateView>;
  if (!report) return <Skeleton rows={6} />;
  const brand = resolveBranding(cfg.data?.config.reports.branding);
  const name = `${type}-report-${stamp()}`;
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="toolbar no-print">
        <Segmented label={t('report.type')} value={type} onChange={setType} options={REPORT_TYPES.map((x) => ({ id: x.id, label: x.label }))} />
        <div className="grow" />
        <button className="btn sm" onClick={() => void saveFile(`${name}.md`, reportMarkdown(report), 'text/markdown')}>{t('report.md')}</button>
        <button className="btn sm" onClick={() => void saveFile(`${name}.csv`, reportCsv(report), 'text/csv')}>{t('report.csv')}</button>
        <button className="btn sm" onClick={() => void saveFile(`${name}.html`, reportHtml(report, brand), 'text/html')}>{t('report.html')}</button>
        <button className="btn sm" onClick={() => void saveFile(`${name}.pptx`, reportPptx(report, brand), 'application/vnd.openxmlformats-officedocument.presentationml.presentation')}>{t('report.pptx')}</button>
        <button className="btn sm primary" onClick={() => window.print()}>{t('report.pdf')}</button>
      </div>
      <div className="grid cols-3" style={{ alignItems: 'start' }}>
        <article className="report-preview span-2" aria-label={t('report.preview')}>
          <header className="report-head" style={{ background: brand.accent, color: readableOn(brand.accent) }}>{brand.logo && <img alt="" className="report-logo" src={`data:${brand.logo.mime};base64,${toBase64(brand.logo.data)}`} />}<h1 style={{ color: 'inherit' }}>{report.title}</h1><p className="meta" style={{ color: 'inherit', margin: 0 }}>{report.scope} · {report.period}</p></header>
          {report.sections.map((s) => <section key={s.heading}><h2 style={{ color: textAccent(brand.accent), borderBottomColor: brand.accent }}>{s.heading}</h2><ul>{s.lines.map((l) => <li key={l}>{l}</li>)}</ul></section>)}
        </article>
        <div className="grid no-print" style={{ gap: 14 }}>
          <ReportSettings />
          <Card title={t('report.schedule')} sub={t('report.needs_fleet')}><p className="dim" style={{ margin: 0 }}>{t('report.schedule_body')}</p></Card>
          <Card title={t('report.never')}><p className="dim" style={{ margin: 0 }}>{t('report.never_body')}</p></Card>
        </div>
      </div>
    </div>
  );
}
