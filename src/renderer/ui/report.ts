// Executive report model (item 61): contents built from posture factors and incident/adoption counts, rendered as
// Markdown, a CSV data appendix and a print-ready HTML page (PDF = the system print dialog "save as PDF").
// Reports never contain raw commands or personal data: only counts, rule names and plain-language lines.
// Pure TypeScript. PPTX and scheduled delivery are server-side (WS-C, POST /v2/reports).
import { csvCell } from './export.ts';
import { band, type Posture } from './posture.ts';

export const REPORT_TYPES = [
  { id: 'weekly', label: 'Weekly security summary', days: 7 },
  { id: 'monthly', label: 'Monthly AI risk and usage', days: 30 },
  { id: 'quarterly', label: 'Quarterly board summary', days: 90 },
  { id: 'compliance', label: 'Compliance status', days: 90 },
  { id: 'postmortem', label: 'Incident post-mortem', days: 7 },
] as const;
export type ReportType = (typeof REPORT_TYPES)[number]['id'];

export interface ReportInput {
  type: ReportType; period: { from: number; to: number }; generated_at: number;
  posture: Posture; posture_trend: { at: number; score: number }[];
  incidents: { total: number; by_severity: Record<string, number>; median_response_minutes: number | null };
  adoption: { agents: number; sessions: number; users: number | null };
  shadow_ai: number; blocked: number;
  /** tenant name or "This device" */
  scope: string;
}

export interface Report { title: string; scope: string; period: string; no_activity: boolean; sections: { heading: string; lines: string[] }[]; appendix: string[][] }

const day = (ts: number) => new Date(ts).toISOString().slice(0, 10);

export function buildReport(i: ReportInput): Report {
  const type = REPORT_TYPES.find((x) => x.id === i.type)!;
  const b = band(i.posture.score);
  const first = i.posture_trend[0];
  const trend = first ? `${i.posture.score - first.score >= 0 ? 'up' : 'down'} ${Math.abs(i.posture.score - first.score)} points since ${day(first.at)}` : 'no earlier history to compare with';
  const noActivity = i.incidents.total === 0 && i.adoption.sessions === 0 && i.blocked === 0;
  const sev = Object.entries(i.incidents.by_severity).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s.toLowerCase()}`).join(', ');
  const sections: Report['sections'] = [
    { heading: 'Posture', lines: [`Posture score ${i.posture.score} of 100: ${b.label}. The score is ${trend}.`] },
    { heading: 'Top risks', lines: i.posture.factors.length ? i.posture.factors.slice(0, 5).map((f) => `${f.label} (costs ${f.lost} points).`) : ['Nothing is costing points right now.'] },
    { heading: 'Incidents and response', lines: [i.incidents.total ? `${i.incidents.total} incidents (${sev}).` : 'No incidents in this period.', i.incidents.median_response_minutes != null ? `Median time to respond: ${i.incidents.median_response_minutes} minutes.` : 'Response time is not available for this period.'] },
    { heading: 'Adoption', lines: [`${i.adoption.agents} agents and ${i.adoption.sessions} sessions${i.adoption.users != null ? ` from ${i.adoption.users} people` : ''}.`, `${i.shadow_ai} agents or tools are not yet approved (shadow AI).`] },
    { heading: 'Recommendations', lines: i.posture.factors.length ? i.posture.factors.slice(0, 3).map((f) => `${f.fix.label}: ${f.label.toLowerCase()}.`) : ['Keep the current settings and review again next period.'] },
  ];
  if (noActivity) sections.unshift({ heading: 'Summary', lines: ['No activity in this period.'] });
  const appendix = [['metric', 'value'], ['posture_score', String(i.posture.score)], ['posture_band', b.label], ['incidents', String(i.incidents.total)], ['blocked_actions', String(i.blocked)], ['agents', String(i.adoption.agents)], ['sessions', String(i.adoption.sessions)], ['shadow_ai', String(i.shadow_ai)],
    ...i.posture.factors.map((f) => [`factor:${f.id}`, String(f.lost)]), ...i.posture_trend.map((p) => [`posture:${day(p.at)}`, String(p.score)])];
  return { title: type.label, scope: i.scope, period: `${day(i.period.from)} to ${day(i.period.to)}`, no_activity: noActivity, sections, appendix };
}

export const reportMarkdown = (r: Report) => `# ${r.title}\n\n${r.scope} · ${r.period}\n\n${r.sections.map((s) => `## ${s.heading}\n\n${s.lines.map((l) => `- ${l}`).join('\n')}`).join('\n\n')}\n`;
export const reportCsv = (r: Report) => r.appendix.map((row) => row.map(csvCell).join(',')).join('\n') + '\n';

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
/** A self-contained print layout (designed for A4/Letter; the system print dialog saves it as PDF). No scripts, no remote assets. */
export const reportHtml = (r: Report) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(r.title)}</title><style>
@page{margin:18mm}body{font:11pt/1.5 system-ui,sans-serif;color:#111;max-width:760px;margin:0 auto}h1{font-size:22pt;margin:0}h2{font-size:13pt;border-bottom:1px solid #999;padding-bottom:3px;margin-top:22px}.meta{color:#444}li{margin:3px 0}
</style></head><body><h1>${esc(r.title)}</h1><p class="meta">${esc(r.scope)} · ${esc(r.period)}</p>${r.sections.map((s) => `<h2>${esc(s.heading)}</h2><ul>${s.lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>`).join('')}</body></html>`;
