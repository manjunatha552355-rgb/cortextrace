// Executive report model (item 61): contents built from posture factors and incident/adoption counts, rendered as
// Markdown, a CSV data appendix and a print-ready HTML page (PDF = the system print dialog "save as PDF").
// Reports never contain raw commands or personal data: only counts, rule names and plain-language lines.
// Pure TypeScript (also imported by the engine for scheduled delivery). PPTX is in report-pptx.ts.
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
  const trend = first ? `The score is ${i.posture.score - first.score >= 0 ? 'up' : 'down'} ${Math.abs(i.posture.score - first.score)} points since ${day(first.at)}.` : 'There is no earlier history to compare with.';
  const noActivity = i.incidents.total === 0 && i.adoption.sessions === 0 && i.blocked === 0;
  const sev = Object.entries(i.incidents.by_severity).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s.toLowerCase()}`).join(', ');
  const sections: Report['sections'] = [
    { heading: 'Posture', lines: [`Posture score ${i.posture.score} of 100: ${b.label}. ${trend}`] },
    { heading: 'Top risks', lines: i.posture.factors.length ? i.posture.factors.slice(0, 5).map((f) => `${f.label} (costs ${f.lost} points).`) : ['Nothing is costing points right now.'] },
    { heading: 'Incidents and response', lines: [i.incidents.total ? `${i.incidents.total} incidents (${sev}).` : 'No incidents in this period.', i.incidents.median_response_minutes != null ? `Median time to respond: ${i.incidents.median_response_minutes} minutes.` : 'Response time is not available for this period.'] },
    { heading: 'Adoption', lines: [`${i.adoption.agents} agents and ${i.adoption.sessions} sessions${i.adoption.users != null ? ` from ${i.adoption.users} people` : ''}.`, `${i.shadow_ai} agents or tools are not yet approved (shadow AI).`] },
    { heading: 'Recommendations', lines: i.posture.factors.length ? i.posture.factors.slice(0, 3).map((f) => `${f.fix.label}: ${f.label[0]!.toLowerCase()}${f.label.slice(1)}.`) : ['Keep the current settings and review again next period.'] },
  ];
  if (noActivity) sections.unshift({ heading: 'Summary', lines: ['No activity in this period.'] });
  const appendix = [['metric', 'value'], ['posture_score', String(i.posture.score)], ['posture_band', b.label], ['incidents', String(i.incidents.total)], ['blocked_actions', String(i.blocked)], ['agents', String(i.adoption.agents)], ['sessions', String(i.adoption.sessions)], ['shadow_ai', String(i.shadow_ai)],
    ...i.posture.factors.map((f) => [`factor:${f.id}`, String(f.lost)]), ...i.posture_trend.map((p) => [`posture:${day(p.at)}`, String(p.score)])];
  return { title: type.label, scope: i.scope, period: `${day(i.period.from)} to ${day(i.period.to)}`, no_activity: noActivity, sections, appendix };
}

export const reportMarkdown = (r: Report) => `# ${r.title}\n\n${r.scope} · ${r.period}\n\n${r.sections.map((s) => `## ${s.heading}\n\n${s.lines.map((l) => `- ${l}`).join('\n')}`).join('\n\n')}\n`;
export const reportCsv = (r: Report) => r.appendix.map((row) => row.map(csvCell).join(',')).join('\n') + '\n';

// ---- branding (item 61): a logo and an accent colour on every export, with text kept readable ----
export const DEFAULT_ACCENT = '#1f4fd8';
const hexRgb = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number];
const rgbHex = (c: number[]) => `#${c.map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('')}`;
export function luminance(hex: string): number {
  const [r, g, b] = hexRgb(hex).map((v) => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; }) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
/** WCAG contrast ratio of two #rrggbb colours. */
export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}
/** Black or white, whichever reads better on `bg` (always at least 4.5:1: the worst case, a mid grey, is 4.58). */
export const readableOn = (bg: string): '#000000' | '#ffffff' => (contrastRatio('#000000', bg) >= contrastRatio('#ffffff', bg) ? '#000000' : '#ffffff');
/** The accent as text on `bg`: darkened (or lightened on dark backgrounds) in small steps until it reaches 4.5:1. */
export function textAccent(accent: string, bg = '#ffffff'): string {
  const target = readableOn(bg) === '#000000' ? [0, 0, 0] : [255, 255, 255];
  let c = hexRgb(accent);
  for (let i = 0; i < 40 && contrastRatio(rgbHex(c), bg) < 4.5; i++) c = c.map((v, k) => v + (target[k]! - v) * 0.1) as [number, number, number];
  return contrastRatio(rgbHex(c), bg) >= 4.5 ? rgbHex(c) : (target[0] ? '#ffffff' : '#000000');
}
export interface Branding { accent: string; logo: { mime: 'image/png' | 'image/jpeg'; data: Uint8Array } | null }
export const ACCENT_RE = /^#[0-9a-fA-F]{6}$/;
export const LOGO_RE = /^data:image\/(png|jpeg);base64,([A-Za-z0-9+/]+={0,2})$/;
export const LOGO_MAX_CHARS = 400_000;
const b64 = (s: string): Uint8Array => { const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; };
/** Validates stored branding settings. A logo must really be a PNG or JPEG (magic bytes), whatever its declared type says; anything else is dropped. */
export function resolveBranding(cfg: { accent?: string | null; logo_data_url?: string | null } | null | undefined): Branding {
  const accent = cfg?.accent && ACCENT_RE.test(cfg.accent) ? cfg.accent.toLowerCase() : DEFAULT_ACCENT;
  let logo: Branding['logo'] = null;
  const m = cfg?.logo_data_url && cfg.logo_data_url.length <= LOGO_MAX_CHARS ? LOGO_RE.exec(cfg.logo_data_url) : null;
  if (m) {
    try {
      const data = b64(m[2]!);
      const png = data[0] === 0x89 && data[1] === 0x50 && data[2] === 0x4e && data[3] === 0x47, jpg = data[0] === 0xff && data[1] === 0xd8;
      if ((m[1] === 'png' && png) || (m[1] === 'jpeg' && jpg)) logo = { mime: m[1] === 'png' ? 'image/png' : 'image/jpeg', data };
    } catch { /* not base64: no logo */ }
  }
  return { accent, logo };
}
export const toBase64 = (d: Uint8Array) => { let s = ''; for (let i = 0; i < d.length; i += 0x8000) s += String.fromCharCode(...d.subarray(i, i + 0x8000)); return btoa(s); };

/** Incident counts by top severity and median minutes to first acknowledgement, from alert rows (shared by the screen and the scheduler). */
export function incidentStats(alerts: { incident_id: string; severity: string; first_ts: number; acked_at?: number | null }[]) {
  const order = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const groups = new Map<string, typeof alerts>();
  for (const a of alerts) (groups.get(a.incident_id) ?? groups.set(a.incident_id, []).get(a.incident_id)!).push(a);
  const by_severity: Record<string, number> = {};
  const resp: number[] = [];
  for (const g of groups.values()) {
    const top = g.reduce((x, y) => (order.indexOf(y.severity) > order.indexOf(x.severity) ? y : x));
    by_severity[top.severity] = (by_severity[top.severity] ?? 0) + 1;
    const acked = g.filter((a) => a.acked_at).map((a) => a.acked_at as number);
    if (acked.length) resp.push((Math.min(...acked) - Math.min(...g.map((a) => a.first_ts))) / 60_000);
  }
  const s = [...resp].sort((a, b) => a - b), m = s.length >> 1;
  const median = !s.length ? null : Math.round(s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2);
  return { total: groups.size, by_severity, median_response_minutes: median };
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
/** A self-contained print layout (designed for A4/Letter; the system print dialog saves it as PDF). No scripts, no remote assets. */
export function reportHtml(r: Report, brand: Branding = resolveBranding(null)): string {
  const head = readableOn(brand.accent), h2 = textAccent(brand.accent);
  const logo = brand.logo ? `<img src="data:${brand.logo.mime};base64,${toBase64(brand.logo.data)}" alt="" style="height:40px;float:right">` : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(r.title)}</title><style>
@page{margin:18mm}body{font:11pt/1.5 system-ui,sans-serif;color:#111;background:#fff;max-width:760px;margin:0 auto}header{background:${brand.accent};color:${head};padding:14px 18px;-webkit-print-color-adjust:exact;print-color-adjust:exact}h1{font-size:22pt;margin:0;color:${head}}h2{font-size:13pt;color:${h2};border-bottom:2px solid ${brand.accent};padding-bottom:3px;margin-top:22px}.meta{margin:0;color:${head}}li{margin:3px 0}
</style></head><body><header>${logo}<h1>${esc(r.title)}</h1><p class="meta">${esc(r.scope)} · ${esc(r.period)}</p></header>${r.sections.map((s) => `<h2>${esc(s.heading)}</h2><ul>${s.lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>`).join('')}</body></html>`;
}
