// Incident page model (item 57): status mapping, SLA timers and the post-incident Markdown report. Pure TypeScript.
// Desktop (personal mode) incidents are the engine's grouped alerts; contained / resolved are server-side states
// (fleet incidents, WS-C) and are not offered locally.

export const INCIDENT_STATUSES = ['new', 'investigating', 'contained', 'resolved', 'false_positive'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];
export const STATUS_LABEL: Record<IncidentStatus, string> = { new: 'New', investigating: 'Investigating', contained: 'Contained', resolved: 'Resolved', false_positive: 'False positive' };
export const LOCAL_STATUSES: IncidentStatus[] = ['new', 'investigating', 'false_positive'];

type AlertStatus = 'open' | 'acknowledged' | 'suppressed';
export const toIncidentStatus = (s: AlertStatus): IncidentStatus => (s === 'open' ? 'new' : s === 'acknowledged' ? 'investigating' : 'false_positive');
export const toAlertStatus = (s: IncidentStatus): AlertStatus | null => (s === 'new' ? 'open' : s === 'investigating' ? 'acknowledged' : s === 'false_positive' ? 'suppressed' : null);
/** Group status: the most urgent member wins (any open alert keeps the incident new). */
export const groupStatus = (alerts: { status: AlertStatus }[]): IncidentStatus => (alerts.some((a) => a.status === 'open') ? 'new' : alerts.some((a) => a.status === 'acknowledged') ? 'investigating' : 'false_positive');

/** Acknowledge-by targets per severity, in minutes (config incident.sla_minutes in the fleet product; these are the defaults). */
export const SLA_MINUTES: Record<string, number> = { CRITICAL: 15, HIGH: 60, MEDIUM: 240, LOW: 1440, INFO: 0 };
export interface Sla { state: 'none' | 'running' | 'met' | 'breached'; remaining_ms: number }
export function slaStatus(severity: string, first_ts: number, acked_at: number | null, now = Date.now(), minutes: Record<string, number> = SLA_MINUTES): Sla {
  const m = minutes[severity] ?? 0;
  if (!m) return { state: 'none', remaining_ms: 0 };
  const due = first_ts + m * 60_000;
  if (acked_at != null) return { state: acked_at <= due ? 'met' : 'breached', remaining_ms: due - acked_at };
  return { state: now > due ? 'breached' : 'running', remaining_ms: due - now };
}

export interface IncidentReportInput {
  id: string; title: string; severity: string; status: IncidentStatus; first_ts: number; last_ts: number;
  summary: { what: string; why: string; next: string };
  timeline: { ts: number; type: string; severity: string; summary: string }[];
  actions: { ts: number; action: string; by: string; reason: string }[];
  notes: { ts: number; text: string }[];
}
const iso = (ts: number) => new Date(ts).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
const line = (s: string) => s.replace(/[\r\n]+/g, ' ');
/** Post-incident report in Markdown: same timeline and actions the page shows (acceptance: export matches the timeline). */
export function incidentMarkdown(i: IncidentReportInput): string {
  return [
    `# Incident: ${line(i.title)}`, '', `- Id: ${i.id}`, `- Severity: ${i.severity}`, `- Status: ${STATUS_LABEL[i.status]}`, `- First seen: ${iso(i.first_ts)}`, `- Last seen: ${iso(i.last_ts)}`, '',
    '## Summary', '', `- What happened: ${line(i.summary.what)}`, `- Why it is risky: ${line(i.summary.why)}`, `- What to do next: ${line(i.summary.next)}`, '',
    '## Timeline', '', ...(i.timeline.length ? i.timeline.map((e) => `- ${iso(e.ts)} [${e.severity}] ${e.type}: ${line(e.summary)}`) : ['No events recorded.']), '',
    '## Response actions', '', ...(i.actions.length ? i.actions.map((a) => `- ${iso(a.ts)} ${a.action} by ${a.by}: ${line(a.reason)}`) : ['None taken.']), '',
    '## Notes', '', ...(i.notes.length ? i.notes.map((n) => `- ${iso(n.ts)} ${line(n.text)}`) : ['None.']), '',
  ].join('\n');
}
