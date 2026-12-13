// Scheduled executive reports (item 61): which schedules are due, and writing a built report into the delivery folder.
// The engine calls dueSchedules() once a minute. The report itself is built by src/renderer/ui/report.ts (shared model).
import { mkdirSync, writeFileSync, renameSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { reportMarkdown, reportCsv, reportHtml, type Branding, type Report } from '../renderer/ui/report.ts';
import { reportPptx } from '../renderer/ui/report-pptx.ts';
import type { ReportSchedule } from './config.ts';

/** The most recent moment at or before `now` when the schedule should have run (local time: daily at hour, weekly Monday, monthly day 1). */
export function lastSlot(s: Pick<ReportSchedule, 'cadence' | 'hour'>, now: number): number {
  const d = new Date(now);
  d.setHours(s.hour, 0, 0, 0);
  if (s.cadence === 'weekly') d.setDate(d.getDate() - ((d.getDay() + 6) % 7));
  if (s.cadence === 'monthly') d.setDate(1);
  if (d.getTime() > now) {
    if (s.cadence === 'daily') d.setDate(d.getDate() - 1);
    else if (s.cadence === 'weekly') d.setDate(d.getDate() - 7);
    else d.setMonth(d.getMonth() - 1);
  }
  return d.getTime();
}

/**
 * Schedules whose latest slot has not been delivered. A schedule seen for the first time is only marked as seen (no
 * catch-up burst for a slot that passed before it existed); it first runs at its next slot.
 */
export function dueSchedules(schedules: ReportSchedule[], lastRun: Record<string, number>, now: number): { due: ReportSchedule[]; seen: string[] } {
  const due: ReportSchedule[] = [], seen: string[] = [];
  for (const s of schedules) {
    if (!s.enabled) continue;
    const last = lastRun[s.id];
    if (last == null) { seen.push(s.id); continue; }
    if (last < lastSlot(s, now)) due.push(s);
  }
  return { due, seen };
}

export const periodDays = (type: ReportSchedule['type']) => ({ weekly: 7, monthly: 30, quarterly: 90, compliance: 90, postmortem: 7 })[type];

export function readState(file: string): Record<string, number> {
  try { const j = JSON.parse(readFileSync(file, 'utf8')); return j && typeof j === 'object' ? j : {}; } catch { return {}; }
}
export function writeState(file: string, state: Record<string, number>) {
  const tmp = `${file}.tmp`;
  writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
  renameSync(tmp, file);
}

/** Writes the report in each requested format, user-only, and returns the files. The folder is created when missing. */
export function deliverReport(r: Report, s: ReportSchedule, brand: Branding, now: number): { file: string; bytes: number }[] {
  mkdirSync(s.folder, { recursive: true, mode: 0o700 });
  const stamp = new Date(now).toISOString().replace(/[-:]/g, '').slice(0, 13).replace('T', '-');
  const out: { file: string; bytes: number }[] = [];
  for (const f of s.formats) {
    const data: Uint8Array | string = f === 'pptx' ? reportPptx(r, brand) : f === 'html' ? reportHtml(r, brand) : f === 'md' ? reportMarkdown(r) : reportCsv(r);
    const file = join(s.folder, `${s.type}-report-${stamp}.${f}`);
    // never overwrite a report that is already there
    if (existsSync(file)) continue;
    writeFileSync(file, data, { mode: 0o600 });
    out.push({ file, bytes: typeof data === 'string' ? Buffer.byteLength(data) : data.length });
  }
  return out;
}
