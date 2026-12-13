// Pure formatting helpers (no DOM): relative and absolute times, CSV and JSON export.
import { ct } from '../strings.ts';

/** "3 min ago" style label; the exact time goes in a tooltip (title) next to it. */
export function relTime(ts: number | null | undefined, now: number): string {
  if (ts == null) return ct('common.never');
  const d = now - ts;
  if (d <= -86_400_000) return ct('time.in_days', { n: Math.round(-d / 86_400_000) });
  if (d <= -3_600_000) return ct('time.in_hours', { n: Math.round(-d / 3_600_000) });
  if (d < -60_000) return ct('time.in_min', { n: Math.round(-d / 60_000) });
  if (d < 60_000) return ct('time.just_now');
  if (d < 3_600_000) return ct('time.min', { n: Math.floor(d / 60_000) });
  if (d < 86_400_000) return ct('time.hour', { n: Math.floor(d / 3_600_000) });
  return ct('time.day', { n: Math.floor(d / 86_400_000) });
}
/** Local time with the UTC time for the hover text, e.g. "2026-12-03 10:15:00 (UTC 2026-12-03 04:45:00)". */
export function absTime(ts: number | null | undefined): string {
  if (ts == null) return '';
  const d = new Date(ts);
  const pad = (n: number) => String(n).padStart(2, '0');
  const local = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return `${local} (UTC ${d.toISOString().slice(0, 19).replace('T', ' ')})`;
}

/**
 * One CSV cell. Quotes when needed, and neutralises spreadsheet formulas: a cell that starts with = + - @ tab or CR is
 * prefixed with an apostrophe so Excel and Sheets show it as text instead of running it (CSV injection).
 */
export function csvCell(v: unknown): string {
  let s = v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
export interface ExportColumn<T> { id: string; header: string; value: (row: T) => string | number | boolean | null | undefined }
export function toCsv<T>(rows: T[], cols: ExportColumn<T>[]): string {
  return [cols.map((c) => csvCell(c.header)).join(','), ...rows.map((r) => cols.map((c) => csvCell(c.value(r))).join(','))].join('\r\n') + '\r\n';
}
export function toJson<T>(rows: T[], cols: ExportColumn<T>[]): string {
  return JSON.stringify(rows.map((r) => Object.fromEntries(cols.map((c) => [c.id, c.value(r) ?? null]))), null, 2);
}
export const fileStamp = (now: number) => new Date(now).toISOString().slice(0, 19).replace(/[:T]/g, '-');
