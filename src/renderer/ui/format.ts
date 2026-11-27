// Time and number formatting for @cortextrace/ui (global UI rules: time in the user's time zone with UTC on hover,
// relative times with the exact time in a tooltip). Pure TypeScript; the `now` and `timeZone` arguments make it testable.

/** "3 min ago" style; future times read "in 3 min". */
export function relativeTime(ts: number, now = Date.now()): string {
  const s = Math.round((now - ts) / 1000);
  const abs = Math.abs(s);
  const f = (n: number, u: string) => (s >= 0 ? `${n} ${u} ago` : `in ${n} ${u}`);
  if (abs < 5) return 'just now';
  if (abs < 60) return f(abs, 's');
  if (abs < 3600) return f(Math.floor(abs / 60), 'min');
  if (abs < 86400) return f(Math.floor(abs / 3600), 'h');
  return f(Math.floor(abs / 86400), 'd');
}

/** Exact local time, for example "26 Nov 2026, 14:03:09". */
export function localTime(ts: number, timeZone?: string): string {
  return new Date(ts).toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false, ...(timeZone ? { timeZone } : {}) });
}

/** The UTC form shown on hover: ISO 8601 with a Z, seconds precision. */
export const utcTime = (ts: number) => `${new Date(ts).toISOString().slice(0, 19).replace('T', ' ')} UTC`;

/** Wait time such as "4m 10s" or "2h 5m". */
export function waitTime(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

/** Signed points delta for the posture header ("+3", "-12", "0"). */
export const signed = (n: number) => (n > 0 ? `+${n}` : String(n));
