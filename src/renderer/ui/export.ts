// CSV and JSON export for list screens (global UI rules). Pure TypeScript.

/**
 * One CSV cell. Quotes when needed (RFC 4180) and neutralises spreadsheet formulas: a value starting with = + - @ or a
 * tab/CR is prefixed with a single quote, so an attacker-controlled event field cannot run as a formula when opened.
 */
export function csvCell(v: unknown): string {
  if (v == null) return '';
  let s = typeof v === 'string' ? v : typeof v === 'object' ? JSON.stringify(v) : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export interface ExportColumn<T> { header: string; value: (row: T) => unknown }

export function toCsv<T>(rows: T[], cols: ExportColumn<T>[]): string {
  return [cols.map((c) => csvCell(c.header)).join(','), ...rows.map((r) => cols.map((c) => csvCell(c.value(r))).join(','))].join('\n') + '\n';
}

export const toJson = <T>(rows: T[]) => `${JSON.stringify(rows, null, 2)}\n`;

/** Loads every page of a cursor-paged source (export includes rows not yet on screen), up to `max` rows. */
export async function loadAll<T>(page: (cursor: string | null) => Promise<{ items: T[]; next_cursor: string | null }>, max = 100_000): Promise<T[]> {
  const out: T[] = [];
  let cursor: string | null = null;
  do {
    const r = await page(cursor);
    out.push(...r.items);
    cursor = r.next_cursor;
  } while (cursor && out.length < max);
  return out.slice(0, max);
}
