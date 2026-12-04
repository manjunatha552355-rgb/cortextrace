// List behaviour shared by every list screen: search, filters and sorting over the loaded rows, and the pagination
// merge. Fleet lists page by cursor on the server; search and sort act on what has been loaded (the list says so).
export type SortDir = 'asc' | 'desc';
export interface Sort { column: string; dir: SortDir }
export interface ColumnDef<T> { id: string; sortValue?: (row: T) => string | number | null | undefined; searchValue?: (row: T) => string }

const cmp = (a: string | number | null | undefined, b: string | number | null | undefined): number => {
  if (a == null && b == null) return 0;
  if (a == null) return 1; // empty values last in both directions is decided by the caller
  if (b == null) return -1;
  return typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
};
export function sortRows<T>(rows: T[], cols: ColumnDef<T>[], sort: Sort | null): T[] {
  const c = sort && cols.find((x) => x.id === sort.column);
  if (!sort || !c?.sortValue) return rows;
  const f = c.sortValue;
  const withIdx = rows.map((r, i) => ({ r, i, v: f(r) }));
  withIdx.sort((x, y) => {
    if (x.v == null || y.v == null) return cmp(x.v, y.v) || x.i - y.i; // missing values stay last
    return (sort.dir === 'asc' ? 1 : -1) * cmp(x.v, y.v) || x.i - y.i;
  });
  return withIdx.map((x) => x.r);
}
export function searchRows<T>(rows: T[], cols: ColumnDef<T>[], q: string): T[] {
  const needle = q.trim().toLowerCase();
  if (!needle) return rows;
  return rows.filter((r) => cols.some((c) => c.searchValue?.(r).toLowerCase().includes(needle)));
}
/** Header click: asc, then desc, then off. */
export function nextSort(cur: Sort | null, column: string): Sort | null {
  if (!cur || cur.column !== column) return { column, dir: 'asc' };
  return cur.dir === 'asc' ? { column, dir: 'desc' } : null;
}
export interface Facet<T> { id: string; label: string; options: { value: string; label: string }[]; test: (row: T, value: string) => boolean }
export function filterRows<T>(rows: T[], facets: Facet<T>[], chosen: Record<string, string>): T[] {
  return rows.filter((r) => facets.every((f) => !chosen[f.id] || f.test(r, chosen[f.id]!)));
}
/** Pages arrive in order; a row already loaded (same key) is replaced, never duplicated. */
export function mergePage<T>(have: T[], incoming: T[], key: (r: T) => string): T[] {
  const idx = new Map(have.map((r, i) => [key(r), i]));
  const out = have.slice();
  for (const r of incoming) { const i = idx.get(key(r)); if (i == null) { idx.set(key(r), out.length); out.push(r); } else out[i] = r; }
  return out;
}
