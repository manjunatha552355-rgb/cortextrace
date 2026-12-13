// Filters as URLs (item 53: "filters become a shareable URL"). One pure module shared by the desktop renderer (hash
// URLs, `#/live?agent=x`) and the web console (path URLs, `/console/events?sev=HIGH`). A filter at its default value is
// left out so the plain page URL stays clean; everything else round-trips through write then read.
export type ParamUpdates = Record<string, string | null | undefined>;

/** Applies updates to a query string (no leading `?`); null, undefined and '' remove the key. Order of other keys is kept. */
export function mergeParams(query: string, updates: ParamUpdates): string {
  const q = new URLSearchParams(query.replace(/^\?/, ''));
  for (const [k, v] of Object.entries(updates)) { if (v == null || v === '') q.delete(k); else q.set(k, v); }
  return q.toString();
}
/** Value of one filter, or its default when absent. */
export function readParam(query: string, key: string, def = ''): string {
  return new URLSearchParams(query.replace(/^\?/, '')).get(key) ?? def;
}
/** A value that is not one of the allowed ones (a hand-edited URL) falls back to the default. */
export function readChoice<T extends string>(query: string, key: string, allowed: readonly T[], def: T): T {
  const v = readParam(query, key, def);
  return (allowed as readonly string[]).includes(v) ? (v as T) : def;
}
/** `#/live?agent=x` with updates applied to its query. */
export function hashWith(hash: string, updates: ParamUpdates): string {
  const [page = '', query = ''] = hash.replace(/^#/, '').split('?');
  const q = mergeParams(query, updates);
  return `#${page}${q ? `?${q}` : ''}`;
}
export function hashQuery(hash: string): string { return hash.split('?')[1] ?? ''; }

export interface SortParam { column: string; dir: 'asc' | 'desc' }
export const encodeSort = (s: SortParam | null): string | null => (s ? `${s.column}.${s.dir}` : null);
export function decodeSort(v: string | null | undefined): SortParam | null {
  const m = /^(.+)\.(asc|desc)$/.exec(v ?? '');
  return m ? { column: m[1]!, dir: m[2] as 'asc' | 'desc' } : null;
}
/** Facet choices of one list, namespaced by the list name: `devices.f.status=active`. */
export function encodeFacets(name: string, chosen: Record<string, string>): ParamUpdates {
  return Object.fromEntries(Object.entries(chosen).map(([id, v]) => [`${name}.f.${id}`, v]));
}
export function decodeFacets(query: string, name: string): Record<string, string> {
  const out: Record<string, string> = {};
  const pre = `${name}.f.`;
  for (const [k, v] of new URLSearchParams(query.replace(/^\?/, ''))) if (k.startsWith(pre) && v) out[k.slice(pre.length)] = v;
  return out;
}
