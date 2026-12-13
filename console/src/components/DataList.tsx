// The list screen pattern of the global UI rules: search, filters, sortable columns, CSV and JSON export, cursor
// pagination ("Load more", rows merged without duplicates) and every screen state. Built on usePaged and vm/list.
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { SearchInput } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { allPages } from '../api.ts';
import { usePaged } from '../hooks.ts';
import { setParams, useLocation } from '../router.ts';
import { decodeFacets, decodeSort, encodeFacets, encodeSort, readParam } from '../../../src/renderer/ui/filter-url.ts';
import { filterRows, nextSort, searchRows, sortRows, type Facet, type Sort } from '../vm/list.ts';
import { fileStamp, toCsv, toJson, type ExportColumn } from '../vm/format.ts';
import type { Page, Role } from '../types.ts';
import { Banner, failureState, Skeleton, StateView } from './common.tsx';

export interface Col<T> {
  id: string; header: string; cell: (r: T) => ReactNode;
  /** value used for sorting; a column without it is not sortable */
  sort?: (r: T) => string | number | null | undefined;
  /** text searched; defaults to the export value */
  search?: (r: T) => string;
  /** export value (CSV and JSON); defaults to the sort value */
  exp?: (r: T) => string | number | boolean | null | undefined;
  /** first column: renders as the button that opens the row */
  primary?: boolean;
}
export interface DataListProps<T> {
  name: string;
  columns: Col<T>[];
  getKey: (r: T) => string;
  load: (cursor: string | null) => Promise<Page<T>>;
  /** reload from the first page when any of these change (server-side filters) */
  deps: unknown[];
  facets?: Facet<T>[];
  /** the role named in the permission-denied state when the server refuses the list */
  role: Role;
  /** set for lists the server may answer 503 (feature not in this build) */
  unavailable?: ConsoleKey;
  empty: { title: string; body?: string; cta: { label: string; onClick: () => void } };
  onOpen?: (r: T) => void;
  selectedKey?: string | null;
  toolbar?: ReactNode;
  /** rows to show above the list when the caller post-processes (e.g. derived lists) */
  transform?: (rows: T[]) => T[];
  label: string;
  /** reload the first page when this number changes (live feed or polling), keeping the rows on screen */
  refresh?: number;
}

const exportCols = <T,>(cols: Col<T>[]): ExportColumn<T>[] => cols.map((c) => ({ id: c.id, header: c.header, value: c.exp ?? c.sort ?? ((r: T) => c.search?.(r) ?? '') }));

function download(name: string, mime: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.rel = 'noopener';
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export function DataList<T>(p: DataListProps<T>) {
  const paged = usePaged(p.load, p.getKey, p.deps);
  const seen = useRef(p.refresh);
  useEffect(() => { if (seen.current !== p.refresh) { seen.current = p.refresh; paged.reload(); } }, [p.refresh]); // eslint-disable-line react-hooks/exhaustive-deps
  // search, sort and facet choices live in the URL (`<name>.q`, `<name>.sort`, `<name>.f.<facet>`): deep links restore them
  const { search } = useLocation();
  const q = readParam(search, `${p.name}.q`);
  const sort = decodeSort(readParam(search, `${p.name}.sort`)) as Sort | null;
  const chosen = useMemo(() => decodeFacets(search, p.name), [search, p.name]);
  const setQ = (v: string) => setParams({ [`${p.name}.q`]: v });
  const setSort = (f: (s: Sort | null) => Sort | null) => setParams({ [`${p.name}.sort`]: encodeSort(f(sort)) });
  const setFacet = (id: string, v: string) => setParams(encodeFacets(p.name, { [id]: v }));
  const clearAll = () => setParams({ [`${p.name}.q`]: null, ...Object.fromEntries(Object.keys(chosen).map((id) => [`${p.name}.f.${id}`, null])) });
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);
  const defs = useMemo(() => p.columns.map((c) => ({ id: c.id, sortValue: c.sort, searchValue: c.search ?? ((r: T) => String(c.exp?.(r) ?? c.sort?.(r) ?? '')) })), [p.columns]);
  const base = p.transform ? p.transform(paged.rows) : paged.rows;
  const shown = useMemo(() => sortRows(filterRows(searchRows(base, defs, q), p.facets ?? [], chosen), defs, sort), [base, defs, q, chosen, sort, p.facets]);
  const filtered = q.trim() !== '' || Object.values(chosen).some(Boolean);

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(true); setExportError(null);
    try {
      // every row of the query, not just the loaded ones; the same search, filters and sort are applied
      const all = paged.more ? await allPages(p.load) : paged.rows;
      const rows = sortRows(filterRows(searchRows(p.transform ? p.transform(all) : all, defs, q), p.facets ?? [], chosen), defs, sort);
      const cols = exportCols(p.columns);
      const stamp = fileStamp(Date.now());
      if (format === 'csv') download(`${p.name}-${stamp}.csv`, 'text/csv;charset=utf-8', toCsv(rows, cols));
      else download(`${p.name}-${stamp}.json`, 'application/json', toJson(rows, cols));
    } catch (e) { setExportError(e); } finally { setExporting(false); }
  };

  if (paged.error && !paged.rows.length) return <StateView state={failureState(paged.error, paged.reload, p.role, p.unavailable)}>{null}</StateView>;
  const loadingFirst = paged.loading && !paged.loaded;
  return (
    <div className="datalist">
      <div className="toolbar" role="search" aria-label={p.label}>
        <SearchInput value={q} onChange={setQ} placeholder={ct('list.search_here')} />
        {p.facets?.map((f) => (
          <label key={f.id} className="facet">
            <span className="facet-l">{f.label}</span>
            <select className="input" value={chosen[f.id] ?? ''} onChange={(e) => setFacet(f.id, e.target.value)}>
              <option value="">{ct('list.filter_all')}</option>
              {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </label>
        ))}
        {filtered && <button className="btn ghost sm" onClick={clearAll}>{ct('list.clear')}</button>}
        <span className="grow" />
        {p.toolbar}
        <button className="btn sm" disabled={exporting || loadingFirst} onClick={() => void doExport('csv')}>{ct('list.export_csv')}</button>
        <button className="btn sm" disabled={exporting || loadingFirst} onClick={() => void doExport('json')}>{ct('list.export_json')}</button>
      </div>
      {exporting && <p className="muted" role="status">{ct('list.exporting')}</p>}
      {exportError ? <Banner kind="degraded" /> : null}
      {paged.error ? <Banner kind="degraded" /> : null}
      {loadingFirst ? <Skeleton /> : !paged.rows.length && !paged.more ? (
        <StateView state={{ kind: 'empty', title: p.empty.title, body: p.empty.body, cta: p.empty.cta }}>{null}</StateView>
      ) : (
        <>
          <div className="table-wrap">
            <table className="table" aria-label={p.label} aria-rowcount={shown.length}>
              <thead>
                <tr>
                  {p.columns.map((c) => (
                    <th key={c.id} scope="col" aria-sort={sort?.column === c.id ? (sort.dir === 'asc' ? 'ascending' : 'descending') : c.sort ? 'none' : undefined}>
                      {c.sort ? <button className="th-btn" title={ct('list.sort_by', { column: c.header })} onClick={() => setSort((s) => nextSort(s, c.id))}>{c.header}<span aria-hidden>{sort?.column === c.id ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}</span></button> : c.header || <span className="sr-only">{ct('list.actions')}</span>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => {
                  const k = p.getKey(r);
                  return (
                    <tr key={k} className={p.onOpen ? 'clickable' : undefined} aria-selected={p.selectedKey === k ? true : undefined} onClick={p.onOpen ? () => p.onOpen!(r) : undefined}>
                      {p.columns.map((c) => <td key={c.id}>{c.primary && p.onOpen ? <button className="link-btn" onClick={(e) => { e.stopPropagation(); p.onOpen!(r); }}>{c.cell(r)}</button> : c.cell(r)}</td>)}
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!shown.length && <StateView state={{ kind: 'empty', title: ct('list.no_match'), cta: { label: ct('list.clear'), onClick: clearAll } }}>{null}</StateView>}
          </div>
          <div className="list-foot">
            <span className="muted" role="status">{paged.more ? ct('list.loaded', { count: paged.rows.length }) : ct('list.all_loaded', { count: paged.rows.length })}</span>
            {paged.more && <button className="btn sm" disabled={paged.loading} onClick={paged.loadMore}>{paged.loading ? ct('common.working') : ct('list.load_more')}</button>}
            <span className="muted note">{ct('list.sort_note')}</span>
          </div>
        </>
      )}
    </div>
  );
}
