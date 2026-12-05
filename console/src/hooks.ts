// Data hooks: one async value with reload, and a cursor-paged list that accumulates pages.
import { useCallback, useEffect, useRef, useState } from 'react';
import { mergePage } from './vm/list.ts';
import type { Page } from './types.ts';

export interface Async<T> { data: T | null; error: unknown; loading: boolean; reload: () => void }
/** Runs `fn` on mount and whenever `deps` change; a stale answer from an older run is dropped. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]): Async<T> {
  const [s, setS] = useState<{ data: T | null; error: unknown; loading: boolean }>({ data: null, error: null, loading: true });
  const [n, setN] = useState(0);
  const run = useRef(0);
  useEffect(() => {
    const id = ++run.current;
    setS((p) => ({ data: p.data, error: null, loading: true }));
    fn().then((data) => { if (id === run.current) setS({ data, error: null, loading: false }); }, (error: unknown) => { if (id === run.current) setS({ data: null, error, loading: false }); });
    return () => { run.current++; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  return { ...s, reload: useCallback(() => setN((x) => x + 1), []) };
}

export interface Paged<T> { rows: T[]; loading: boolean; more: boolean; error: unknown; loadMore: () => void; reload: () => void; loaded: boolean }
export function usePaged<T>(load: (cursor: string | null) => Promise<Page<T>>, key: (r: T) => string, deps: unknown[]): Paged<T> {
  const [st, setSt] = useState<{ rows: T[]; next: string | null; loading: boolean; error: unknown; loaded: boolean }>({ rows: [], next: null, loading: true, error: null, loaded: false });
  const [n, setN] = useState(0);
  const run = useRef(0);
  const fetchPage = useCallback((cursor: string | null, fresh: boolean, keep = false) => {
    const id = run.current;
    setSt((p) => ({ ...p, rows: fresh && !keep ? [] : p.rows, loading: true, error: null }));
    load(cursor).then(
      (p) => { if (id === run.current) setSt((s) => ({ rows: fresh ? p.items : mergePage(s.rows, p.items, key), next: p.next_cursor, loading: false, error: null, loaded: true })); },
      (error: unknown) => { if (id === run.current) setSt((s) => ({ ...s, loading: false, error })); },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps]);
  // a filter change clears the rows; a reload (retry, live refresh) keeps what is shown until the new first page arrives
  const last = useRef(fetchPage);
  useEffect(() => { run.current++; const keep = last.current === fetchPage; last.current = fetchPage; fetchPage(null, true, keep); return () => { run.current++; }; }, [fetchPage, n]);
  return { rows: st.rows, loading: st.loading, more: st.next != null, error: st.error, loaded: st.loaded, loadMore: () => { if (st.next && !st.loading) fetchPage(st.next, false); }, reload: () => setN((x) => x + 1) };
}

/** Interval that stops when the tab is hidden. */
export function useInterval(f: () => void, ms: number) {
  const ref = useRef(f);
  ref.current = f;
  useEffect(() => { const t = setInterval(() => { if (!document.hidden) ref.current(); }, ms); return () => clearInterval(t); }, [ms]);
}
