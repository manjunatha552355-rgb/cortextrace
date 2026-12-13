// Global UI rule components of @cortextrace/ui (docs/V2_SPEC.md "Global UI rules", decision C-28): screen states,
// list screen, entity detail tabs, three-line alert, confirmation dialog, live indicator, time display, command
// palette, shortcut sheet, theme picker and posture ring. No IPC and no Electron: the console imports them unchanged.
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import type { Severity } from '../../core/schema.ts';
import type {
  StateViewProps, ScreenState, ListScreenProps, ListFilters, SavedView, BulkAction, EntityDetailProps, EntityTab, AlertLinesProps, ConfirmDialogProps,
} from './contracts.ts';
import { ENTITY_TABS } from './contracts.ts';
import { SeverityLabel } from './components.tsx';
import { SEVERITY, THEMES } from './tokens.ts';
import { t } from './strings.ts';
import { relativeTime, localTime, utcTime } from './format.ts';
import { createSequencer, isTyping, GLOBAL_SHORTCUTS, type Shortcut } from './shortcuts.ts';
import { band, bandSeverity } from './posture.ts';

const SEVS: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

// ---------- time (user time zone, UTC on hover, relative with exact time in the tooltip) ----------
export function Time({ ts, mode = 'relative' }: { ts: number | null | undefined; mode?: 'relative' | 'exact' }) {
  const [, tick] = useState(0);
  useEffect(() => { if (mode !== 'relative') return; const i = setInterval(() => tick((x) => x + 1), 30_000); return () => clearInterval(i); }, [mode]);
  if (!ts) return <span className="muted">—</span>;
  const exact = localTime(ts);
  return <time dateTime={new Date(ts).toISOString()} title={`${exact} · ${utcTime(ts)}`}>{mode === 'relative' ? relativeTime(ts) : exact}</time>;
}

// ---------- screen states ----------
export function Skeleton({ rows = 4 }: { rows?: number }) {
  return <div className="skeleton" aria-busy="true" aria-label={t('state.loading')} role="status">{Array.from({ length: rows }, (_, i) => <span key={i} style={{ width: `${90 - i * 12}%` }} />)}</div>;
}

/** Renders the loading, empty, error, offline and permission-denied states, or the children when ready. */
export function StateView({ state, children }: StateViewProps) {
  switch (state.kind) {
    case 'ready': return <>{children}</>;
    case 'loading': return <Skeleton />;
    case 'empty': return <div className="state" role="status"><p className="state-title">{state.title}</p>{state.body && <p className="muted">{state.body}</p>}<button className="btn primary" onClick={state.cta.onClick}>{state.cta.label}</button></div>;
    case 'error': return (
      <div className="state" role="alert">
        <p className="state-title">{t('state.error.title')}</p><p>{state.message}</p>
        <p className="mono dim">{t('state.error.support_id', { id: state.support_id })}</p>
        <button className="btn" onClick={state.onRetry}>{t('state.error.retry')}</button>
      </div>
    );
    case 'offline': return (
      <>
        <div className="banner warn" role="status"><strong>{t('state.offline.title')}.</strong> {t('state.offline.last_sync', { time: state.last_sync_at ? localTime(state.last_sync_at) : t('state.offline.never') })}</div>
        {children}
      </>
    );
    case 'permission_denied': return (
      <div className="state" role="alert">
        <p className="state-title">{t('state.denied.title')}</p><p>{t('state.denied.role', { role: state.required_role })}</p>
      </div>
    );
  }
}

/** Support log id for an error state: the request id when the server sent one, else a stable local id derived from the message (the same error keeps the same id across polls). */
export const supportId = (e: unknown) => {
  const msg = String((e as Error)?.message ?? e);
  const m = /request[_ ]id[":\s]+([A-Za-z0-9._:-]{6,128})/.exec(msg);
  if (m) return m[1]!;
  let h = 5381;
  for (let i = 0; i < msg.length; i++) h = ((h * 33) ^ msg.charCodeAt(i)) >>> 0;
  return `local-${h.toString(36)}`;
};

/**
 * Page gate for a polled query: null once there is data, the error state (message, support log id, Retry) when the first
 * load failed, a skeleton while loading. Stale data stays on screen during a failed refresh.
 */
export function queryGate(q: { data: unknown; error: string | null; refetch: () => unknown }, rows = 4): ReactNode | null {
  if (q.data != null) return null;
  if (q.error) return <StateView state={{ kind: 'error', message: q.error, support_id: supportId(q.error), onRetry: () => { void q.refetch(); } }}>{null}</StateView>;
  return <Skeleton rows={rows} />;
}

// ---------- live indicator ----------
export function LiveIndicator({ connected, paused, onTogglePause, buffered = 0 }: { connected: boolean; paused: boolean; onTogglePause: () => void; buffered?: number }) {
  return (
    <span className="live-ind">
      <span className={`live-dot ${connected ? (paused ? 'paused' : 'on') : 'off'}`} aria-hidden="true" />
      <span role="status">{!connected ? t('list.disconnected') : paused ? (buffered ? t('list.new_events', { count: buffered }) : t('list.paused')) : t('list.live')}</span>
      <button className="btn sm" aria-pressed={paused} onClick={onTogglePause}>{paused ? t('list.resume') : t('list.pause')}</button>
    </span>
  );
}

/** Polite live region; `announce()` reads a message once (new critical alerts, decisions). */
let announcer: ((m: string) => void) | null = null;
export const announce = (m: string) => announcer?.(m);
export function LiveRegion() {
  const [msg, setMsg] = useState('');
  useEffect(() => { announcer = (m) => { setMsg(''); setTimeout(() => setMsg(m), 50); }; return () => { announcer = null; }; }, []);
  return <div className="sr-only" role="status" aria-live="polite">{msg}</div>;
}

export const SkipLink = ({ target = 'main-content' }: { target?: string }) => <a className="skip-link" href={`#${target}`} onClick={(e) => { e.preventDefault(); document.getElementById(target)?.focus(); }}>{t('a11y.skip')}</a>;

// ---------- three-line alert / decision ----------
export function AlertLines({ severity, what, why, evidence, next, at }: AlertLinesProps) {
  return (
    <div className={`alert3 sev-edge-${severity}`}>
      <div className="alert3-row"><span className="alert3-k">{t('alert.what')}</span><div className="alert3-v"><SeverityLabel s={severity} /> {what} <span className="muted"><Time ts={at} /></span></div></div>
      <div className="alert3-row"><span className="alert3-k">{t('alert.why')}</span><div className="alert3-v">{why}{evidence?.length ? <span className="alert3-ev">{evidence.map((e) => <a key={e.href + e.label} href={e.href} className="badge" title={e.label}>{e.label}</a>)}</span> : null}</div></div>
      <div className="alert3-row"><span className="alert3-k">{t('alert.next')}</span><div className="alert3-v alert3-actions">{next.map((a) => <button key={a.id} className={`btn sm ${a.kind === 'primary' ? 'primary' : a.kind === 'danger' ? 'danger' : ''}`} onClick={a.onClick}>{a.label}</button>)}</div></div>
    </div>
  );
}

// ---------- confirmation dialog (impact, typed confirmation, mandatory reason; the caller audits) ----------
export function ConfirmDialog({ open, title, impact, typedConfirmation, confirmLabel, destructive, onConfirm, onCancel }: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const [reason, setReason] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) { setReason(''); setTyped(''); setError(null); d.showModal(); }
    if (!open && d.open) d.close();
  }, [open]);
  const typedOk = !typedConfirmation || typed.trim() === typedConfirmation;
  const submit = async () => {
    if (!reason.trim() || !typedOk) return;
    setBusy(true);
    try { await onConfirm(reason.trim()); } catch (e) { setError(String((e as Error)?.message ?? e)); } finally { setBusy(false); }
  };
  return (
    <dialog ref={ref} className="reason-dialog" aria-labelledby={`${id}-t`} aria-describedby={`${id}-d`} onCancel={(e) => { e.preventDefault(); onCancel(); }} data-testid="confirm-dialog">
      {open && (
        <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <h2 id={`${id}-t`}>{destructive && <span className="sev-icon" aria-hidden="true">!</span>}{title}</h2>
          <div id={`${id}-d`}>
            <div className="dim">{t('confirm.impact')}</div>
            <ul>{impact.map((i) => <li key={i}>{i}</li>)}</ul>
            <p className="dim">{t('confirm.audited')}</p>
          </div>
          {typedConfirmation && <>
            <label htmlFor={`${id}-c`}>{t('confirm.type_to_confirm', { phrase: typedConfirmation })}</label>
            <input id={`${id}-c`} className="input" style={{ width: '100%' }} autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} aria-invalid={!!typed && !typedOk} data-testid="confirm-typed" />
            {typed && !typedOk && <div className="dim" role="status">{t('confirm.typed_mismatch')}</div>}
          </>}
          <label htmlFor={`${id}-r`}>{t('confirm.reason')}</label>
          <textarea id={`${id}-r`} className="input" required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t('confirm.reason_placeholder')} data-testid="confirm-reason" />
          {error && <div className="banner warn" role="alert" style={{ margin: '8px 0 0' }}>{error}</div>}
          <div className="reason-actions">
            <button type="button" className="btn" onClick={onCancel}>{t('confirm.cancel')}</button>
            <button type="submit" className={`btn ${destructive ? 'danger-fill' : 'primary'}`} disabled={busy || !reason.trim() || !typedOk} data-testid="confirm-ok">{confirmLabel}</button>
          </div>
        </form>
      )}
    </dialog>
  );
}

/** Imperative helper: `const c = useConfirm(); await c.ask({...})` resolves to the reason or null. */
export function useConfirm() {
  const [req, setReq] = useState<(Omit<ConfirmDialogProps, 'open' | 'onConfirm' | 'onCancel'> & { resolve: (r: string | null) => void }) | null>(null);
  const ask = useCallback((p: Omit<ConfirmDialogProps, 'open' | 'onConfirm' | 'onCancel'>) => new Promise<string | null>((resolve) => setReq({ ...p, resolve })), []);
  const dialog = req ? <ConfirmDialog {...req} open onConfirm={(r) => { req.resolve(r); setReq(null); }} onCancel={() => { req.resolve(null); setReq(null); }} /> : null;
  return { ask, dialog };
}

// ---------- tabs and entity detail ----------
export function Tabs<T extends string>({ tabs, active, onChange, label, idPrefix }: { tabs: { id: T; label: string }[]; active: T; onChange: (t: T) => void; label: string; idPrefix: string }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const key = (e: ReactKeyboardEvent, i: number) => {
    const n = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : null;
    if (n == null) return;
    e.preventDefault();
    const j = (n + tabs.length) % tabs.length;
    onChange(tabs[j]!.id);
    refs.current[j]?.focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((tb, i) => (
        <button key={tb.id} ref={(el) => { refs.current[i] = el; }} role="tab" id={`${idPrefix}-tab-${tb.id}`} aria-controls={`${idPrefix}-panel`} aria-selected={tb.id === active}
          tabIndex={tb.id === active ? 0 : -1} onClick={() => onChange(tb.id)} onKeyDown={(e) => key(e, i)}>{tb.label}</button>
      ))}
    </div>
  );
}

export function EntityDetail({ kind, id, title, severity, tabs, activeTab, onTab, actions }: EntityDetailProps) {
  const prefix = `entity-${kind}`;
  return (
    <div className="entity">
      <div className="entity-h">
        <div><div className="muted entity-kind">{kind} · <span className="mono">{id}</span></div><h2>{title}</h2></div>
        {severity && <SeverityLabel s={severity} />}
        <div className="grow" />
        {actions}
      </div>
      <Tabs idPrefix={prefix} label={`${kind} sections`} active={activeTab} onChange={onTab} tabs={ENTITY_TABS.map((x) => ({ id: x, label: t(`tabs.${x}`) }))} />
      <div role="tabpanel" id={`${prefix}-panel`} aria-labelledby={`${prefix}-tab-${activeTab}`} className="entity-panel" tabIndex={0}>{tabs[activeTab]()}</div>
    </div>
  );
}
export type { EntityTab };

// ---------- list screen ----------
const PAGE = 200;
function filterCount(f: ListFilters) { return Object.values(f).filter((v) => (Array.isArray(v) ? v.length : v != null)).length; }
const toLocalInput = (ms?: number) => (ms ? new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 16) : '');

/**
 * List screen: search, filters (agent, user, device, severity, time range), sortable columns, saved views, CSV and JSON
 * export, bulk actions with confirmation, cursor paging and a virtualised body for 100k+ rows, live indicator.
 */
export function ListScreen<T>(p: ListScreenProps<T> & { initial?: { search?: string; filters?: ListFilters; sort?: SavedView['sort'] }; onQueryChange?: (q: { search: string; filters: ListFilters; sort: SavedView['sort'] }) => void; rowHeight?: number; height?: string; toolbar?: ReactNode }) {
  const [search, setSearch] = useState(p.initial?.search ?? '');
  const [filters, setFilters] = useState<ListFilters>(p.initial?.filters ?? {});
  const [sort, setSort] = useState<SavedView['sort']>(p.initial?.sort ?? null);
  const [items, setItems] = useState<T[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ message: string; id: string } | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [focusRow, setFocusRow] = useState(0);
  const [viewName, setViewName] = useState<string | null>(null);
  const [scroll, setScroll] = useState(0);
  const [viewH, setViewH] = useState(500);
  const [debounced, setDebounced] = useState(search);
  const seq = useRef(0);
  const body = useRef<HTMLDivElement>(null);
  const confirm = useConfirm();
  const rowH = p.rowHeight ?? 36;
  const q = useMemo(() => ({ search: debounced, filters, sort }), [debounced, filters, sort]);
  useEffect(() => { const h = setTimeout(() => setDebounced(search), 250); return () => clearTimeout(h); }, [search]);
  useEffect(() => { p.onQueryChange?.(q); }, [q]); // eslint-disable-line react-hooks/exhaustive-deps

  const load = useCallback(async (from: string | null) => {
    const my = ++seq.current;
    setLoading(true);
    try {
      const r = await p.load({ ...q, cursor: from, limit: PAGE });
      if (my !== seq.current) return;
      setItems((prev) => (from ? [...prev, ...r.items] : r.items));
      setCursor(r.next_cursor);
      setError(null);
    } catch (e) {
      if (my === seq.current) setError({ message: String((e as Error)?.message ?? e), id: supportId(e) });
    } finally { if (my === seq.current) setLoading(false); }
  }, [q, p.load]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { setSelected(new Set()); void load(null); }, [load]);
  useEffect(() => {
    const el = body.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setViewH(el.clientHeight));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const onScroll = (top: number) => {
    setScroll(top);
    if (cursor && !loading && top + viewH > items.length * rowH - rowH * 20) void load(cursor);
  };
  const rows = items;
  const start = Math.max(0, Math.floor(scroll / rowH) - 10);
  const end = Math.min(rows.length, Math.ceil((scroll + viewH) / rowH) + 10);
  const cols = `${p.bulkActions?.length ? '36px ' : ''}${p.columns.map((c) => c.width ?? 'minmax(0,1fr)').join(' ')}`;
  const selRows = rows.filter((r) => selected.has(p.getKey(r)));
  const toggle = (k: string) => setSelected((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const sortBy = (id: string) => setSort((s) => (s?.column === id ? (s.dir === 'asc' ? { column: id, dir: 'desc' } : null) : { column: id, dir: 'asc' }));
  const runBulk = async (a: BulkAction<T>) => {
    const reason = a.confirm ? await confirm.ask(a.confirm) : null;
    if (a.confirm && reason == null) return;
    await a.run(selRows, reason);
    setSelected(new Set());
    await load(null);
  };
  const applyView = (v: SavedView | undefined) => { setViewName(v?.name ?? null); if (!v) return; setSearch(v.query); setFilters(v.filters); setSort(v.sort); };
  const setF = <K extends keyof ListFilters>(k: K, v: ListFilters[K]) => setFilters((f) => ({ ...f, [k]: v }));
  const gridKey = (e: ReactKeyboardEvent) => {
    const r = rows[focusRow];
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const n = Math.max(0, Math.min(rows.length - 1, focusRow + (e.key === 'ArrowDown' ? 1 : -1)));
      setFocusRow(n);
      const el = body.current;
      if (el && (n * rowH < el.scrollTop || (n + 1) * rowH > el.scrollTop + el.clientHeight)) el.scrollTop = n * rowH - el.clientHeight / 2;
    } else if (e.key === 'Enter' && r) p.onOpen?.(r);
    else if (e.key === ' ' && r && p.bulkActions?.length) { e.preventDefault(); toggle(p.getKey(r)); }
  };
  useEffect(() => { body.current?.querySelector<HTMLElement>(`[data-row="${focusRow}"]`)?.focus({ preventScroll: true }); }, [focusRow, start]); // eslint-disable-line react-hooks/exhaustive-deps

  const ready: ScreenState = p.state ?? (error ? { kind: 'error', message: error.message, support_id: error.id, onRetry: () => void load(null) } : { kind: 'ready' });
  const hasFilters = !!search || filterCount(filters) > 0;
  return (
    <div className="list-screen">
      <div className="toolbar list-toolbar" role="search" aria-label={p.title}>
        <label className="search">
          <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" strokeWidth="1.6" /><path d="m11 11 3.5 3.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /></svg>
          <input className="input" value={search} placeholder={t('list.search')} aria-label={`${t('list.search')} ${p.title}`} onChange={(e) => setSearch(e.target.value)} />
        </label>
        {p.filters.map((f) => {
          if (f === 'severity') return (
            <select key={f} className="input" aria-label={t('list.filter.severity')} value={filters.severity?.[filters.severity.length - 1] ?? ''}
              onChange={(e) => { const v = e.target.value as Severity | ''; setF('severity', v ? SEVS.slice(0, SEVS.indexOf(v) + 1) : undefined); }}>
              <option value="">{t('list.filter.severity')}: {t('list.filter.any')}</option>
              {SEVS.slice(0, 4).map((s) => <option key={s} value={s}>{SEVERITY[s].label} {s === 'CRITICAL' ? '' : '+'}</option>)}
            </select>
          );
          if (f === 'from' || f === 'to') return (
            <label key={f} className="chip dim">{t(`list.filter.${f}`)}
              <input type="datetime-local" className="input" value={toLocalInput(filters[f])} onChange={(e) => setF(f, e.target.value ? new Date(e.target.value).getTime() : undefined)} />
            </label>
          );
          return <input key={f} className="input filter-in" placeholder={t(`list.filter.${f}`)} aria-label={t(`list.filter.${f}`)} value={(filters[f] ?? []).join(', ')}
            onChange={(e) => setF(f, e.target.value.split(',').map((x) => x.trim()).filter(Boolean))} />;
        })}
        {hasFilters && <button className="btn ghost sm" onClick={() => { setSearch(''); setFilters({}); setViewName(null); }}>{t('state.empty.clear_filters')}</button>}
        <div className="grow" />
        {p.toolbar}
        {p.live && <LiveIndicator {...p.live} />}
        {p.savedViews && <SavedViews sv={p.savedViews} current={viewName} onApply={applyView} capture={() => ({ query: search, filters, sort })} />}
        <button className="btn sm" onClick={() => void p.exportRows('csv')}>{t('list.export_csv')}</button>
        <button className="btn sm" onClick={() => void p.exportRows('json')}>{t('list.export_json')}</button>
      </div>
      {selRows.length > 0 && p.bulkActions && (
        <div className="toolbar bulk-bar" role="region" aria-label={t('list.selected', { count: selRows.length })}>
          <strong>{t('list.selected', { count: selRows.length })}</strong>
          {p.bulkActions.map((a) => {
            const why = a.disabledFor?.(selRows) ?? null;
            return <button key={a.id} className={`btn sm ${a.confirm?.destructive ? 'danger' : ''}`} disabled={!!why} title={why ?? undefined} onClick={() => void runBulk(a)}>{a.label}</button>;
          })}
          {p.bulkActions.map((a) => a.disabledFor?.(selRows)).filter(Boolean).slice(0, 1).map((w) => <span key={w} className="dim">{w}</span>)}
        </div>
      )}
      <StateView state={ready}>
        <div className="card list-card" style={{ height: p.height ?? 'calc(100vh - 210px)' }}>
          <div role="table" aria-label={p.title} aria-rowcount={rows.length + 1} className="ltable" onKeyDown={gridKey}>
            <div role="row" className="lhead" style={{ gridTemplateColumns: cols }}>
              {p.bulkActions?.length ? <span role="columnheader"><input type="checkbox" aria-label={t('list.select_all')} checked={rows.length > 0 && selRows.length === rows.length} onChange={(e) => setSelected(e.target.checked ? new Set(rows.map(p.getKey)) : new Set())} /></span> : null}
              {p.columns.map((c) => (
                <span key={c.id} role="columnheader" aria-sort={sort?.column === c.id ? (sort.dir === 'asc' ? 'ascending' : 'descending') : c.sortable ? 'none' : undefined}>
                  {c.sortable ? <button className="sort-btn" onClick={() => sortBy(c.id)}>{c.header}<span aria-hidden="true">{sort?.column === c.id ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}</span></button> : c.header}
                </span>
              ))}
            </div>
            <div className="lbody" ref={body} role="rowgroup" onScroll={(e) => onScroll(e.currentTarget.scrollTop)}>
              {!loading && rows.length === 0 ? (
                <div className="state" role="status"><p className="state-title">{t('state.empty.no_match')}</p>{hasFilters && <button className="btn" onClick={() => { setSearch(''); setFilters({}); }}>{t('state.empty.clear_filters')}</button>}</div>
              ) : <div style={{ height: rows.length * rowH }} />}
              {rows.slice(start, end).map((r, i) => {
                const idx = start + i, k = p.getKey(r);
                return (
                  <div key={k} role="row" aria-rowindex={idx + 2} aria-selected={p.bulkActions?.length ? selected.has(k) : undefined} data-row={idx} tabIndex={idx === focusRow ? 0 : -1}
                    className="lrow" style={{ gridTemplateColumns: cols, top: idx * rowH, height: rowH }} onClick={() => { setFocusRow(idx); p.onOpen?.(r); }}>
                    {p.bulkActions?.length ? <span role="cell" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={t('list.select_row')} checked={selected.has(k)} onChange={() => toggle(k)} /></span> : null}
                    {p.columns.map((c) => <span key={c.id} role="cell" className="ellipsis">{c.cell(r)}</span>)}
                  </div>
                );
              })}
            </div>
          </div>
          <div className="lfoot muted" aria-live="polite">{loading ? (rows.length ? t('list.more') : t('state.loading')) : t('list.rows', { count: rows.length.toLocaleString() })}{cursor ? ' +' : ''}</div>
        </div>
      </StateView>
      {confirm.dialog}
    </div>
  );
}

export function SavedViews({ sv, current, onApply, capture }: { sv: NonNullable<ListScreenProps<unknown>['savedViews']>; current: string | null; onApply: (v: SavedView | undefined) => void; capture: () => Omit<SavedView, 'id' | 'name'> }) {
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState('');
  const sel = sv.list.find((v) => v.name === current);
  return (
    <span className="saved-views">
      <select className="input" aria-label={t('list.saved_views')} value={sel?.id ?? ''} onChange={(e) => onApply(sv.list.find((v) => v.id === e.target.value))}>
        <option value="">{t('list.view.none')}</option>
        {sv.list.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
      </select>
      {sel && <button className="btn ghost sm" onClick={() => void sv.remove(sel.id).then(() => onApply(undefined))}>{t('list.view.delete')}</button>}
      {naming ? (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); if (name.trim()) void sv.save({ name: name.trim(), ...capture() }).then(() => { setNaming(false); setName(''); }); }}>
          <input className="input" autoFocus aria-label={t('list.view.name')} placeholder={t('list.view.name')} value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn sm primary" type="submit" disabled={!name.trim()}>{t('list.view.save')}</button>
        </form>
      ) : <button className="btn sm" onClick={() => setNaming(true)}>{t('list.view.save')}</button>}
    </span>
  );
}

// ---------- command palette, shortcut sheet, global shortcuts ----------
export interface PaletteItem { id: string; label: string; group: string; run: () => void }

export function CommandPalette({ open, items, onClose }: { open: boolean; items: PaletteItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [q, setQ] = useState('');
  const [i, setI] = useState(0);
  useEffect(() => { const d = ref.current; if (!d) return; if (open && !d.open) { setQ(''); setI(0); d.showModal(); } if (!open && d.open) d.close(); }, [open]);
  const list = useMemo(() => items.filter((x) => `${x.group} ${x.label}`.toLowerCase().includes(q.toLowerCase())).slice(0, 50), [items, q]);
  const run = (x: PaletteItem | undefined) => { if (!x) return; onClose(); x.run(); };
  return (
    <dialog ref={ref} className="palette" aria-label={t('palette.title')} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}>
      {open && <>
        <input className="input palette-in" autoFocus role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={list[i] ? `pal-${list[i]!.id}` : undefined}
          aria-label={t('palette.placeholder')} placeholder={t('palette.placeholder')} value={q} onChange={(e) => { setQ(e.target.value); setI(0); }}
          onKeyDown={(e) => { if (e.key === 'ArrowDown') { e.preventDefault(); setI((x) => Math.min(list.length - 1, x + 1)); } else if (e.key === 'ArrowUp') { e.preventDefault(); setI((x) => Math.max(0, x - 1)); } else if (e.key === 'Enter') { e.preventDefault(); run(list[i]); } }} />
        <ul id="palette-list" role="listbox" aria-label={t('palette.title')} className="palette-list">
          {list.map((x, j) => <li key={x.id} id={`pal-${x.id}`} role="option" aria-selected={j === i} onMouseEnter={() => setI(j)} onClick={() => run(x)}><span className="muted">{x.group}</span> {x.label}</li>)}
          {!list.length && <li className="muted" role="option" aria-selected="false" aria-disabled="true">{t('palette.empty')}</li>}
        </ul>
      </>}
    </dialog>
  );
}

export function ShortcutSheet({ open, onClose, extra = [] }: { open: boolean; onClose: () => void; extra?: { title: string; shortcuts: Shortcut[] }[] }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = ref.current; if (!d) return; if (open && !d.open) d.showModal(); if (!open && d.open) d.close(); }, [open]);
  const kbd = (k: string) => k.split(' ').map((p, i) => <span key={i}>{i > 0 && ' then '}{p.split('+').map((x, j) => <kbd key={j}>{x === 'mod' ? 'Ctrl/⌘' : x}</kbd>)}</span>);
  return (
    <dialog ref={ref} className="reason-dialog" aria-labelledby="sc-title" onCancel={(e) => { e.preventDefault(); onClose(); }}>
      {open && <>
        <h2 id="sc-title">{t('shortcuts.title')}</h2>
        {[{ title: t('shortcuts.everywhere'), shortcuts: GLOBAL_SHORTCUTS }, ...extra].map((g) => (
          <div key={g.title}><div className="section-title">{g.title}</div>
            <dl className="kv">{g.shortcuts.map((s) => <div key={s.keys} className="kv-pair"><dt>{kbd(s.keys)}</dt><dd>{s.label}</dd></div>)}</dl>
          </div>
        ))}
        <div className="reason-actions"><button className="btn" autoFocus onClick={onClose}>{t('shortcuts.close')}</button></div>
      </>}
    </dialog>
  );
}

/** Wires Ctrl/Cmd+K, `?` and the g-sequences. `go(target)` gets a GLOBAL_SHORTCUTS target. Disabled when `enabled` is false. */
export function useGlobalShortcuts(go: (target: string) => void, enabled = true) {
  const goRef = useRef(go);
  goRef.current = go;
  useEffect(() => {
    if (!enabled) return;
    const seq = createSequencer(GLOBAL_SHORTCUTS);
    const h = (e: KeyboardEvent) => {
      if (isTyping(e.target) && !(e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey))) return;
      if (document.querySelector('dialog[open]') && !(e.ctrlKey || e.metaKey)) return;
      const to = seq(e);
      if (to) { e.preventDefault(); goRef.current(to); }
    };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [enabled]);
}

// ---------- theme picker (C-27: high contrast included) ----------
export function ThemePicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const opts = ['system', ...THEMES];
  return (
    <div className="seg" role="radiogroup" aria-label={t('theme.label')}>
      {opts.map((o) => <button key={o} role="radio" aria-checked={o === value} onClick={() => onChange(o)}>{t(`theme.${o}` as 'theme.light')}</button>)}
    </div>
  );
}
/** Applies a theme setting to the document (system follows the OS, including prefers-contrast). */
export function applyTheme(theme: string | undefined) {
  const root = document.documentElement;
  if (theme && (THEMES as readonly string[]).includes(theme)) root.dataset.theme = theme;
  else delete root.dataset.theme;
}

// ---------- posture ring gauge (item 52) ----------
export function PostureRing({ score, size = 132 }: { score: number | null; size?: number }) {
  const r = size / 2 - 10, c = 2 * Math.PI * r;
  const b = score == null ? null : band(score);
  const sev = b ? bandSeverity(b.id) : 'INFO';
  return (
    <div className="ring" style={{ width: size }} aria-label={score == null ? t('home.posture') : `${t('home.posture')} ${score} of 100, ${b!.label}`} role="img">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--grid)" strokeWidth="10" />
        {score != null && <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={sev === 'INFO' ? 'var(--good)' : SEVERITY[sev].color} strokeWidth="10" strokeLinecap="round"
          strokeDasharray={`${(c * score) / 100} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} className="ring-arc" />}
      </svg>
      <div className="ring-cap"><span className="ring-num num">{score ?? '—'}</span>{b && <span className="ring-band" style={{ color: sev === 'INFO' ? 'var(--good-text)' : SEVERITY[sev].text }}>{b.label}</span>}</div>
    </div>
  );
}
