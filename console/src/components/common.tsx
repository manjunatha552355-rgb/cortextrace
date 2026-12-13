// Shared console components: the five screen states, banners, dialogs, tabs and small field helpers.
// Built on @cortextrace/ui (Card, Empty, SeverityLabel ...) and the console strings catalogue.
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Empty } from '../../../src/renderer/ui/components.tsx';
import type { ScreenState } from '../../../src/renderer/ui/contracts.ts';
import { ct, type ConsoleKey } from '../strings.ts';
import { absTime, relTime } from '../vm/format.ts';
import { ApiFailure, classify } from '../vm/errors.ts';
import { loginUrl } from '../vm/token.ts';
import type { Role } from '../types.ts';

export type ConsoleState = ScreenState | { kind: 'unavailable'; what: ConsoleKey };

export function Skeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="skeleton" role="status" aria-live="polite" aria-busy="true">
      <span className="sr-only">{ct('state.loading')}</span>
      {Array.from({ length: rows }, (_, i) => <div key={i} className="skel-row" aria-hidden />)}
    </div>
  );
}

export function ErrorState({ message, supportId, onRetry }: { message: string; supportId: string; onRetry: () => void }) {
  return (
    <div className="state state-error" role="alert">
      <p className="state-title">{ct('state.error.title')}</p>
      <p>{message}</p>
      <p className="muted mono">{ct('state.error.support_id', { id: supportId })}</p>
      <button className="btn primary" onClick={onRetry}>{ct('state.error.retry')}</button>
    </div>
  );
}
export function DeniedState({ role }: { role: Role }) {
  return (
    <div className="state state-denied" role="alert">
      <p className="state-title">{ct('state.denied.title')}</p>
      <p>{ct('state.denied.role', { role })}</p>
    </div>
  );
}
export function UnavailableState({ what }: { what: ConsoleKey }) {
  return (
    <div className="state state-unavailable" role="status">
      <p className="state-title">{ct('state.unavailable.title')}</p>
      <p>{ct('state.unavailable.body', { what: ct(what) })}</p>
    </div>
  );
}

/** Renders the right state for loading, empty, error, offline, permission denied and not-available; `ready` shows the children. */
export function StateView({ state, children }: { state: ConsoleState; children: ReactNode }) {
  switch (state.kind) {
    case 'loading': return <Skeleton />;
    case 'ready': return <>{children}</>;
    case 'empty': return <Empty title={state.title}><button className="btn primary" onClick={state.cta.onClick}>{state.cta.label}</button></Empty>;
    case 'error': return <ErrorState message={state.message} supportId={state.support_id} onRetry={state.onRetry} />;
    case 'offline': return <Banner kind="offline" lastSync={state.last_sync_at} />;
    case 'permission_denied': return <DeniedState role={state.required_role} />;
    case 'unavailable': return <UnavailableState what={state.what} />;
  }
}

/** Map a failed load to a ConsoleState (used by every screen). */
export function failureState(e: unknown, retry: () => void, role: Role, what?: ConsoleKey): ConsoleState {
  const f = classify(e, role);
  switch (f.kind) {
    case 'offline': return { kind: 'offline', last_sync_at: null };
    case 'permission_denied': return { kind: 'permission_denied', required_role: f.required_role };
    case 'unavailable': return { kind: 'unavailable', what: what ?? 'unavail.live' };
    case 'error': return { kind: 'error', message: f.message, support_id: f.support_id, onRetry: retry };
    default: return { kind: 'error', message: e instanceof ApiFailure ? e.message : ct('err.generic'), support_id: e instanceof ApiFailure ? e.supportId : '-', onRetry: retry };
  }
}

export function Banner({ kind, lastSync, children }: { kind: 'offline' | 'degraded' | 'info'; lastSync?: number | null; children?: ReactNode }) {
  const text = kind === 'offline'
    ? (lastSync ? ct('banner.offline', { time: relTime(lastSync, Date.now()) }) : ct('banner.offline_never'))
    : kind === 'degraded' ? ct('banner.degraded') : null;
  return <div className={`banner banner-${kind}`} role={kind === 'info' ? 'status' : 'alert'}>{text}{children}</div>;
}

/** A label with its control; the control gets the id so screen readers read the label. */
export function Field({ label, children, hint }: { label: string; children: (id: string) => ReactNode; hint?: string }) {
  const id = useId();
  return <div className="field"><label htmlFor={id}>{label}</label>{children(id)}{hint && <div className="muted hint-text">{hint}</div>}</div>;
}

export function Modal({ title, onClose, children, footer, wide }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    const first = ref.current?.querySelector<HTMLElement>('textarea, input, select, button:not([data-close])');
    (first ?? ref.current)?.focus();
    return () => prev?.focus?.();
  }, []);
  const key = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') { e.stopPropagation(); onClose(); return; }
    if (e.key !== 'Tab' || !ref.current) return;
    const f = [...ref.current.querySelectorAll<HTMLElement>('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)')];
    if (!f.length) return;
    const first = f[0]!, last = f[f.length - 1]!;
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  };
  return (
    <>
      <div className="scrim" onClick={onClose} />
      <div className={`modal${wide ? ' wide' : ''}`} role="dialog" aria-modal="true" aria-labelledby={titleId} ref={ref} tabIndex={-1} onKeyDown={key}>
        <h2 id={titleId}>{title}</h2>
        <div className="modal-b">{children}</div>
        {footer && <div className="modal-f">{footer}</div>}
      </div>
    </>
  );
}

/** Step-up: a sensitive call needs a fresh sign-in; offer it with the current page as the return path. */
export function StepUpNotice() {
  const back = location.pathname + location.search;
  return (
    <div className="notice notice-warn" role="alert">
      <p>{ct('auth.step_up')}</p>
      <a className="btn primary" href={loginUrl('oidc', back)}>{ct('auth.step_up_btn')} (OIDC)</a>{' '}
      <a className="btn" href={loginUrl('saml', back)}>{ct('auth.step_up_btn')} (SAML)</a>
    </div>
  );
}
export function FailureNotice({ error }: { error: unknown }) {
  if (!error) return null;
  const f = classify(error);
  if (f.kind === 'step_up') return <StepUpNotice />;
  const e = error instanceof ApiFailure ? error : null;
  return (
    <div className="notice notice-error" role="alert">
      <p>{f.kind === 'permission_denied' ? ct('state.denied.role', { role: f.required_role }) : e?.message ?? ct('err.generic')}</p>
      {e && e.supportId !== '-' && <p className="muted mono">{ct('state.error.support_id', { id: e.supportId })}</p>}
    </div>
  );
}

export function Time({ ts }: { ts: number | null | undefined }) {
  if (ts == null) return <span className="muted">{ct('common.never')}</span>;
  return <time dateTime={new Date(ts).toISOString()} title={absTime(ts)}>{relTime(ts, Date.now())}</time>;
}

export function Tabs<T extends string>({ tabs, active, onChange }: { tabs: { id: T; label: string }[]; active: T; onChange: (t: T) => void }) {
  const idx = tabs.findIndex((t) => t.id === active);
  const onKey = (e: React.KeyboardEvent) => {
    const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (d) { e.preventDefault(); const n = tabs[(idx + d + tabs.length) % tabs.length]!; onChange(n.id); document.getElementById(`tab-${n.id}`)?.focus(); }
  };
  return (
    <div className="tabs" role="tablist" aria-label={ct('tabs.label')} onKeyDown={onKey}>
      {tabs.map((t) => (
        <button key={t.id} id={`tab-${t.id}`} role="tab" aria-selected={t.id === active} aria-controls={t.id === active ? `panel-${t.id}` : undefined} tabIndex={t.id === active ? 0 : -1} className="tab" onClick={() => onChange(t.id)}>{t.label}</button>
      ))}
    </div>
  );
}
export const TabPanel = ({ id, children }: { id: string; children: ReactNode }) => <div role="tabpanel" id={`panel-${id}`} aria-labelledby={`tab-${id}`} tabIndex={0} className="tab-panel">{children}</div>;

export function CopyButton({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  return <button className="btn sm" onClick={() => { void navigator.clipboard?.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }); }}>{done ? ct('common.copied') : ct('common.copy')}</button>;
}

export const Pill = ({ tone, children }: { tone?: 'good' | 'warn' | 'bad' | 'neutral'; children: ReactNode }) => <span className={`pill pill-${tone ?? 'neutral'}`}>{children}</span>;
export const Mono = ({ children }: { children: ReactNode }) => <span className="mono ellipsis" title={typeof children === 'string' ? children : undefined}>{children}</span>;
export function PageHeader({ title, children, back }: { title: ReactNode; children?: ReactNode; back?: ReactNode }) {
  return <div className="page-h">{back}<h1>{title}</h1><div className="page-actions">{children}</div></div>;
}
