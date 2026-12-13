// Desktop-only components (IPC, desktop helpers). The shared library lives in ./ui/ and is re-exported here so every
// existing `from '../ui.tsx'` import keeps working.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { TYPE_LABEL, fmtDateTime, fmtDuration, agentName, seriesColor, invoke, type EventRow } from './lib.ts';
import { Drawer, SevBadge } from './ui/components.tsx';
import { t } from './ui/strings.ts';

export * from './ui/index.ts';

export function AgentChip({ type }: { type: string }) {
  return <span className="chip"><span className="swatch" style={{ background: seriesColor(type) }} />{agentName(type)}</span>;
}

export function EventInspector({ event, onClose, onOpenSession, onFilterCorrelation, extra }: { event: EventRow; onClose: () => void; onOpenSession?: (id: string) => void; onFilterCorrelation?: (id: string) => void; extra?: ReactNode }) {
  return (
    <Drawer title={TYPE_LABEL[event.event_type] ?? event.event_type} onClose={onClose}
      actions={<button className="btn sm" onClick={() => void navigator.clipboard.writeText(JSON.stringify(event, null, 2))}>{t('evt.copy')}</button>}>
      {extra}
      <dl className="kv">
        <dt>{t('evt.summary')}</dt><dd className="mono">{event.summary ?? '—'}</dd>
        <dt>{t('evt.time')}</dt><dd>{fmtDateTime(event.timestamp)} <span className="muted num">({event.timestamp})</span></dd>
        <dt>{t('evt.severity')}</dt><dd><SevBadge s={event.severity} /> <span className="muted">{t('evt.risk', { n: Math.round(event.risk_score) })}</span></dd>
        <dt>{t('evt.agent')}</dt><dd><AgentChip type={event.agent_type} /> {event.agent_version && <span className="muted">v{event.agent_version}</span>}</dd>
        <dt>{t('evt.session')}</dt><dd>{event.session_id ? <button className="btn sm" onClick={() => onOpenSession?.(event.session_id!)}>{event.session_id}</button> : '—'}</dd>
        <dt>{t('evt.source')}</dt><dd>{event.source} · {event.fidelity === 'inferred' ? <span title={t('evt.inferred_why')}>{t('evt.inferred')}</span> : t('evt.observed')}</dd>
        <dt>{t('evt.process')}</dt><dd className="num">{event.process_id ?? '—'}{event.parent_process_id ? ` ← ${event.parent_process_id}` : ''}</dd>
        <dt>{t('evt.workspace')}</dt><dd className="mono">{event.workspace ?? '—'}</dd>
        <dt>{t('evt.duration')}</dt><dd>{fmtDuration(event.duration_ms)}</dd>
        <dt>{t('evt.correlation')}</dt><dd>{event.correlation_id ? <button className="btn sm" onClick={() => onFilterCorrelation?.(event.correlation_id!)}>{event.correlation_id}</button> : '—'}</dd>
        <dt>{t('evt.trace')}</dt><dd className="mono">{event.trace_id ?? '—'} {event.span_id ? `/ ${event.span_id}` : ''}{event.parent_span_id ? ` ← ${event.parent_span_id}` : ''}</dd>
        <dt>{t('evt.labels')}</dt><dd style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>{event.security_labels.length ? event.security_labels.map((l) => <span key={l} className={`badge${l === 'untrusted_input' ? ' untrusted' : ''}`}>{l === 'untrusted_input' ? t('evt.untrusted') : l}</span>) : '—'}</dd>
        <dt>{t('evt.id')}</dt><dd className="mono">{event.event_id} <span className="muted">{t('evt.schema', { n: event.event_version })}</span></dd>
      </dl>
      <div className="section-title">{t('evt.payload')}</div>
      <pre className="json">{JSON.stringify(event.payload, null, 2)}</pre>
    </Drawer>
  );
}

// ---------- reason-required confirmation (principle 5, item 80) ----------
type ReasonRequest = { items: string[]; resolve: (v: string | null) => void };
let openReason: ((items: string[]) => Promise<string | null>) | null = null;

/** Mounted once in App. A native <dialog> gives modal focus trapping and Esc-to-cancel without extra code. */
export function ReasonHost() {
  const [req, setReq] = useState<ReasonRequest | null>(null);
  const [text, setText] = useState('');
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    openReason = (items) => new Promise((resolve) => { setText(''); setReq({ items, resolve }); });
    return () => { openReason = null; };
  }, []);
  useEffect(() => { if (req && !ref.current?.open) ref.current?.showModal(); }, [req]);
  const close = (v: string | null) => { ref.current?.close(); req?.resolve(v); setReq(null); };
  return (
    <dialog ref={ref} className="reason-dialog" aria-labelledby="reason-title" aria-describedby="reason-desc" onCancel={(e) => { e.preventDefault(); close(null); }}>
      {req && (
        <form onSubmit={(e) => { e.preventDefault(); if (text.trim()) close(text.trim()); }}>
          <h2 id="reason-title"><span className="sev-icon" aria-hidden="true">!</span>{t('weaken.title')}</h2>
          <div id="reason-desc">
            <ul>{req.items.map((i) => <li key={i}>{i[0]!.toUpperCase() + i.slice(1)}</li>)}</ul>
            <p className="dim">{t('weaken.audit')}</p>
          </div>
          <label htmlFor="reason-input">{t('gate.reason')} <span className="dim">{t('weaken.required')}</span></label>
          <textarea id="reason-input" className="input" autoFocus required maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} placeholder={t('weaken.example')} />
          <div className="reason-actions">
            <button type="button" className="btn" onClick={() => close(null)}>{t('confirm.cancel')}</button>
            <button type="submit" className="btn primary" disabled={!text.trim()}>{t('weaken.confirm')}</button>
          </div>
        </form>
      )}
    </dialog>
  );
}

const REASON_RE = /reason_required: a reason is required to (.+)$/;
export const ipcMessage = (e: unknown) => String((e as Error)?.message ?? e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');

/**
 * Invokes a mutating channel. If the main process refuses it for lack of a reason, asks the user for one and retries.
 * Resolves to null when the user cancels.
 */
export async function mutate<T = unknown>(channel: string, args: Record<string, unknown>): Promise<T | null> {
  try {
    return await invoke<T>(channel, args);
  } catch (e) {
    const m = REASON_RE.exec(ipcMessage(e));
    if (!m || !openReason) throw e;
    const reason = await openReason(m[1]!.split(', '));
    if (reason == null) return null;
    return invoke<T>(channel, { ...args, reason });
  }
}
