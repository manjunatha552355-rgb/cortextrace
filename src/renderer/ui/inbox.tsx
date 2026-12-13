// Approval inbox on one screen (item 56): urgency-ordered card list, full-context detail, J/K/A/D/I/Enter shortcuts,
// mine/groups/all filters, a slide-up detail and large buttons on mobile, expired and decided-elsewhere states.
// Data-agnostic: the desktop feeds local gate approvals, the console feeds fleet approvals (src/contracts/fleet.ts).
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { Severity } from '../../core/schema.ts';
import { SeverityLabel, RiskMeter } from './components.tsx';
import { SEVERITY } from './tokens.ts';
import { Time } from './screens.tsx';
import { t } from './strings.ts';
import { waitTime } from './format.ts';
import { bulkBlocked } from './inbox-model.ts';
import { createSequencer, isTyping, INBOX_SHORTCUTS } from './shortcuts.ts';

export interface InboxItem {
  id: string; severity: Severity; risk_score: number; kind: string; target: string; agent_type: string; user: string | null; device: string | null;
  session_id: string | null; created_at: number; expires_at: number; status: 'pending' | 'approved' | 'denied' | 'expired' | 'abandoned';
  reasons: string[]; policy_ids: string[]; approvers: string[]; approver: string | null; channel: string | null; decided_at: number | null;
  /** what happens on timeout, shown on expired cards */
  timeout_outcome?: string;
  mine?: boolean; my_groups?: boolean;
  /** identity of the requested action (kind + target + arguments); bulk decisions need every selected card to share it */
  same_key?: string;
}
export interface InboxContext { similar: { decision: string; at: number; outcome?: string }[]; recent: { at: number; summary: string }[] }
export type InboxVerdict = 'approve' | 'deny' | 'ask';

/** Urgency order: severity, then time waiting (oldest first). Pending before decided. Pure, exported for tests. */
export const urgencyOrder = (a: InboxItem, b: InboxItem) =>
  Number(b.status === 'pending') - Number(a.status === 'pending') || SEVERITY[b.severity].rank - SEVERITY[a.severity].rank || a.created_at - b.created_at;
export const reasonRequired = (i: InboxItem, v: InboxVerdict) => v === 'deny' || (v === 'approve' && SEVERITY[i.severity].rank >= 3);

export function ApprovalInbox({ items, onDecide, onBulkDecide, loadContext, renderActions, onOpenEvents, filterable = true, now: nowProp }: {
  items: InboxItem[];
  onDecide?: (item: InboxItem, verdict: InboxVerdict, reason: string) => Promise<void>;
  /** enables selection checkboxes and the bulk bar (approve or deny only); the reason rules are the same as for one card */
  onBulkDecide?: (items: InboxItem[], verdict: 'approve' | 'deny', reason: string) => Promise<void>;
  loadContext?: (item: InboxItem) => Promise<InboxContext>;
  /** replaces the default decision buttons (desktop reuses its gate controls); buttons carry data-inbox-action */
  renderActions?: (item: InboxItem, done: () => void) => ReactNode;
  onOpenEvents?: (item: InboxItem) => void;
  filterable?: boolean;
  now?: number;
}) {
  const [filter, setFilter] = useState<'mine' | 'groups' | 'all'>('all');
  const [sev, setSev] = useState<Severity | ''>('');
  const [agent, setAgent] = useState('');
  const [selId, setSelId] = useState<string | null>(null);
  const [sheet, setSheet] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [ctx, setCtx] = useState<InboxContext | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [bulkReason, setBulkReason] = useState('');
  const [bulkErr, setBulkErr] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const prev = useRef(new Map<string, InboxItem>());
  const list = useMemo(() => items.filter((i) => (filter === 'all' || (filter === 'mine' ? i.mine : i.my_groups)) && (!sev || SEVERITY[i.severity].rank >= SEVERITY[sev].rank) && (!agent || i.agent_type === agent)).sort(urgencyOrder), [items, filter, sev, agent]);
  const sel = list.find((i) => i.id === selId) ?? list.find((i) => i.status === 'pending') ?? null;
  // selection only holds cards that still exist and are pending
  const selected = useMemo(() => list.filter((i) => checked.has(i.id) && i.status === 'pending'), [list, checked]);
  const blocked = selected.length ? bulkBlocked(selected) : null;
  const toggle = (id: string) => setChecked((c) => { const n = new Set(c); if (!n.delete(id)) n.add(id); return n; });
  const runBulk = async (verdict: 'approve' | 'deny') => {
    if (blocked || !onBulkDecide) return;
    if (verdict === 'deny' && !bulkReason.trim()) { setBulkErr(t('inbox.bulk.reason_deny')); return; }
    setBulkBusy(true); setBulkErr(null);
    try { await onBulkDecide(selected, verdict, bulkReason.trim()); setChecked(new Set()); setBulkReason(''); setNotice(t('inbox.bulk.done', { count: selected.length })); }
    catch (e) { setBulkErr(String((e as Error)?.message ?? e)); } finally { setBulkBusy(false); }
  };
  const agents = useMemo(() => [...new Set(items.map((i) => i.agent_type))], [items]);
  // an approval decided elsewhere while viewing: say who decided it and where
  useEffect(() => {
    for (const i of items) {
      const p = prev.current.get(i.id);
      if (p?.status === 'pending' && i.status !== 'pending' && i.id === sel?.id && i.channel && i.channel !== 'self') setNotice(t('inbox.decided_elsewhere', { who: i.approver ?? 'someone', channel: i.channel }));
    }
    prev.current = new Map(items.map((i) => [i.id, i]));
  }, [items]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { setCtx(null); if (sel && loadContext) void loadContext(sel).then(setCtx).catch(() => setCtx(null)); }, [sel?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const detailRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const seq = createSequencer(INBOX_SHORTCUTS);
    const h = (e: KeyboardEvent) => {
      if (isTyping(e.target) || document.querySelector('dialog[open]') || e.ctrlKey || e.metaKey) return;
      const to = seq(e);
      if (!to) return;
      const idx = list.findIndex((i) => i.id === sel?.id);
      if (to === 'next' || to === 'prev') { const n = list[Math.max(0, Math.min(list.length - 1, idx + (to === 'next' ? 1 : -1)))]; if (n) { setSelId(n.id); setNotice(null); } }
      else if (to === 'open') setSheet(true);
      else if (to === 'select') { if (!onBulkDecide || !sel || sel.status !== 'pending') return; toggle(sel.id); }
      else {
        const b = detailRef.current?.querySelector<HTMLButtonElement>(`[data-inbox-action="${to}"]`);
        if (!b) return;
        const reason = detailRef.current?.querySelector<HTMLTextAreaElement>('[data-inbox-reason]');
        if (sel && reason && !reason.value.trim() && reasonRequired(sel, to as InboxVerdict)) { reason.focus(); e.preventDefault(); return; }
        b.click();
      }
      e.preventDefault();
    };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [list, sel, onBulkDecide]);
  const now = nowProp ?? Date.now();
  const pending = list.filter((i) => i.status === 'pending');

  return (
    <div className="inbox">
      {filterable && (
        <div className="toolbar">
          <div className="seg" role="group" aria-label={t('inbox.whose')}>
            {(['mine', 'groups', 'all'] as const).map((f) => <button key={f} aria-pressed={filter === f} onClick={() => setFilter(f)}>{t(`inbox.filter.${f}`)}</button>)}
          </div>
          <select className="input" aria-label={t('list.filter.severity')} value={sev} onChange={(e) => setSev(e.target.value as Severity | '')}><option value="">{t('list.filter.severity')}: {t('list.filter.any')}</option>{(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Severity[]).map((s) => <option key={s} value={s}>{SEVERITY[s].label}+</option>)}</select>
          <select className="input" aria-label={t('list.filter.agent')} value={agent} onChange={(e) => setAgent(e.target.value)}><option value="">{t('list.filter.agent')}: {t('list.filter.any')}</option>{agents.map((a) => <option key={a} value={a}>{a}</option>)}</select>
          <div className="grow" />
          <span className="muted">{onBulkDecide ? t('inbox.keys_bulk', { n: pending.length }) : t('inbox.keys', { n: pending.length })}</span>
        </div>
      )}
      {onBulkDecide && selected.length > 0 && (
        <div className="toolbar bulk-bar" role="region" aria-label={t('inbox.bulk.region')} data-testid="inbox-bulk-bar">
          <strong>{t('list.selected', { count: selected.length })}</strong>
          <label className="sr-only" htmlFor="inbox-bulk-reason">{t('inbox.bulk.reason')}</label>
          <input id="inbox-bulk-reason" className="input" style={{ flex: '1 1 220px' }} maxLength={2000} placeholder={t('inbox.bulk.reason')} value={bulkReason} onChange={(e) => setBulkReason(e.target.value)} />
          <button className="btn sm primary" data-testid="inbox-bulk-approve" disabled={!!blocked || bulkBusy} onClick={() => void runBulk('approve')}>{t('inbox.bulk.approve')}</button>
          <button className="btn sm danger" data-testid="inbox-bulk-deny" disabled={!!blocked || bulkBusy} onClick={() => void runBulk('deny')}>{t('inbox.bulk.deny')}</button>
          <button className="btn sm ghost" onClick={() => setChecked(new Set())}>{t('inbox.bulk.clear')}</button>
          {blocked && <span className="banner warn" role="status" style={{ margin: 0 }} data-testid="inbox-bulk-why">{t(blocked)}</span>}
          {bulkErr && <span className="banner warn" role="alert" style={{ margin: 0 }}>{bulkErr}</span>}
        </div>
      )}
      {!list.length ? (
        <div className="card"><div className="state celebrate" role="status"><div className="celebrate-mark" aria-hidden="true">✓</div><p className="state-title">{t('inbox.empty')}</p><p className="dim">{t('inbox.empty_hint')}</p></div></div>
      ) : (
        <div className="inbox-panes">
          <ul className="inbox-list" aria-label={t('inbox.list')}>
            {list.map((i) => (
              <li key={i.id} className="inbox-li">
                {onBulkDecide && i.status === 'pending' && <input type="checkbox" className="inbox-check" aria-label={t('inbox.bulk.select', { target: i.target.slice(0, 80) })} checked={checked.has(i.id)} onChange={() => toggle(i.id)} data-testid="inbox-check" />}
                <button className={`inbox-card ${i.id === sel?.id ? 'on' : ''} ${i.status !== 'pending' ? 'done' : ''}`} aria-current={i.id === sel?.id ? 'true' : undefined} onClick={() => { setSelId(i.id); setSheet(true); setNotice(null); }} data-testid="inbox-card">
                  <span className="inbox-card-h"><SeverityLabel s={i.severity} /><span className="dim">{i.agent_type}</span><span className="muted" style={{ marginLeft: 'auto' }}>{i.status === 'pending' ? `waiting ${waitTime(now - i.created_at)}` : i.status}</span></span>
                  <span className="mono ellipsis inbox-target">{i.kind}: {i.target}</span>
                  {i.status === 'expired' && <span className="dim">{t('inbox.expired', { outcome: i.timeout_outcome ?? 'denied' })}</span>}
                </button>
              </li>
            ))}
          </ul>
          {sel && (
            <section className={`inbox-detail card ${sheet ? 'sheet-open' : ''}`} ref={detailRef} aria-label={t('inbox.selected')} data-testid="inbox-detail">
              <div className="card-b">
                <button className="btn ghost sm sheet-close" onClick={() => setSheet(false)} aria-label={t('inbox.close_details')}>{t('shortcuts.close')}</button>
                {notice && <div className="banner" role="status" style={{ margin: '0 0 10px' }}>{notice}</div>}
                <div className="inbox-detail-h"><SeverityLabel s={sel.severity} /><strong>{sel.kind}</strong><span className="dim">{sel.agent_type}</span>{sel.status === 'pending' && <span className="muted" style={{ marginLeft: 'auto' }}>{t('inbox.expires')} <Time ts={sel.expires_at} /></span>}</div>
                <pre className="json gate-target" data-testid="inbox-target">{sel.target}</pre>
                <dl className="kv">
                  <div className="kv-pair"><dt>{t('inbox.user')}</dt><dd>{sel.user ?? '—'}</dd></div>
                  <div className="kv-pair"><dt>{t('inbox.device')}</dt><dd className="mono">{sel.device ?? '—'}</dd></div>
                  <div className="kv-pair"><dt>{t('inbox.session')}</dt><dd className="mono">{sel.session_id ?? '—'}</dd></div>
                  <div className="kv-pair"><dt>{t('inbox.policy')}</dt><dd>{sel.policy_ids.join(', ') || 'built-in risk rules'}</dd></div>
                  <div className="kv-pair"><dt>{t('inbox.risk')}</dt><dd><RiskMeter score={sel.risk_score} width={180} /></dd></div>
                  <div className="kv-pair"><dt>{t('inbox.why')}</dt><dd><ul className="tight">{sel.reasons.length ? sel.reasons.map((r) => <li key={r}>{r}</li>) : <li>{t('inbox.why_default')}</li>}</ul></dd></div>
                </dl>
                {ctx && <>
                  <div className="section-title">{t('inbox.similar')}</div>
                  {ctx.similar.length ? <ul className="tight">{ctx.similar.slice(0, 5).map((s, k) => <li key={k}>{s.decision} · <Time ts={s.at} />{s.outcome ? ` · ${s.outcome}` : ''}</li>)}</ul> : <div className="muted">{t('inbox.none')}</div>}
                  <div className="section-title">{t('inbox.recent')}</div>
                  {ctx.recent.length ? <ul className="tight mono">{ctx.recent.slice(0, 8).map((r, k) => <li key={k}><Time ts={r.at} /> {r.summary}</li>)}</ul> : <div className="muted">{t('inbox.none')}</div>}
                </>}
                {sel.status === 'pending'
                  ? (renderActions ? renderActions(sel, () => setNotice(t('inbox.continued'))) : <DefaultActions item={sel} onDecide={onDecide} onDone={(v) => setNotice(v === 'approve' ? t('inbox.continued') : null)} />)
                  : <div className="banner" role="status">{sel.status === 'expired' ? t('inbox.expired', { outcome: sel.timeout_outcome ?? 'denied' }) : `${sel.status} by ${sel.approver ?? 'unknown'}${sel.channel ? ` in ${sel.channel}` : ''}`}
                    {sel.status === 'approved' && onOpenEvents && <button className="btn sm" onClick={() => onOpenEvents(sel)}>{t('inbox.resulting')}</button>}</div>}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}

function DefaultActions({ item, onDecide, onDone }: { item: InboxItem; onDecide?: (i: InboxItem, v: InboxVerdict, reason: string) => Promise<void>; onDone: (v: InboxVerdict) => void }) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { setReason(''); setErr(null); }, [item.id]);
  const go = async (v: InboxVerdict) => {
    if (reasonRequired(item, v) && !reason.trim()) { setErr(v === 'deny' ? 'A reason is required to deny.' : `A reason is required to approve a ${SEVERITY[item.severity].label.toLowerCase()} action.`); return; }
    setBusy(true); setErr(null);
    try { await onDecide?.(item, v, reason.trim()); onDone(v); } catch (e) { setErr(String((e as Error)?.message ?? e)); } finally { setBusy(false); }
  };
  return (
    <div className="gate-controls">
      <label htmlFor={`inbox-reason-${item.id}`} className="dim">{reasonRequired(item, 'approve') ? t('inbox.reason_req') : t('inbox.reason_deny')}</label>
      <textarea id={`inbox-reason-${item.id}`} data-inbox-reason className="input" rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
      {err && <div className="banner warn" role="alert" style={{ margin: 0 }}>{err}</div>}
      <div className="gate-buttons inbox-buttons">
        <button className="btn primary lg" data-inbox-action="approve" disabled={busy} onClick={() => void go('approve')}>{t('inbox.approve')}</button>
        <button className="btn danger lg" data-inbox-action="deny" disabled={busy} onClick={() => void go('deny')}>{t('inbox.deny')}</button>
        <button className="btn lg" data-inbox-action="ask" disabled={busy || !reason.trim()} title={t('inbox.ask_hint')} onClick={() => void go('ask')}>{t('inbox.ask')}</button>
      </div>
    </div>
  );
}
