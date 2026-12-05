// Approvals inbox (items 3, 56): urgency-ordered cards, a detail pane on wide screens and a single-column list with
// large Approve and Deny buttons on mobile width. Keyboard: J and K move, A approve, D deny, I ask for info, Enter open.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Drawer, SeverityLabel } from '../../../src/renderer/ui/components.tsx';
import { ct } from '../strings.ts';
import { allPages, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync, useInterval } from '../hooks.ts';
import { navigate, useParam } from '../router.ts';
import { byUrgency, inboxKey, isMine, reasonRequired } from '../vm/approvals.ts';
import { ApiFailure } from '../vm/errors.ts';
import { absTime, relTime } from '../vm/format.ts';
import type { Approval } from '../types.ts';
import { FailureNotice, Field, Modal, PageHeader, Pill, Skeleton, StateView, Time, failureState } from '../components/common.tsx';

type Verdict = 'approve' | 'deny' | 'ask';

function DecisionDialog({ a, verdict, onClose, onDone }: { a: Approval; verdict: Verdict; onClose: () => void; onDone: (v: Verdict, a: Approval) => void }) {
  const [reason, setReason] = useState('');
  const [scope, setScope] = useState<'once' | 'session'>('once');
  const [question, setQuestion] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const need = reasonRequired(verdict, a.severity);
  const ok = verdict === 'ask' ? question.trim().length > 0 : !need || reason.trim().length > 0;
  const go = async () => {
    setBusy(true); setError(null);
    const base = `/v2/approvals/${encodeURIComponent(a.approval_id)}`;
    try {
      const r = verdict === 'approve' ? await post<Approval>(`${base}/approve`, { scope, ...(reason.trim() ? { reason: reason.trim() } : {}) })
        : verdict === 'deny' ? await post<Approval>(`${base}/deny`, { reason: reason.trim() }) : await post<Approval>(`${base}/ask-info`, { question: question.trim() });
      onDone(verdict, r);
    } catch (e) { setError(e); setBusy(false); }
  };
  const label = verdict === 'approve' ? ct('approvals.approve') : verdict === 'deny' ? ct('approvals.deny') : ct('approvals.ask');
  return (
    <Modal title={`${label}: ${a.action.kind} ${a.action.target}`.slice(0, 120)} onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{ct('common.cancel')}</button><button className={`btn ${verdict === 'deny' ? 'danger-fill' : 'primary'}`} disabled={!ok || busy} onClick={() => void go()}>{busy ? ct('common.working') : label}</button></>}>
      <p><SeverityLabel s={a.severity} /> {a.explanation.what}</p>
      {verdict === 'ask' ? (
        <Field label={ct('approvals.question')}>{(id) => <textarea id={id} className="input" rows={3} maxLength={1000} value={question} onChange={(e) => setQuestion(e.target.value)} />}</Field>
      ) : (
        <>
          {verdict === 'approve' && <Field label={ct('approvals.scope')}>{(id) => <select id={id} className="input" value={scope} onChange={(e) => setScope(e.target.value as typeof scope)}><option value="once">{ct('approvals.scope.once')}</option><option value="session">{ct('approvals.scope.session')}</option></select>}</Field>}
          <Field label={need ? ct('confirm.reason') : ct('approvals.reason_optional')}>{(id) => <textarea id={id} className="input" rows={3} maxLength={2000} value={reason} required={need} aria-required={need} onChange={(e) => setReason(e.target.value)} />}</Field>
          {need && !reason.trim() && <p className="muted">{ct('approvals.reason_needed')}</p>}
          <p className="muted">{ct('confirm.audited')}</p>
        </>
      )}
      <FailureNotice error={error} />
    </Modal>
  );
}

function Detail({ a, onAsk }: { a: Approval; onAsk: () => void }) {
  return (
    <div className="approval-detail">
      <h2><SeverityLabel s={a.severity} /> {a.action.kind}</h2>
      <section><h3>{ct('approvals.what')}</h3><p>{a.explanation.what}</p></section>
      <section><h3>{ct('approvals.why')}</h3><p>{a.explanation.why}</p>
        {a.rule_ids.length > 0 && <p className="muted mono">{a.rule_ids.join(', ')}</p>}</section>
      <section><h3>{ct('approvals.next')}</h3><p>{a.explanation.next}</p></section>
      <dl className="kv">
        <div className="kv-row"><dt>{ct('approvals.target')}</dt><dd className="mono">{a.action.target}</dd></div>
        <div className="kv-row"><dt>{ct('approvals.agent')}</dt><dd>{a.agent_type}</dd></div>
        <div className="kv-row"><dt>{ct('approvals.device')}</dt><dd><a href={`/console/devices/${encodeURIComponent(a.device_id)}`} onClick={(e) => { e.preventDefault(); navigate(`/devices/${encodeURIComponent(a.device_id)}`); }}>{a.device_id}</a></dd></div>
        {a.session_id && <div className="kv-row"><dt>{ct('approvals.session')}</dt><dd><a href={`/console/events?session=${encodeURIComponent(a.session_id)}`} onClick={(e) => { e.preventDefault(); navigate(`/events?session=${encodeURIComponent(a.session_id!)}`); }}>{a.session_id}</a></dd></div>}
        <div className="kv-row"><dt>{ct('approvals.status')}</dt><dd>{ct(`approvals.status.${a.status}`)}{a.approver ? ` (${a.approver})` : ''}</dd></div>
        <div className="kv-row"><dt>{ct('approvals.risk', { score: Math.round(a.risk_score) })}</dt><dd><span className="num">{Math.round(a.risk_score)}</span></dd></div>
        <div className="kv-row"><dt>{ct('approvals.expires', { time: '' })}</dt><dd title={absTime(a.expires_at)}>{relTime(a.expires_at, Date.now())}</dd></div>
      </dl>
      {a.asked_info.length > 0 && <section><h3>{ct('approvals.asked')}</h3><ul>{a.asked_info.map((q, i) => <li key={i}>{q.question}{q.answer ? ` - ${q.answer}` : ''}</li>)}</ul></section>}
      {a.status === 'pending' && <button className="btn" onClick={onAsk}>{ct('approvals.ask')}</button>}
    </div>
  );
}

export function Approvals() {
  const { me } = useApp();
  const [statusP, setStatus] = useParam('status', 'pending');
  const status: 'pending' | 'decided' = statusP === 'decided' ? 'decided' : 'pending';
  const [whoP, setWho] = useParam('who', 'all');
  const who: 'mine' | 'all' = whoP === 'mine' ? 'mine' : 'all';
  const [sev, setSev] = useParam('sev');
  const q = useAsync(() => allPages(pageOf<Approval>('/v2/approvals', status === 'pending' ? { status: 'pending', ...(sev ? { severity: sev } : {}) } : { ...(sev ? { severity: sev } : {}) }), 10), [status, sev]);
  useInterval(q.reload, 30_000);
  const [sel, setSel] = useState<string | null>(null);
  const [dlg, setDlg] = useState<{ verdict: Verdict; a: Approval } | null>(null);
  const [sheet, setSheet] = useState(false);
  const [note, setNote] = useState<{ text: string; session: string | null } | null>(null);
  const rows = useMemo(() => (q.data ?? []).filter((a) => (status === 'pending' ? a.status === 'pending' : a.status !== 'pending')).filter((a) => who === 'all' || isMine(a, me)).sort(byUrgency), [q.data, status, who, me]);
  const cur = rows.find((a) => a.approval_id === sel) ?? rows[0] ?? null;
  const curRef = useRef<{ rows: Approval[]; cur: Approval | null; open: boolean }>({ rows, cur, open: false });
  curRef.current = { rows, cur, open: dlg != null };
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = !!t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable);
      const k = inboxKey(e.key, typing, e.ctrlKey || e.metaKey || e.altKey);
      const { rows: r, cur: c, open } = curRef.current;
      if (!k || open || !r.length) return;
      const i = c ? r.findIndex((x) => x.approval_id === c.approval_id) : 0;
      if (k === 'next') setSel(r[Math.min(r.length - 1, i + 1)]!.approval_id);
      else if (k === 'prev') setSel(r[Math.max(0, i - 1)]!.approval_id);
      else if (c && c.status === 'pending' && (k === 'approve' || k === 'deny' || k === 'ask')) setDlg({ verdict: k, a: c });
      else if (k === 'open' && c) document.getElementById(`card-${c.approval_id}`)?.scrollIntoView({ block: 'nearest' });
      if (k !== 'open') e.preventDefault();
    };
    window.addEventListener('keydown', f);
    return () => window.removeEventListener('keydown', f);
  }, []);
  const done = (v: Verdict, a: Approval) => {
    setDlg(null);
    setNote({ text: v === 'approve' ? ct('approvals.done_approved') : v === 'deny' ? ct('approvals.done_denied') : ct('approvals.done_asked'), session: v === 'approve' ? a.session_id : null });
    q.reload();
  };
  if (q.loading && !q.data) return <><PageHeader title={ct('approvals.title')} /><Skeleton /></>;
  if (q.error && !q.data) return <><PageHeader title={ct('approvals.title')} /><StateView state={failureState(q.error, q.reload, 'approver')}>{null}</StateView></>;
  return (
    <>
      <PageHeader title={ct('approvals.title')} />
      <div className="toolbar">
        <label className="facet"><span className="facet-l">{ct('approvals.status')}</span>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value as typeof status)}><option value="pending">{ct('approvals.filter.pending')}</option><option value="decided">{ct('approvals.filter.decided')}</option></select></label>
        <label className="facet"><span className="facet-l">{ct('approvals.filter.who')}</span>
          <select className="input" value={who} onChange={(e) => setWho(e.target.value as typeof who)}><option value="all">{ct('approvals.filter.all')}</option><option value="mine">{ct('approvals.filter.mine')}</option></select></label>
        <label className="facet"><span className="facet-l">{ct('events.col.severity')}</span>
          <select className="input" value={sev} onChange={(e) => setSev(e.target.value)}><option value="">{ct('list.filter_all')}</option>{(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const).map((s) => <option key={s} value={s}>{ct(`severity.${s}`)}</option>)}</select></label>
        <span className="grow" />
        <span className="muted kbd-hint">{ct('approvals.kbd')}</span>
      </div>
      {note && <div className="notice notice-ok" role="status"><p>{note.text}</p>{note.session && <a href={`/console/events?session=${encodeURIComponent(note.session)}`} onClick={(e) => { e.preventDefault(); navigate(`/events?session=${encodeURIComponent(note.session!)}`); }}>{ct('nav.events')}</a>}</div>}
      {q.error ? <p className="notice notice-warn" role="alert">{q.error instanceof ApiFailure && q.error.status === 409 ? ct('approvals.conflict') : ct('banner.degraded')}</p> : null}
      {rows.length === 0 ? (
        <StateView state={{ kind: 'empty', title: ct('approvals.empty.title'), cta: { label: ct('approvals.empty.cta'), onClick: () => navigate('/audit') } }}>{null}</StateView>
      ) : (
        <div className="inbox">
          <ul className="cards" aria-label={ct('approvals.title')}>
            {rows.map((a) => (
              <li key={a.approval_id} id={`card-${a.approval_id}`} className={`acard${cur?.approval_id === a.approval_id ? ' sel' : ''}${a.status !== 'pending' ? ' decided' : ''}`} aria-current={cur?.approval_id === a.approval_id ? 'true' : undefined}>
                <button className="acard-main" onClick={() => { setSel(a.approval_id); setSheet(window.matchMedia('(max-width: 900px)').matches); }} aria-label={`${a.action.kind} ${a.action.target}`}>
                  <span className="acard-top"><SeverityLabel s={a.severity} /> <span className="num muted">{ct('approvals.risk', { score: Math.round(a.risk_score) })}</span>{a.escalation_level > 0 && <Pill tone="warn">{ct('approvals.escalated')}</Pill>}</span>
                  <span className="acard-what">{a.explanation.what}</span>
                  <span className="muted">{a.agent_type} - <Time ts={a.created_at} /> - {ct('approvals.expires', { time: relTime(a.expires_at, Date.now()) })}</span>
                </button>
                {a.status === 'pending' ? (
                  <div className="acard-actions">
                    <button className="btn primary xl" onClick={() => { setSel(a.approval_id); setDlg({ verdict: 'approve', a }); }}>{ct('approvals.approve')}</button>
                    <button className="btn danger-fill xl" onClick={() => { setSel(a.approval_id); setDlg({ verdict: 'deny', a }); }}>{ct('approvals.deny')}</button>
                  </div>
                ) : <p className="muted">{ct('approvals.decided', { status: ct(`approvals.status.${a.status}`), who: a.approver ?? '-' })}</p>}
              </li>
            ))}
          </ul>
          <aside className="inbox-detail" aria-label={ct('approvals.detail')}>{cur && <Detail a={cur} onAsk={() => setDlg({ verdict: 'ask', a: cur })} />}</aside>
        </div>
      )}
      {sheet && cur && <Drawer title={ct('approvals.detail')} onClose={() => setSheet(false)}><Detail a={cur} onAsk={() => { setSheet(false); setDlg({ verdict: 'ask', a: cur }); }} /></Drawer>}
      {dlg && <DecisionDialog a={dlg.a} verdict={dlg.verdict} onClose={() => setDlg(null)} onDone={done} />}
    </>
  );
}
