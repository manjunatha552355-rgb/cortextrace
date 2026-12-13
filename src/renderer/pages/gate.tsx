import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtDateTime, fmtAgo, agentName } from '../lib.ts';
import { PolicyBuilder, PolicyTemplates } from './policy-builder.tsx';
import { useDialogFocus, Card, Empty, SevBadge, AgentChip, Segmented, mutate, ipcMessage, ApprovalInbox, t, queryGate, useConfirm, Skeleton, StateView, supportId, STRINGS_EN, type StringKey, type InboxItem } from '../ui.tsx';
import { SecretLifetime } from './secrets.tsx';

export interface ApprovalRow {
  approval_id: string; created_at: number; expires_at: number; status: string; kind: string; severity: any; risk_score: number;
  reasons: string[]; session_id: string | null; agent_type: string; approver: string | null; verdict: string | null; reason: string | null; decided_at: number | null;
  asked_info?: { question: string; asked_by: string; at: number; answer: string | null }[];
  request: { kind: string; target: string; arguments: Record<string, unknown>; tool_name: string | null; workspace: string | null };
}

const kindLabel = (k: string) => { const key = `gate.kind.${k}` as StringKey; return key in STRINGS_EN ? t(key) : k; };
const isAccess = (a: ApprovalRow) => a.request.arguments.access_request === true;
const sevRank = (s: string) => ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].indexOf(s);

function Countdown({ until }: { until: number }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 500); return () => clearInterval(t); }, []);
  const s = Math.max(0, Math.round((until - now) / 1000));
  return <span className="mono" aria-live="off" title={new Date(until).toLocaleTimeString()}>{Math.floor(s / 60)}:{String(s % 60).padStart(2, '0')}</span>;
}

/** Shared decision controls: used in the modal and on the Approvals page. */
function DecisionControls({ a, onDone, compact }: { a: ApprovalRow; onDone: () => void; compact?: boolean }) {
  const [reason, setReason] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const critical = a.severity === 'CRITICAL';
  const high = sevRank(a.severity) >= 3;
  const act = async (verdict: string) => {
    if (critical && (verdict === 'allow_once') && !confirm) { setConfirm(true); return; } // second confirmation: no single-click allow
    setBusy(true);
    setError(null);
    try {
      await invoke('gate.respond', { approval_id: a.approval_id, verdict, reason: reason.trim() || null, confirmed: critical ? confirm : undefined });
      onDone();
    } catch (e) { setError(ipcMessage(e)); } finally { setBusy(false); }
  };
  return (
    <div className="gate-controls">
      <label className="dim" htmlFor={`reason-${a.approval_id}`}>{t('gate.reason')} {high || !compact ? <span>({high ? t('gate.reason_required_high', { severity: a.severity }) : t('gate.reason_required')})</span> : null}</label>
      <textarea id={`reason-${a.approval_id}`} data-testid="gate-reason" data-inbox-reason className="input" rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
      {confirm && (
        <div className="banner warn" role="alert" style={{ margin: '6px 0' }}>
          <strong>{t('gate.critical_title')}</strong> {t('gate.critical_body')}
          <button className="btn danger sm" data-testid="gate-confirm-critical" disabled={busy || !reason.trim()} onClick={() => void act('allow_once')}>{t('gate.critical_yes')}</button>
          <button className="btn sm" onClick={() => setConfirm(false)}>{t('confirm.cancel')}</button>
        </div>
      )}
      {error && <div className="banner warn" role="alert" style={{ margin: '6px 0' }}>{error}</div>}
      <div className="gate-buttons">
        <button className="btn primary" data-testid="gate-allow-once" data-inbox-action="approve" disabled={busy} onClick={() => void act('allow_once')}>{t('gate.allow_once')}</button>
        {!isAccess(a) && <button className="btn" data-testid="gate-allow-always" disabled={busy || high} title={high ? t('gate.always_blocked') : t('gate.always_hint')} onClick={() => void act('allow_always')}>{t('gate.allow_always')}</button>}
        <button className="btn danger" data-testid="gate-deny" data-inbox-action="deny" disabled={busy} onClick={() => void act('deny')}>{t('inbox.deny')}</button>
        {!isAccess(a) && a.session_id && <button className="btn danger" data-testid="gate-deny-kill" disabled={busy} onClick={() => void act('deny_kill')}>{t('gate.deny_kill')}</button>}
      </div>
    </div>
  );
}

function ActionView({ a }: { a: ApprovalRow }) {
  return (
    <>
      <div className="gate-head"><AgentChip type={a.agent_type} /><SevBadge s={a.severity} /><span className="dim">{kindLabel(a.kind)}</span></div>
      <pre className="json gate-target" data-testid="gate-target">{a.request.target}</pre>
      {a.request.workspace && <div className="dim mono" style={{ fontSize: 12 }}>{t('pg.gate.in_workspace', { workspace: a.request.workspace })}</div>}
      {a.kind === 'secret_request' && <SecretLifetime approvalId={a.approval_id} asked={Number(a.request.arguments.ttl_s) || 900} />}
    </>
  );
}

/** An approver asked the requester something (item 3.4): the countdown is paused until this is answered, for up to 10 minutes. */
function Question({ a, onAnswered }: { a: ApprovalRow; onAnswered: (a: ApprovalRow) => void }) {
  const [answer, setAnswer] = useState('');
  const [error, setError] = useState<string | null>(null);
  const open = a.asked_info?.findLast((q) => q.answer === null);
  if (!a.asked_info?.length) return null;
  const id = `answer-${a.approval_id}`;
  return (
    <div className="banner" role="status" data-testid="gate-question">
      {a.asked_info.filter((q) => q !== open).map((q) => <p key={q.at} className="dim">{q.question} {q.answer}</p>)}
      {open && (
        <form onSubmit={(e) => { e.preventDefault(); setError(null); invoke<ApprovalRow>('gate.answer', { approval_id: a.approval_id, answer }).then((r) => { setAnswer(''); onAnswered(r); }, (x) => setError(ipcMessage(x))); }}>
          <label htmlFor={id}><strong>{t('gate.question_from', { who: open.asked_by.replace(/^fleet:/, '') })}</strong> {open.question}</label>
          <textarea id={id} className="input" rows={2} maxLength={2000} required value={answer} onChange={(e) => setAnswer(e.target.value)} />
          <button className="btn sm" disabled={!answer.trim()}>{t('gate.send_answer')}</button>
          {error && <div role="alert">{error}</div>}
        </form>
      )}
    </div>
  );
}

function WhyHeld({ a }: { a: ApprovalRow }) {
  const [open, setOpen] = useState(false);
  const { data: similar } = useQuery<any[]>('gate.similar', { approval_id: a.approval_id }, { enabled: open });
  return (
    <details onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>{t('gate.why_held')}</summary>
      <ul style={{ margin: '6px 0', paddingLeft: 18 }}>{a.reasons.length ? a.reasons.map((r, i) => <li key={i}>{r}</li>) : <li>{t('gate.why_default')}</li>}</ul>
      <div className="dim" style={{ fontSize: 12 }}>{t('gate.risk_line', { score: Math.round(a.risk_score) })} {similar?.length ? similar.map((s, i) => <span key={i} className="badge" style={{ marginRight: 4 }}>{s.decision} · {fmtAgo(s.ts)}</span>) : t('gate.none')}</div>
    </details>
  );
}

/** Focus goes to the dialog, not to a button: a key pressed while it pops up must not decide anything. */
function GateDialog({ id, children }: { id: string; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null);
  const trap = useDialogFocus(ref, undefined, id);
  return <section className="gate-modal" ref={ref} tabIndex={-1} onKeyDown={trap} role="alertdialog" aria-modal="true" aria-labelledby="gate-title" data-testid="gate-modal">{children}</section>;
}

/**
 * Held-action modal (item 1). Mounted once in App; queues every held action with a counter. Access requests are
 * not time-critical and live on the Approvals page only.
 */
export function GateModal() {
  const [queue, setQueue] = useState<ApprovalRow[]>([]);
  useEffect(() => {
    // merge, never replace: a held event that arrives while this first fetch is in flight must not be lost
    void invoke<ApprovalRow[]>('gate.pending').then((p) => setQueue((q) => [...p.filter((x) => !isAccess(x) && !q.some((y) => y.approval_id === x.approval_id)).reverse(), ...q]));
    return window.cortex.onGate((m: any) => {
      if (m.type === 'held' && !isAccess(m.approval)) setQueue((q) => (q.some((x) => x.approval_id === m.approval.approval_id) ? q.map((x) => (x.approval_id === m.approval.approval_id ? m.approval : x)) : [...q, m.approval]));
      if (m.type === 'resolved') setQueue((q) => q.filter((x) => x.approval_id !== m.approval.approval_id));
    });
  }, []);
  const a = queue[0];
  if (!a) return null;
  // drop the decided action by id: its 'resolved' event may already have removed it, and q[0] can be the next held action
  const drop = () => setQueue((q) => q.filter((x) => x.approval_id !== a.approval_id));
  return (
    <div className="gate-scrim" role="presentation">
      <GateDialog id={a.approval_id}>
        <div className="gate-title-row">
          <h2 id="gate-title">{t('gate.modal_title')}</h2>
          {queue.length > 1 && <span className="badge" aria-label={t('gate.n_waiting', { count: queue.length })}>{t('gate.one_of', { count: queue.length })}</span>}
          <span className="dim" style={{ marginLeft: 'auto' }}>{t('gate.auto_in')} <Countdown until={a.expires_at} /></span>
        </div>
        <ActionView a={a} />
        <Question key={`q-${a.approval_id}`} a={a} onAnswered={(r) => setQueue((q) => q.map((x) => (x.approval_id === r.approval_id ? r : x)))} />
        <WhyHeld a={a} />
        <DecisionControls key={a.approval_id} a={a} onDone={drop} />
      </GateDialog>
    </div>
  );
}

const toItem = (a: ApprovalRow): InboxItem => ({
  id: a.approval_id, severity: a.severity, risk_score: a.risk_score, kind: isAccess(a) ? t('gate.access_request') : kindLabel(a.kind), target: a.request.target, agent_type: a.agent_type,
  user: null, device: null, session_id: a.session_id, created_at: a.created_at, expires_at: a.expires_at, status: 'pending', reasons: a.reasons, policy_ids: [], approvers: [], approver: null,
  channel: null, decided_at: null, timeout_outcome: 'denied', mine: true, my_groups: true,
  same_key: `${a.kind}|${a.request.target.trim().replace(/\s+/g, ' ')}|${JSON.stringify(a.request.arguments)}`,
});

/** Approval inbox (item 56): two panes, J/K/A/D shortcuts, the same decision controls as the held-action modal. */
export function ApprovalsPage({ nav }: PageProps) {
  const { data: pending, error, refetch } = useQuery<ApprovalRow[]>('gate.pending', null, { interval: 3000 });
  useEffect(() => window.cortex.onGate(() => void refetch()), [refetch]);
  const items = useMemo(() => (pending ?? []).map(toItem), [pending]);
  const byId = useMemo(() => new Map((pending ?? []).map((a) => [a.approval_id, a])), [pending]);
  if (error && !pending) return <StateView state={{ kind: 'error', message: error, support_id: supportId(error), onRetry: () => { void refetch(); } }}>{null}</StateView>;
  if (!pending) return <Skeleton rows={5} />;
  return (
    <div style={{ maxWidth: 1180 }}>
      <ApprovalInbox items={items} filterable
        onBulkDecide={async (sel, verdict, reason) => {
          try { await invoke('gate.bulk', { approval_ids: sel.map((i) => i.id), verdict: verdict === 'approve' ? 'allow_once' : 'deny', reason: reason || null }); } catch (e) { throw new Error(ipcMessage(e)); } finally { void refetch(); }
        }}
        loadContext={async (i) => {
          const [sim, recent] = await Promise.all([invoke<any[]>('gate.similar', { approval_id: i.id }), i.session_id ? invoke<any[]>('events', { session_id: i.session_id, order: 'desc', limit: 8 }) : Promise.resolve([])]);
          return { similar: sim.map((s) => ({ decision: s.decision, at: s.ts })), recent: recent.map((e) => ({ at: e.timestamp, summary: e.summary ?? e.event_type })) };
        }}
        renderActions={(i, done) => { const a = byId.get(i.id); return a ? <><Question key={`q-${a.approval_id}`} a={a} onAnswered={() => void refetch()} /><DecisionControls key={a.approval_id} a={a} onDone={() => { done(); void refetch(); }} /></> : null; }}
        onOpenEvents={(i) => i.session_id && nav('sessions', { id: i.session_id })} />
      {!items.length && <p className="dim">{t('gate.observe_hint')}</p>}
    </div>
  );
}

export function DecisionsPage({ nav }: PageProps) {
  const [decision, setDecision] = useState<'all' | 'allow' | 'ask' | 'deny'>('all');
  const { data, error, refetch } = useQuery<{ items: any[] }>('gate.decisions', { limit: 500, ...(decision === 'all' ? {} : { decision }) }, { interval: 5000 });
  return (
    <div>
      <div className="toolbar"><Segmented label={t('pg.gate.decision')} value={decision} onChange={setDecision} options={[{ id: 'all', label: t('pg.gate.all') }, { id: 'deny', label: t('pg.gate.denied') }, { id: 'ask', label: t('pg.gate.asked') }, { id: 'allow', label: t('pg.gate.allowed') }]} /></div>
      <Card flush>
        {error ? <Empty title={t('pg.gate.could_not_load_decisions')}>{error} <button className="btn sm" onClick={() => void refetch()}>{t('pg.gate.retry')}</button></Empty>
          : !data ? <div className="empty" aria-busy="true">{t('pg.gate.loading')}</div>
            : !data.items.length ? <Empty title={t('pg.gate.no_gate_decisions_yet')}>{t('pg.gate.every_pre_execution_decision_hooks')}<p><button className="btn sm primary" onClick={() => nav('settings', { tab: 'gate' })}>{t('cta.gate_settings')}</button></p></Empty> : (
              <table className="table">
                <thead><tr><th>{t('pg.gate.time')}</th><th>{t('pg.gate.agent')}</th><th>{t('pg.gate.action')}</th><th>{t('pg.gate.rule_policy')}</th><th>{t('pg.gate.decision')}</th><th>{t('pg.gate.would')}</th><th>{t('pg.gate.decided_by')}</th><th>{t('pg.gate.latency')}</th></tr></thead>
                <tbody>{data.items.map((d) => (
                  <tr key={d.decision_id}>
                    <td title={new Date(d.ts).toISOString()}>{fmtDateTime(d.ts)}</td>
                    <td><AgentChip type={d.agent_type} /></td>
                    <td className="ellipsis mono" style={{ maxWidth: 320 }} title={d.target}>{d.action_kind}: {d.target}</td>
                    <td className="ellipsis dim" style={{ maxWidth: 200 }} title={[...d.policy_ids, ...d.rule_ids].join(', ') || undefined}>{[...d.policy_ids, ...d.rule_ids].join(', ') || '—'}</td>
                    <td><span className={`badge decision-${d.decision}`}>{d.decision}</span></td>
                    <td className="dim">{d.would_decision !== d.decision ? d.would_decision : ''}</td>
                    <td className="dim">{d.decided_by}</td>
                    <td className="num dim">{t('pg.gate.ms', { n: d.latency_ms.toFixed(1) })}</td>
                  </tr>
                ))}</tbody>
              </table>
            )}
      </Card>
    </div>
  );
}

const POLICY_TEMPLATE = `apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: block-prod-creds, name: Block production credentials, owner: me }
spec:
  mode: dry_run            # enforce | dry_run | disabled
  priority: 100            # higher wins
  scope: { agents: ["*"] }
  match:
    action: [file_read]
    target: ["**/.env.production", "**/.aws/credentials"]
  decision: ask            # allow | deny | ask
  message: Production secrets need approval.
`;

export function GatePoliciesPage({ nav }: PageProps) {
  const pq = useQuery<any>('policy.list', null);
  const { data, refetch } = pq;
  const [text, setText] = useState(POLICY_TEMPLATE);
  const [lint, setLint] = useState<any>(null);
  const [test, setTest] = useState<any>(null);
  const [testJson, setTestJson] = useState('{"kind":"file_read","target":"/repo/.env.production","agent_type":"claude-code"}');
  const [comment, setComment] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [versions, setVersions] = useState<{ id: string; list: any[] } | null>(null);
  const [report, setReport] = useState<any>(null);
  const confirm = useConfirm();
  useEffect(() => { const t = setTimeout(() => void invoke('policy.lint', { yaml: text }).then(setLint).catch(() => {}), 400); return () => clearTimeout(t); }, [text]);
  const run = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); setMsg(ok); await refetch(); } catch (e) { setMsg(ipcMessage(e)); } };
  const gate = queryGate(pq);
  if (gate || !data) return gate;
  return (
    <div className="grid" style={{ gap: 14 }}>
      {confirm.dialog}
      {data.integrity.length > 0 && <div className="banner warn" role="alert">{data.integrity.map((p: string) => <div key={p}>{p}</div>)}</div>}
      {data.managed && <div className="banner">{t('pg.gate.managed_policies')}</div>}
      {msg && <div className="banner">{msg}</div>}
      <Card title={t('pg.gate.gate_policies')} sub={<>{t('pg.gate.loaded_from_the_database_only')} <span className="mono">{data.dir}</span></>} flush>
        {!data.policies.length ? <Empty title={t('pg.gate.no_gate_policies_yet')}>{!data.managed && t('pg.gate.write_one_below_test_it')}<p><button className="btn sm primary" onClick={() => nav('settings', { tab: 'gate' })}>{t('cta.gate_settings')}</button></p></Empty> : (
          <table className="table">
            <thead><tr><th>{t('pg.gate.policy')}</th><th>{t('pg.gate.mode')}</th><th>{t('pg.gate.decision')}</th><th>{t('pg.gate.priority')}</th><th>{t('pg.gate.version')}</th><th>{t('pg.gate.edited')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{data.policies.map((p: any) => (
              <tr key={p.policy_id} style={{ opacity: p.deleted ? 0.5 : 1 }}>
                <td><strong>{p.name}</strong> <span className="mono dim">{p.policy_id}</span>{!p.integrity_ok && <span className="badge sev sev-CRITICAL" style={{ marginLeft: 6 }}>{t('pg.gate.integrity')}</span>}{data.unsigned.includes(p.policy_id) && <span className="badge" style={{ marginLeft: 6 }}>{t('pg.gate.not_used_unsigned')}</span>}</td>
                <td><span className={`badge mode-${p.mode}`}>{p.deleted ? 'removed' : p.mode}</span></td><td>{p.decision}</td><td className="num">{p.priority}</td>
                <td className="num">v{p.version}</td><td className="dim">{t('ui.when_by', { when: fmtAgo(p.updated_at), who: p.updated_by })}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  <button className="btn sm" onClick={() => void invoke('policy.get', { policy_id: p.policy_id }).then((v: any) => setText(v.yaml))}>{t('pg.gate.edit')}</button>
                  {p.mode === 'dry_run' && !p.deleted && <button className="btn sm" onClick={() => void invoke('policy.dryrun', { policy_id: p.policy_id }).then(setReport)}>{t('pg.gate.dry_run_report')}</button>}
                  {!data.managed && p.mode === 'dry_run' && !p.deleted && <button className="btn sm primary" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.promote_title', { id: p.policy_id }), impact: [t('confirm.promote_impact')], typedConfirmation: 'ENFORCE', reasonRequired: true, destructive: false, confirmLabel: t('confirm.promote') }); if (reason != null) void run(() => mutate('policy.promote', { policy_id: p.policy_id, reason }), `${p.policy_id} promoted to enforce`); }}>{t('pg.gate.promote_to_enforce')}</button>}
                  <button className="btn sm" onClick={() => void invoke<any[]>('policy.versions', { policy_id: p.policy_id }).then((list) => setVersions({ id: p.policy_id, list }))}>{t('pg.gate.history')}</button>
                  {!data.managed && !p.deleted && <button className="btn sm danger" onClick={async () => { const reason = await confirm.ask({ title: t('confirm.remove_policy_title', { id: p.policy_id }), impact: [t('confirm.remove_policy_impact')], typedConfirmation: p.policy_id, reasonRequired: true, destructive: true, confirmLabel: t('confirm.remove') }); if (reason != null) void run(() => mutate('policy.remove', { policy_id: p.policy_id, reason }), `${p.policy_id} removed`); }}>{t('pg.gate.remove')}</button>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {report && (
        <Card title={`Dry-run report: last ${report.days} days`} right={<button className="btn sm ghost" onClick={() => setReport(null)}>{t('pg.gate.close')}</button>}>
          <p>{t('pg.gate.would_have_decided')} <strong>{report.would_decision}</strong> {t('pg.gate.for')} <strong>{report.matched}</strong> {t('pg.gate.of_scanned', { scanned: report.scanned })}</p>
          <div className="mini-bars" aria-label={t('pg.gate.would_be_decisions_per_day')}>{report.by_day.map(([d, n]: [string, number]) => <div key={d} title={`${d}: ${n}`}><span style={{ height: `${Math.min(100, n * 10)}%` }} /><em>{d.slice(5)}</em></div>)}</div>
          <div className="dim">{t('pg.gate.affected', { agents: report.agents.map(([a, n]: [string, number]) => `${agentName(a)} (${n})`).join(', ') || t('pg.gate.none_l') })}</div>
        </Card>
      )}
      {versions && (
        <Card title={`History: ${versions.id}`} right={<button className="btn sm ghost" onClick={() => setVersions(null)}>{t('pg.gate.close')}</button>} flush>
          <table className="table"><thead><tr><th>{t('pg.gate.version')}</th><th>{t('pg.gate.mode')}</th><th>{t('pg.gate.comment')}</th><th>{t('pg.gate.author')}</th><th>{t('pg.gate.when')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{versions.list.map((v) => (
              <tr key={v.version}><td className="num">v{v.version}</td><td>{v.mode}</td><td>{v.change_comment}</td><td>{v.author}</td><td className="dim">{fmtDateTime(v.created_at)}</td>
                <td style={{ textAlign: 'right' }}><button className="btn sm" onClick={() => setText(v.yaml)}>{t('pg.gate.view')}</button>
                  {!data.managed && <button className="btn sm" onClick={async () => { const c = comment.trim() || `restore v${v.version}`; const reason = await confirm.ask({ title: t('confirm.rollback_title', { id: versions.id, version: v.version }), impact: [t('confirm.rollback_impact')], reasonRequired: true, destructive: true, confirmLabel: t('confirm.roll_back') }); if (reason != null) void run(() => mutate('policy.rollback', { policy_id: versions.id, version: v.version, comment: c, reason }), `rolled back to v${v.version}`); }}>{t('pg.gate.roll_back')}</button>}</td></tr>
            ))}</tbody></table>
        </Card>
      )}
      <Card title={t('builder.title')} sub={t('pg.gate.no_code_needed_the_yaml')}>
        <details style={{ marginBottom: 10 }}><summary>{t('builder.templates')}</summary><div style={{ marginTop: 8 }}><PolicyTemplates onPick={setText} /></div></details>
        <PolicyBuilder text={text} onText={setText} matched={lint?.backtest?.[0] ?? null} />
      </Card>
      <div className="grid cols-2" style={{ alignItems: 'start' }}>
        <Card title={t('pg.gate.editor')} sub={t('pg.gate.yaml_cortextrace_io_v2')}>
          <textarea className="input policy-editor" spellCheck={false} aria-label={t('pg.gate.policy_yaml')} value={text} onChange={(e) => setText(e.target.value)} />
          {lint?.errors?.length ? <ul className="lint errors">{lint.errors.map((e: string) => <li key={e}>{e}</li>)}</ul> : <div className="dim" style={{ marginTop: 6 }}>{t('pg.gate.valid')}{lint?.backtest?.[0] ? ` · ${t('pg.gate.would_have_matched', { n: lint.backtest[0].matched })}` : ''}</div>}
          {lint?.warnings?.length > 0 && <ul className="lint warnings">{lint.warnings.map((w: string) => <li key={w}>{w}</li>)}</ul>}
          <div className="toolbar" style={{ marginTop: 8 }}>
            <input className="input" style={{ flex: 1 }} placeholder={t('pg.gate.change_comment_required')} value={comment} onChange={(e) => setComment(e.target.value)} aria-label={t('pg.gate.change_comment')} />
            <button className="btn primary" disabled={data.managed || !!lint?.errors?.length || !comment.trim()} onClick={() => void run(() => mutate('policy.save', { yaml: text, comment }), /mode:\s*dry_run|"mode":\s*"dry_run"/.test(text) ? `saved. ${t('builder.dry_run_reminder')}` : 'saved')}>{t('pg.gate.save')}</button>
          </div>
        </Card>
        <Card title={t('pg.gate.test')} sub={t('pg.gate.paste_an_action_and_see')}>
          <textarea className="input" rows={5} spellCheck={false} aria-label={t('pg.gate.action_json')} value={testJson} onChange={(e) => setTestJson(e.target.value)} />
          <button className="btn" style={{ marginTop: 8 }} onClick={() => { let action: unknown; try { action = JSON.parse(testJson); } catch { setTest({ errors: ['action is not valid JSON'] }); return; } void invoke('policy.test', { yaml: text, action }).then(setTest).catch((e) => setTest({ errors: [ipcMessage(e)] })); }}>{t('pg.gate.run_test')}</button>
          {test && (test.errors?.length ? <ul className="lint errors">{test.errors.map((e: string) => <li key={e}>{e}</li>)}</ul> : (
            <div style={{ marginTop: 8 }}>
              <div>{t('pg.gate.decision_2')} <strong>{test.decision ?? 'no policy matches'}</strong>{test.winner && <> {t('pg.gate.by')} <span className="mono">{test.winner}</span></>}</div>
              <ul className="dim" style={{ paddingLeft: 18 }}>{test.explanation.map((x: string) => <li key={x} className={x.includes('MATCHES') ? 'hit' : ''}>{x}</li>)}</ul>
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}

export function NetworkControlPage({ nav }: PageProps) {
  const statusQ = useQuery<any>('egress.status', null, { interval: 5000 });
  const { data: status, refetch: refetchStatus } = statusQ;
  const confirm = useConfirm();
  const { data: rules, refetch: refetchRules } = useQuery<any[]>('egress.rules', {}, { interval: 10_000 });
  const { data: blocked, refetch: refetchBlocked } = useQuery<any[]>('egress.blocked', null, { interval: 3000 });
  const [agent, setAgent] = useState('claude-code');
  const { data: proposal } = useQuery<any>('egress.proposal', { agent_type: agent }, { interval: 15_000 });
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  useEffect(() => { if (proposal) setPicked(new Set([...proposal.learned, ...proposal.template].map((d: any) => `${d.host}:${d.port}`))); }, [proposal]);
  const act = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); setMsg(ok); } catch (e) { setMsg(ipcMessage(e)); } await Promise.all([refetchStatus(), refetchRules(), refetchBlocked()]); };
  if (!status) return queryGate(statusQ);
  const row = (d: any, source: string): ReactNode => {
    const k = `${d.host}:${d.port}`;
    return <label key={`${source}-${k}`} className="check-row"><input type="checkbox" checked={picked.has(k)} onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(k); else n.delete(k); return n; })} /> <span className="mono">{k}</span> <span className="dim">{source}{d.count ? ` · ${d.count}×` : ''}</span></label>;
  };
  return (
    <div className="grid" style={{ gap: 14 }}>
      {confirm.dialog}
      {msg && <div className="banner">{msg}</div>}
      {status.mode === 'learn' && status.learn_started_at && Date.now() - status.learn_started_at > status.learn_days * 86400_000 && (
        <div className="banner warn" data-testid="egress-learn-done"><strong>{t('pg.gate.learning_period_finished')}</strong> {t('pg.gate.review_the_proposed_allowlist_below')}</div>
      )}
      <Card title={t('pg.gate.egress_proxy')} sub={status.listening ? `listening on 127.0.0.1:${status.port}` : 'not listening'}>
        <p className="dim" style={{ marginTop: 0 }}>{t('pg.gate.agents_started_with')} <span className="mono">cortextrace run --agent &lt;type&gt; -- &lt;command&gt;</span> {t('pg.gate.send_their_traffic_through_this')}</p>
        <div>{t('pg.gate.mode_2')} <strong>{status.mode === 'learn' ? t('pg.gate.learning') : t('pg.gate.enforcing_allowlists')}</strong> · {t(status.sessions.length === 1 ? 'pg.gate.proxied_one' : 'pg.gate.proxied_many', { n: status.sessions.length })}</div>
      </Card>
      <Card title={t('pg.gate.blocked_connections')} flush>
        {!blocked?.length ? <Empty title={t('pg.gate.nothing_blocked')}>{t('pg.gate.in_enforce_mode_connections_to')}<p><button className="btn sm primary" onClick={() => nav('health')}>{t('cta.health_check')}</button></p></Empty> : (
          <table className="table"><thead><tr><th>{t('pg.gate.time')}</th><th>{t('pg.gate.agent')}</th><th>{t('pg.gate.destination')}</th><th>{t('pg.gate.why')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{blocked.map((b) => (
              <tr key={b.id}><td>{fmtDateTime(b.ts)}</td><td><AgentChip type={b.agent_type} /></td><td className="mono">{b.host}:{b.port}</td><td className="dim">{b.reason}</td>
                <td style={{ textAlign: 'right' }}>{b.requested ? <span className="dim">{t('pg.gate.access_requested')}</span> : <button className="btn sm" onClick={() => void act(() => invoke('egress.request_access', { blocked_id: b.id }), 'access requested: see Approvals')}>{t('pg.gate.request_access')}</button>}</td></tr>
            ))}</tbody></table>
        )}
      </Card>
      <div className="grid cols-2" style={{ alignItems: 'start' }}>
        <Card title={t('pg.gate.learning_and_allowlist_proposal')} right={<input className="input" style={{ width: 150 }} aria-label={t('pg.gate.agent_type')} value={agent} onChange={(e) => setAgent(e.target.value)} />}>
          {!proposal ? <div className="muted">{t('pg.gate.loading')}</div> : <>
            <div className="section-title">{t('pg.gate.seen_in_learning_mode')}</div>
            {proposal.learned.length ? proposal.learned.map((d: any) => row(d, 'learned')) : <div className="dim">{t('pg.gate.no_destinations_for', { agent: agentName(agent) })}</div>}
            <div className="section-title">{t('pg.gate.template')}</div>
            {proposal.template.map((d: any) => row(d, 'template'))}
            {status.mode === 'learn' && <button className="btn primary" style={{ marginTop: 10 }} onClick={async () => { const reason = await confirm.ask({ title: t('confirm.enforce_title'), impact: [t('confirm.enforce_impact')], typedConfirmation: 'ENFORCE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.enforce') }); if (reason == null) return; void act(() => mutate('egress.enforce', { reason, accept: [...picked].map((k) => { const i = k.lastIndexOf(':'); return { scope: agent, host: k.slice(0, i), port: Number(k.slice(i + 1)), source: proposal.learned.some((l: any) => `${l.host}:${l.port}` === k) ? 'learned' : 'template' }; }) }), 'enforcing: selected destinations are allowed'); }}>{t('pg.gate.switch_to_enforce_with', { n: picked.size })}</button>}
          </>}
        </Card>
        <Card title={t('pg.gate.rules')} flush>
          <div className="toolbar" style={{ padding: 10 }}>
            <input className="input" placeholder={t('pg.gate.host_or_domain')} aria-label={t('pg.gate.host')} value={host} onChange={(e) => setHost(e.target.value)} />
            <input className="input num" style={{ width: 80 }} aria-label={t('pg.gate.port')} value={port} onChange={(e) => setPort(e.target.value)} />
            <button className="btn sm" onClick={() => void act(() => mutate('egress.rule_add', { scope: agent, host_pattern: host.trim(), cidr: null, port: Number(port) || null, action: 'allow' }), 'rule added')}>{t('pg.gate.allow_for', { agent: agentName(agent) })}</button>
            <button className="btn sm danger" onClick={() => void act(() => mutate('egress.rule_add', { scope: agent, host_pattern: host.trim(), cidr: null, port: Number(port) || null, action: 'deny' }), 'rule added')}>{t('pg.gate.deny')}</button>
          </div>
          {!rules?.length ? <Empty title={t('pg.gate.no_rules')}>{t('pg.gate.rules_come_from_templates_learning')}<p><button className="btn sm primary" onClick={() => nav('health')}>{t('cta.health_check')}</button></p></Empty> : (
            <table className="table"><thead><tr><th>{t('pg.gate.scope')}</th><th>{t('pg.gate.destination')}</th><th>{t('pg.gate.action')}</th><th>{t('pg.gate.source')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
              <tbody>{rules.map((r) => (
                <tr key={r.rule_id}><td>{r.scope === '*' ? 'all agents' : agentName(r.scope)}</td><td className="mono">{r.host_pattern ?? r.cidr}:{r.port ?? '*'}</td><td>{r.action}</td><td className="dim">{r.source}</td>
                  <td style={{ textAlign: 'right' }}><button className="btn sm ghost" aria-label={t('pg.gate.remove_rule')} onClick={async () => { const reason = await confirm.ask({ title: t('confirm.rule_remove_title'), impact: [t('confirm.rule_remove_impact', { target: `${r.host_pattern ?? r.cidr}:${r.port ?? '*'}` })], reasonRequired: true, destructive: true, confirmLabel: t('confirm.remove') }); if (reason != null) void act(() => mutate('egress.rule_remove', { rule_id: r.rule_id, reason }), 'rule removed'); }}>{t('pg.gate.remove')}</button></td></tr>
              ))}</tbody></table>
          )}
        </Card>
      </div>
    </div>
  );
}

/** Settings › Gate. Personal default stays observe; ask_on_risky is recommended with a one-click switch. */
export function GateSettings({ c, update, managed }: { c: any; update: (p: unknown) => Promise<void>; managed?: boolean }) {
  const MODES = [{ id: 'observe', label: t('pg.gate.observe') }, { id: 'ask_on_risky', label: t('pg.gate.ask_on_risky_actions') }, { id: 'enforce', label: t('pg.gate.enforce') }];
  return (
    <Card title={t('pg.gate.pre_execution_gate')} sub={t('pg.gate.decides_agent_actions_before_they')}>
      {managed && <div className="banner" style={{ margin: '0 0 12px' }}>{t('managed.locked')}</div>}
      <fieldset className="plain" disabled={managed}>
      {c.gate.mode === 'observe' && (
        <div className="banner" style={{ margin: '0 0 12px' }} data-testid="gate-recommend">
          <div><strong>{t('pg.gate.recommended_ask_before_risky_actions')}</strong> {t('pg.gate.commands_writes_and_network_actions')}</div>
          <button className="btn primary sm" onClick={() => void update({ gate: { mode: 'ask_on_risky' } })}>{t('pg.gate.turn_on')}</button>
        </div>
      )}
      <div className="form-row"><div><div>{t('pg.gate.mode')}</div><div className="desc">{t('pg.gate.observe_records_what_would_have')}</div></div>
        <Segmented label={t('pg.gate.gate_mode')} value={c.gate.mode} onChange={(v) => void update({ gate: { mode: v } })} options={MODES} /></div>
      <div className="form-row"><div><div>{t('pg.gate.per_agent_overrides')}</div><div className="desc">{Object.keys(c.gate.agent_modes).length ? Object.entries(c.gate.agent_modes).map(([a, m]) => `${agentName(a)}: ${m}`).join(', ') : t('pg.gate.none_every_agent_uses_the')}</div></div>
        <select className="input" aria-label={t('pg.gate.add_an_override')} value="" onChange={(e) => { const [a, m] = e.target.value.split('|'); if (a && m) void update({ gate: { agent_modes: { ...c.gate.agent_modes, [a]: m } } }); }}>
          <option value="">{t('pg.gate.set_for_an_agent')}</option>
          {['claude-code', 'cursor', 'codex'].flatMap((a) => MODES.map((m) => <option key={`${a}|${m.id}`} value={`${a}|${m.id}`}>{agentName(a)}: {m.label}</option>))}
        </select></div>
      <div className="form-row"><div><div>{t('pg.gate.wait_for_an_answer')}</div><div className="desc">{t('pg.gate.held_actions_are_decided_automatically')}</div></div>
        <select className="input" value={c.gate.timeout_s} onChange={(e) => void update({ gate: { timeout_s: Number(e.target.value) } })} aria-label={t('pg.gate.timeout')}>{[30, 60, 120, 300].map((s) => <option key={s} value={s}>{t('pg.gate.seconds', { n: s })}</option>)}</select></div>
      <div className="form-row"><div><div>{t('pg.gate.when_nobody_answers')}</div><div className="desc">{t('pg.gate.allowing_unanswered_actions_weakens_protection')}</div></div>
        <Segmented label={t('pg.gate.default_on_timeout')} value={c.gate.default_on_timeout} onChange={(v) => void update({ gate: { default_on_timeout: v } })} options={[{ id: 'deny', label: t('pg.gate.deny_2') }, { id: 'allow', label: t('pg.gate.allow') }]} /></div>
      <div className="form-row"><div><div>{t('pg.gate.if_cortextrace_is_not_running')}</div><div className="desc">{t('pg.gate.in_ask_and_enforce_modes_risky')}</div></div>
        <Segmented label={t('pg.gate.fail_mode')} value={c.gate.fail_mode} onChange={(v) => void update({ gate: { fail_mode: v } })} options={[{ id: 'closed_for_risky', label: t('pg.gate.block_risky_actions') }, { id: 'open', label: t('pg.gate.allow_everything') }]} /></div>
      </fieldset>
    </Card>
  );
}

/** Kill button for the session page (item 4): impact, typed confirmation and a mandatory reason, then the audited kill. */
export function KillControls({ session }: { session: any }) {
  const [msg, setMsg] = useState<string | null>(null);
  const confirm = useConfirm();
  if (session.status === 'killed') return <div className="banner warn" role="status">{t('pg.gate.this_session_was_killed_its')}</div>;
  const kill = async () => {
    const reason = await confirm.ask({ title: t('incident.kill_title'), impact: [t('incident.kill_impact1', { id: session.session_id }), t('incident.kill_impact2')], typedConfirmation: 'KILL', reasonRequired: true, destructive: true, confirmLabel: t('incident.kill') });
    if (reason == null) return;
    try { await invoke('session.kill', { session_id: session.session_id, reason, confirm: true }); setMsg(t('incident.killed')); } catch (e) { setMsg(ipcMessage(e)); }
  };
  return (
    <>
      {confirm.dialog}
      <button className="btn danger sm" data-testid="kill-session" onClick={() => void kill()}>{t('pg.gate.kill_session')}</button>
      {msg && <span role="status">{msg}</span>}
    </>
  );
}
