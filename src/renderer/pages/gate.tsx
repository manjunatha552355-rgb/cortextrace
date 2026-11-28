import { useEffect, useMemo, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtDateTime, fmtAgo, agentName } from '../lib.ts';
import { PolicyBuilder, PolicyTemplates } from './policy-builder.tsx';
import { Card, Empty, SevBadge, AgentChip, Segmented, mutate, ipcMessage, ApprovalInbox, t, Skeleton, StateView, supportId, type InboxItem } from '../ui.tsx';

export interface ApprovalRow {
  approval_id: string; created_at: number; expires_at: number; status: string; kind: string; severity: any; risk_score: number;
  reasons: string[]; session_id: string | null; agent_type: string; approver: string | null; verdict: string | null; reason: string | null; decided_at: number | null;
  request: { kind: string; target: string; arguments: Record<string, unknown>; tool_name: string | null; workspace: string | null };
}

const KIND_LABEL: Record<string, string> = {
  command: 'Run a command', file_write: 'Write a file', file_read: 'Read a file', file_delete: 'Delete a file', network: 'Connect to', mcp_call: 'Call an MCP tool',
  package_install: 'Install a package', secret_request: 'Request a secret', git_push: 'Push to git', browser_action: 'Browser action',
};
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
      <label className="dim" htmlFor={`reason-${a.approval_id}`}>Reason {high || !compact ? <span>(required to deny{high ? ` and to allow a ${a.severity} action` : ''})</span> : null}</label>
      <textarea id={`reason-${a.approval_id}`} data-testid="gate-reason" data-inbox-reason className="input" rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
      {confirm && (
        <div className="banner warn" role="alert" style={{ margin: '6px 0' }}>
          <strong>CRITICAL action.</strong> Confirm you want to allow it once. This is recorded in the audit log with your reason.
          <button className="btn danger sm" data-testid="gate-confirm-critical" disabled={busy || !reason.trim()} onClick={() => void act('allow_once')}>Yes, allow this CRITICAL action</button>
          <button className="btn sm" onClick={() => setConfirm(false)}>Cancel</button>
        </div>
      )}
      {error && <div className="banner warn" role="alert" style={{ margin: '6px 0' }}>{error}</div>}
      <div className="gate-buttons">
        <button className="btn primary" data-testid="gate-allow-once" data-inbox-action="approve" disabled={busy} onClick={() => void act('allow_once')}>Allow once</button>
        {!isAccess(a) && <button className="btn" data-testid="gate-allow-always" disabled={busy || high} title={high ? 'Not available for HIGH or CRITICAL actions' : 'Allow this exact action for this agent and session'} onClick={() => void act('allow_always')}>Allow always for this agent</button>}
        <button className="btn danger" data-testid="gate-deny" data-inbox-action="deny" disabled={busy} onClick={() => void act('deny')}>Deny</button>
        {!isAccess(a) && a.session_id && <button className="btn danger" data-testid="gate-deny-kill" disabled={busy} onClick={() => void act('deny_kill')}>Deny and kill session</button>}
      </div>
    </div>
  );
}

function ActionView({ a }: { a: ApprovalRow }) {
  return (
    <>
      <div className="gate-head"><AgentChip type={a.agent_type} /><SevBadge s={a.severity} /><span className="dim">{KIND_LABEL[a.kind] ?? a.kind}</span></div>
      <pre className="json gate-target" data-testid="gate-target">{a.request.target}</pre>
      {a.request.workspace && <div className="dim mono" style={{ fontSize: 12 }}>in {a.request.workspace}</div>}
    </>
  );
}

function WhyHeld({ a }: { a: ApprovalRow }) {
  const [open, setOpen] = useState(false);
  const { data: similar } = useQuery<any[]>('gate.similar', { approval_id: a.approval_id }, { enabled: open });
  return (
    <details onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>Why held?</summary>
      <ul style={{ margin: '6px 0', paddingLeft: 18 }}>{a.reasons.length ? a.reasons.map((r, i) => <li key={i}>{r}</li>) : <li>Matched a gate policy that asks for approval.</li>}</ul>
      <div className="dim" style={{ fontSize: 12 }}>Risk {Math.round(a.risk_score)}/100. Similar past actions: {similar?.length ? similar.map((s, i) => <span key={i} className="badge" style={{ marginRight: 4 }}>{s.decision} · {fmtAgo(s.ts)}</span>) : 'none'}</div>
    </details>
  );
}

/**
 * Held-action modal (item 1). Mounted once in App; queues every held action with a counter. Access requests are
 * not time-critical and live on the Approvals page only.
 */
export function GateModal() {
  const [queue, setQueue] = useState<ApprovalRow[]>([]);
  useEffect(() => {
    void invoke<ApprovalRow[]>('gate.pending').then((p) => setQueue(p.filter((a) => !isAccess(a)).reverse()));
    return window.cortex.onGate((m: any) => {
      if (m.type === 'held' && !isAccess(m.approval)) setQueue((q) => (q.some((x) => x.approval_id === m.approval.approval_id) ? q : [...q, m.approval]));
      if (m.type === 'resolved') setQueue((q) => q.filter((x) => x.approval_id !== m.approval.approval_id));
    });
  }, []);
  const a = queue[0];
  if (!a) return null;
  const drop = () => setQueue((q) => q.slice(1));
  return (
    <div className="gate-scrim" role="presentation">
      <section className="gate-modal" role="alertdialog" aria-modal="true" aria-labelledby="gate-title" data-testid="gate-modal">
        <div className="gate-title-row">
          <h2 id="gate-title">An agent is waiting for your decision</h2>
          {queue.length > 1 && <span className="badge" aria-label={`${queue.length} actions waiting`}>1 of {queue.length}</span>}
          <span className="dim" style={{ marginLeft: 'auto' }}>decided automatically in <Countdown until={a.expires_at} /></span>
        </div>
        <ActionView a={a} />
        <WhyHeld a={a} />
        <DecisionControls key={a.approval_id} a={a} onDone={drop} />
      </section>
    </div>
  );
}

const toItem = (a: ApprovalRow): InboxItem => ({
  id: a.approval_id, severity: a.severity, risk_score: a.risk_score, kind: isAccess(a) ? 'Access request' : KIND_LABEL[a.kind] ?? a.kind, target: a.request.target, agent_type: a.agent_type,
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
        renderActions={(i, done) => { const a = byId.get(i.id); return a ? <DecisionControls key={a.approval_id} a={a} onDone={() => { done(); void refetch(); }} /> : null; }}
        onOpenEvents={(i) => i.session_id && nav('sessions', { id: i.session_id })} />
      {!items.length && <p className="dim">In observe mode nothing is held; switch to "Ask on risky actions" in Settings, Gate.</p>}
    </div>
  );
}

export function DecisionsPage(_: PageProps) {
  const [decision, setDecision] = useState<'all' | 'allow' | 'ask' | 'deny'>('all');
  const { data, error, refetch } = useQuery<{ items: any[] }>('gate.decisions', { limit: 500, ...(decision === 'all' ? {} : { decision }) }, { interval: 5000 });
  return (
    <div>
      <div className="toolbar"><Segmented label="Decision" value={decision} onChange={setDecision} options={[{ id: 'all', label: 'All' }, { id: 'deny', label: 'Denied' }, { id: 'ask', label: 'Asked' }, { id: 'allow', label: 'Allowed' }]} /></div>
      <Card flush>
        {error ? <Empty title="Could not load decisions">{error} <button className="btn sm" onClick={() => void refetch()}>Retry</button></Empty>
          : !data ? <div className="empty" aria-busy="true">Loading…</div>
            : !data.items.length ? <Empty title="No gate decisions yet">Every pre-execution decision (hooks, API, proxy) is listed here with the rule that decided it.</Empty> : (
              <table className="table">
                <thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Rule / policy</th><th>Decision</th><th>Would</th><th>Decided by</th><th>Latency</th></tr></thead>
                <tbody>{data.items.map((d) => (
                  <tr key={d.decision_id}>
                    <td title={new Date(d.ts).toISOString()}>{fmtDateTime(d.ts)}</td>
                    <td><AgentChip type={d.agent_type} /></td>
                    <td className="ellipsis mono" style={{ maxWidth: 320 }} title={d.target}>{d.action_kind}: {d.target}</td>
                    <td className="ellipsis dim" style={{ maxWidth: 200 }}>{[...d.policy_ids, ...d.rule_ids].join(', ') || '—'}</td>
                    <td><span className={`badge decision-${d.decision}`}>{d.decision}</span></td>
                    <td className="dim">{d.would_decision !== d.decision ? d.would_decision : ''}</td>
                    <td className="dim">{d.decided_by}</td>
                    <td className="num dim">{d.latency_ms.toFixed(1)} ms</td>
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

export function GatePoliciesPage(_: PageProps) {
  const { data, refetch } = useQuery<any>('policy.list', null);
  const [text, setText] = useState(POLICY_TEMPLATE);
  const [lint, setLint] = useState<any>(null);
  const [test, setTest] = useState<any>(null);
  const [testJson, setTestJson] = useState('{"kind":"file_read","target":"/repo/.env.production","agent_type":"claude-code"}');
  const [comment, setComment] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [versions, setVersions] = useState<{ id: string; list: any[] } | null>(null);
  const [report, setReport] = useState<any>(null);
  useEffect(() => { const t = setTimeout(() => void invoke('policy.lint', { yaml: text }).then(setLint).catch(() => {}), 400); return () => clearTimeout(t); }, [text]);
  const run = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); setMsg(ok); await refetch(); } catch (e) { setMsg(ipcMessage(e)); } };
  if (!data) return <div className="muted" aria-busy="true">Loading…</div>;
  return (
    <div className="grid" style={{ gap: 14 }}>
      {data.integrity.length > 0 && <div className="banner warn" role="alert">{data.integrity.map((p: string) => <div key={p}>{p}</div>)}</div>}
      {msg && <div className="banner">{msg}</div>}
      <Card title="Gate policies" sub={<>loaded from the database only · author files in <span className="mono">{data.dir}</span></>} flush>
        {!data.policies.length ? <Empty title="No gate policies yet">Write one below, test it against a past action, save it in dry run, then promote it to enforce.</Empty> : (
          <table className="table">
            <thead><tr><th>Policy</th><th>Mode</th><th>Decision</th><th>Priority</th><th>Version</th><th>Edited</th><th /></tr></thead>
            <tbody>{data.policies.map((p: any) => (
              <tr key={p.policy_id} style={{ opacity: p.deleted ? 0.5 : 1 }}>
                <td><strong>{p.name}</strong> <span className="mono dim">{p.policy_id}</span>{!p.integrity_ok && <span className="badge sev sev-CRITICAL" style={{ marginLeft: 6 }}>integrity</span>}</td>
                <td><span className={`badge mode-${p.mode}`}>{p.deleted ? 'removed' : p.mode}</span></td><td>{p.decision}</td><td className="num">{p.priority}</td>
                <td className="num">v{p.version}</td><td className="dim">{fmtAgo(p.updated_at)} by {p.updated_by}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  <button className="btn sm" onClick={() => void invoke('policy.get', { policy_id: p.policy_id }).then((v: any) => setText(v.yaml))}>Edit</button>
                  {p.mode === 'dry_run' && !p.deleted && <button className="btn sm" onClick={() => void invoke('policy.dryrun', { policy_id: p.policy_id }).then(setReport)}>Dry-run report</button>}
                  {p.mode === 'dry_run' && !p.deleted && <button className="btn sm primary" onClick={() => void run(() => mutate('policy.promote', { policy_id: p.policy_id }), `${p.policy_id} promoted to enforce`)}>Promote to enforce</button>}
                  <button className="btn sm" onClick={() => void invoke<any[]>('policy.versions', { policy_id: p.policy_id }).then((list) => setVersions({ id: p.policy_id, list }))}>History</button>
                  {!p.deleted && <button className="btn sm danger" onClick={() => void run(() => mutate('policy.remove', { policy_id: p.policy_id }), `${p.policy_id} removed`)}>Remove</button>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {report && (
        <Card title={`Dry-run report: last ${report.days} days`} right={<button className="btn sm ghost" onClick={() => setReport(null)}>Close</button>}>
          <p>Would have decided <strong>{report.would_decision}</strong> for <strong>{report.matched}</strong> of {report.scanned} recorded actions.</p>
          <div className="mini-bars" aria-label="Would-be decisions per day">{report.by_day.map(([d, n]: [string, number]) => <div key={d} title={`${d}: ${n}`}><span style={{ height: `${Math.min(100, n * 10)}%` }} /><em>{d.slice(5)}</em></div>)}</div>
          <div className="dim">Affected agents: {report.agents.map(([a, n]: [string, number]) => `${agentName(a)} (${n})`).join(', ') || 'none'}</div>
        </Card>
      )}
      {versions && (
        <Card title={`History: ${versions.id}`} right={<button className="btn sm ghost" onClick={() => setVersions(null)}>Close</button>} flush>
          <table className="table"><thead><tr><th>Version</th><th>Mode</th><th>Comment</th><th>Author</th><th>When</th><th /></tr></thead>
            <tbody>{versions.list.map((v) => (
              <tr key={v.version}><td className="num">v{v.version}</td><td>{v.mode}</td><td>{v.change_comment}</td><td>{v.author}</td><td className="dim">{fmtDateTime(v.created_at)}</td>
                <td style={{ textAlign: 'right' }}><button className="btn sm" onClick={() => setText(v.yaml)}>View</button>
                  <button className="btn sm" onClick={() => { const c = comment.trim() || `restore v${v.version}`; void run(() => mutate('policy.rollback', { policy_id: versions.id, version: v.version, comment: c }), `rolled back to v${v.version}`); }}>Roll back</button></td></tr>
            ))}</tbody></table>
        </Card>
      )}
      <Card title={t('builder.title')} sub="no code needed; the YAML on the right updates as you change it">
        <details style={{ marginBottom: 10 }}><summary>{t('builder.templates')}</summary><div style={{ marginTop: 8 }}><PolicyTemplates onPick={setText} /></div></details>
        <PolicyBuilder text={text} onText={setText} matched={lint?.backtest?.[0] ?? null} />
      </Card>
      <div className="grid cols-2" style={{ alignItems: 'start' }}>
        <Card title="Editor" sub="YAML · cortextrace.io/v2">
          <textarea className="input policy-editor" spellCheck={false} aria-label="Policy YAML" value={text} onChange={(e) => setText(e.target.value)} />
          {lint?.errors?.length ? <ul className="lint errors">{lint.errors.map((e: string) => <li key={e}>{e}</li>)}</ul> : <div className="dim" style={{ marginTop: 6 }}>✓ valid{lint?.backtest?.[0] ? ` · would have matched ${lint.backtest[0].matched} actions in the last 7 days` : ''}</div>}
          {lint?.warnings?.length > 0 && <ul className="lint warnings">{lint.warnings.map((w: string) => <li key={w}>{w}</li>)}</ul>}
          <div className="toolbar" style={{ marginTop: 8 }}>
            <input className="input" style={{ flex: 1 }} placeholder="Change comment (required)" value={comment} onChange={(e) => setComment(e.target.value)} aria-label="Change comment" />
            <button className="btn primary" disabled={!!lint?.errors?.length || !comment.trim()} onClick={() => void run(() => mutate('policy.save', { yaml: text, comment }), /mode:\s*dry_run|"mode":\s*"dry_run"/.test(text) ? `saved. ${t('builder.dry_run_reminder')}` : 'saved')}>Save</button>
          </div>
        </Card>
        <Card title="Test" sub="paste an action and see the decision">
          <textarea className="input" rows={5} spellCheck={false} aria-label="Action JSON" value={testJson} onChange={(e) => setTestJson(e.target.value)} />
          <button className="btn" style={{ marginTop: 8 }} onClick={() => { let action: unknown; try { action = JSON.parse(testJson); } catch { setTest({ errors: ['action is not valid JSON'] }); return; } void invoke('policy.test', { yaml: text, action }).then(setTest).catch((e) => setTest({ errors: [ipcMessage(e)] })); }}>Run test</button>
          {test && (test.errors?.length ? <ul className="lint errors">{test.errors.map((e: string) => <li key={e}>{e}</li>)}</ul> : (
            <div style={{ marginTop: 8 }}>
              <div>Decision: <strong>{test.decision ?? 'no policy matches'}</strong>{test.winner && <> by <span className="mono">{test.winner}</span></>}</div>
              <ul className="dim" style={{ paddingLeft: 18 }}>{test.explanation.map((x: string) => <li key={x} className={x.includes('MATCHES') ? 'hit' : ''}>{x}</li>)}</ul>
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}

export function NetworkControlPage(_: PageProps) {
  const { data: status, refetch: refetchStatus } = useQuery<any>('egress.status', null, { interval: 5000 });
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
  if (!status) return <div className="muted" aria-busy="true">Loading…</div>;
  const row = (d: any, source: string): ReactNode => {
    const k = `${d.host}:${d.port}`;
    return <label key={`${source}-${k}`} className="check-row"><input type="checkbox" checked={picked.has(k)} onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(k); else n.delete(k); return n; })} /> <span className="mono">{k}</span> <span className="dim">{source}{d.count ? ` · ${d.count}×` : ''}</span></label>;
  };
  return (
    <div className="grid" style={{ gap: 14 }}>
      {msg && <div className="banner">{msg}</div>}
      {status.mode === 'learn' && status.learn_started_at && Date.now() - status.learn_started_at > status.learn_days * 86400_000 && (
        <div className="banner warn" data-testid="egress-learn-done"><strong>Learning period finished.</strong> Review the proposed allowlist below and switch to Enforce.</div>
      )}
      <Card title="Egress proxy" sub={status.listening ? `listening on 127.0.0.1:${status.port}` : 'not listening'}>
        <p className="dim" style={{ marginTop: 0 }}>Agents started with <span className="mono">cortextrace run --agent &lt;type&gt; -- &lt;command&gt;</span> send their traffic through this proxy. Agents that ignore proxy settings are not covered until the privileged sensor (M8).</p>
        <div>Mode: <strong>{status.mode === 'learn' ? 'Learning' : 'Enforcing allowlists'}</strong> · {status.sessions.length} proxied session{status.sessions.length === 1 ? '' : 's'}</div>
      </Card>
      <Card title="Blocked connections" flush>
        {!blocked?.length ? <Empty title="Nothing blocked">In enforce mode, connections to destinations not on an agent's allowlist are blocked and listed here.</Empty> : (
          <table className="table"><thead><tr><th>Time</th><th>Agent</th><th>Destination</th><th>Why</th><th /></tr></thead>
            <tbody>{blocked.map((b) => (
              <tr key={b.id}><td>{fmtDateTime(b.ts)}</td><td><AgentChip type={b.agent_type} /></td><td className="mono">{b.host}:{b.port}</td><td className="dim">{b.reason}</td>
                <td style={{ textAlign: 'right' }}>{b.requested ? <span className="dim">access requested</span> : <button className="btn sm" onClick={() => void act(() => invoke('egress.request_access', { blocked_id: b.id }), 'access requested: see Approvals')}>Request access</button>}</td></tr>
            ))}</tbody></table>
        )}
      </Card>
      <div className="grid cols-2" style={{ alignItems: 'start' }}>
        <Card title="Learning and allowlist proposal" right={<input className="input" style={{ width: 150 }} aria-label="Agent type" value={agent} onChange={(e) => setAgent(e.target.value)} />}>
          {!proposal ? <div className="muted">Loading…</div> : <>
            <div className="section-title">Seen in learning mode</div>
            {proposal.learned.length ? proposal.learned.map((d: any) => row(d, 'learned')) : <div className="dim">No destinations recorded for {agentName(agent)} yet.</div>}
            <div className="section-title">Template</div>
            {proposal.template.map((d: any) => row(d, 'template'))}
            {status.mode === 'learn' && <button className="btn primary" style={{ marginTop: 10 }} onClick={() => void act(() => mutate('egress.enforce', { accept: [...picked].map((k) => { const i = k.lastIndexOf(':'); return { scope: agent, host: k.slice(0, i), port: Number(k.slice(i + 1)), source: proposal.learned.some((l: any) => `${l.host}:${l.port}` === k) ? 'learned' : 'template' }; }) }), 'enforcing: selected destinations are allowed')}>Switch to Enforce with {picked.size} destinations</button>}
          </>}
        </Card>
        <Card title="Rules" flush>
          <div className="toolbar" style={{ padding: 10 }}>
            <input className="input" placeholder="host or *.domain" aria-label="Host" value={host} onChange={(e) => setHost(e.target.value)} />
            <input className="input num" style={{ width: 80 }} aria-label="Port" value={port} onChange={(e) => setPort(e.target.value)} />
            <button className="btn sm" onClick={() => void act(() => mutate('egress.rule_add', { scope: agent, host_pattern: host.trim(), cidr: null, port: Number(port) || null, action: 'allow' }), 'rule added')}>Allow for {agentName(agent)}</button>
            <button className="btn sm danger" onClick={() => void act(() => mutate('egress.rule_add', { scope: agent, host_pattern: host.trim(), cidr: null, port: Number(port) || null, action: 'deny' }), 'rule added')}>Deny</button>
          </div>
          {!rules?.length ? <Empty title="No rules">Rules come from templates, learning mode, approved access requests, or are added here.</Empty> : (
            <table className="table"><thead><tr><th>Scope</th><th>Destination</th><th>Action</th><th>Source</th><th /></tr></thead>
              <tbody>{rules.map((r) => (
                <tr key={r.rule_id}><td>{r.scope === '*' ? 'all agents' : agentName(r.scope)}</td><td className="mono">{r.host_pattern ?? r.cidr}:{r.port ?? '*'}</td><td>{r.action}</td><td className="dim">{r.source}</td>
                  <td style={{ textAlign: 'right' }}><button className="btn sm ghost" aria-label="Remove rule" onClick={() => void act(() => mutate('egress.rule_remove', { rule_id: r.rule_id }), 'rule removed')}>Remove</button></td></tr>
              ))}</tbody></table>
          )}
        </Card>
      </div>
    </div>
  );
}

/** Settings › Gate. Personal default stays observe; ask_on_risky is recommended with a one-click switch. */
export function GateSettings({ c, update }: { c: any; update: (p: unknown) => Promise<void> }) {
  const MODES = [{ id: 'observe', label: 'Observe' }, { id: 'ask_on_risky', label: 'Ask on risky actions' }, { id: 'enforce', label: 'Enforce' }];
  return (
    <Card title="Pre-execution gate" sub="decides agent actions before they run">
      {c.gate.mode === 'observe' && (
        <div className="banner" style={{ margin: '0 0 12px' }} data-testid="gate-recommend">
          <div><strong>Recommended: ask before risky actions.</strong> Commands, writes and network actions with HIGH or CRITICAL findings wait for your answer. Nothing else changes.</div>
          <button className="btn primary sm" onClick={() => void update({ gate: { mode: 'ask_on_risky' } })}>Turn on</button>
        </div>
      )}
      <div className="form-row"><div><div>Mode</div><div className="desc">Observe records what would have been held but never blocks. Enforce also denies CRITICAL actions outright. Gate policies in enforce mode apply in every mode.</div></div>
        <Segmented label="Gate mode" value={c.gate.mode} onChange={(v) => void update({ gate: { mode: v } })} options={MODES} /></div>
      <div className="form-row"><div><div>Per-agent overrides</div><div className="desc">{Object.keys(c.gate.agent_modes).length ? Object.entries(c.gate.agent_modes).map(([a, m]) => `${agentName(a)}: ${m}`).join(', ') : 'None: every agent uses the mode above.'}</div></div>
        <select className="input" aria-label="Add an override" value="" onChange={(e) => { const [a, m] = e.target.value.split('|'); if (a && m) void update({ gate: { agent_modes: { ...c.gate.agent_modes, [a]: m } } }); }}>
          <option value="">Set for an agent…</option>
          {['claude-code', 'cursor', 'codex'].flatMap((a) => MODES.map((m) => <option key={`${a}|${m.id}`} value={`${a}|${m.id}`}>{agentName(a)}: {m.label}</option>))}
        </select></div>
      <div className="form-row"><div><div>Wait for an answer</div><div className="desc">Held actions are decided automatically after this time. Hooks wait slightly longer so the gate always answers first.</div></div>
        <select className="input" value={c.gate.timeout_s} onChange={(e) => void update({ gate: { timeout_s: Number(e.target.value) } })} aria-label="Timeout">{[30, 60, 120, 300].map((s) => <option key={s} value={s}>{s} seconds</option>)}</select></div>
      <div className="form-row"><div><div>When nobody answers</div><div className="desc">Allowing unanswered actions weakens protection and needs a reason.</div></div>
        <Segmented label="Default on timeout" value={c.gate.default_on_timeout} onChange={(v) => void update({ gate: { default_on_timeout: v } })} options={[{ id: 'deny', label: 'Deny' }, { id: 'allow', label: 'Allow' }]} /></div>
      <div className="form-row"><div><div>If Cortextrace is not running</div><div className="desc">In ask and enforce modes, risky actions are blocked when the gate cannot be reached; read-only actions continue.</div></div>
        <Segmented label="Fail mode" value={c.gate.fail_mode} onChange={(v) => void update({ gate: { fail_mode: v } })} options={[{ id: 'closed_for_risky', label: 'Block risky actions' }, { id: 'open', label: 'Allow everything' }]} /></div>
    </Card>
  );
}

/** Kill button + banner for the session page (item 4). */
export function KillControls({ session }: { session: any }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  if (session.status === 'killed') return <div className="banner warn" role="status">This session was killed. Its actions are denied and its proxy access is revoked. See the audit log for who, when and why.</div>;
  return (
    <>
      <button className="btn danger sm" data-testid="kill-session" onClick={() => setOpen(true)}>Kill session</button>
      {open && (
        <div className="banner warn" role="alertdialog" aria-label="Kill session">
          <div><strong>Kill this session?</strong> Its process tree is terminated, everything it asks from now on is denied, its proxy credential is revoked, and {agentName(session.agent_type)} is blocked for 15 minutes.</div>
          <input className="input" placeholder="Reason (required)" aria-label="Reason" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button className="btn danger sm" disabled={!reason.trim()} onClick={async () => { try { await invoke('session.kill', { session_id: session.session_id, reason, confirm: true }); setOpen(false); } catch (e) { setMsg(ipcMessage(e)); } }}>Kill</button>
          <button className="btn sm" onClick={() => setOpen(false)}>Cancel</button>
          {msg && <span>{msg}</span>}
        </div>
      )}
    </>
  );
}
