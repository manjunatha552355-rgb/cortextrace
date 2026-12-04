// WS-D screens: first-run consent (item 76), Settings > Privacy consent and withdrawal (77, 78), Consent and Escalations
// pages for IT (77, 79), Settings > Backups and retention (81). Every screen has loading, empty, error and denied states.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime } from '../lib.ts';
import { Card, Empty, Logo, Segmented, ipcMessage } from '../ui.tsx';
import { tg } from './governance-strings.ts';

const isDenied = (e: string | null) => !!e && /forbidden|admin_required/.test(e);
function State({ error, loading, retry, children }: { error: string | null; loading: boolean; retry: () => void; children: ReactNode }) {
  if (error) return isDenied(error)
    ? <Empty title="You do not have access">{tg('denied')}</Empty>
    : <Empty title="Could not load this">{error} <button className="btn sm" onClick={retry}>Retry</button></Empty>;
  if (loading) return <div className="empty" aria-busy="true" role="status">Loading…</div>;
  return <>{children}</>;
}
const Badge = ({ ok, children }: { ok: boolean; children: ReactNode }) => <span className="badge" style={ok ? undefined : { color: 'var(--sev-high-text)' }}><span aria-hidden="true">{ok ? '✓' : '!'}</span> {children}</span>;
const ITEM_LABEL: Record<string, string> = { baseline: 'Baseline security monitoring', work_profile: 'Work profile monitoring', content_capture: 'Content capture (prompt and tool-output text)' };

/** Item 76: full-window first-run screen. Nothing is collected until the user answers (managed devices). */
export function ConsentScreen({ status, onAnswered }: { status: any; onAnswered: () => void }) {
  const [lang, setLang] = useState<string>(status.notice.language);
  const { data } = useQuery<any>('consent.status', { language: lang });
  const st = data ?? status;
  const [choices, setChoices] = useState<Record<string, boolean>>({}); // none pre-ticked
  const [full, setFull] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const first = st.notice.items[0].id as string;
  const l = lang;
  const agree = async () => {
    try { await invoke('consent.give', { choices: Object.fromEntries(st.notice.items.map((i: any) => [i.id, choices[i.id] === true])), language: lang, notice_version: st.notice.version }); onAnswered(); } catch (e) { setErr(ipcMessage(e)); }
  };
  const later = async () => { await invoke('consent.defer'); onAnswered(); };
  return (
    <main className="content" style={{ height: '100%', overflow: 'auto' }} aria-labelledby="consent-title">
      <div className="onboard" data-testid="consent-screen">
        <Logo size={44} />
        <h1 id="consent-title" style={{ fontSize: 20, marginTop: 12 }}>{tg('consent.title', {}, l)}</h1>
        {st.notice.languages.length > 1 && (
          <div className="toolbar"><label htmlFor="consent-lang">{tg('consent.language', {}, l)}</label>
            <select id="consent-lang" className="input" value={lang} onChange={(e) => setLang(e.target.value)}>{st.notice.languages.map((x: string) => <option key={x} value={x}>{x}</option>)}</select></div>
        )}
        {st.notice.legal_review === 'pending' && <div className="banner warn" style={{ margin: '8px 0' }}>{tg('consent.review_legal')}</div>}
        <h2 style={{ fontSize: 14 }}>{tg('consent.summary', {}, l)}</h2>
        <p>{st.notice.summary}</p>
        <div className="check-list">
          {st.notice.categories.map((c: any) => <div key={c.id} className="check-item"><span className="dot" style={{ marginTop: 5 }} /><div><strong>{c.collected}</strong><div className="dim">Why: {c.purpose} Kept: {c.retention}.</div></div></div>)}
        </div>
        <button className="btn sm" aria-expanded={full} onClick={() => setFull(!full)}>{tg(full ? 'consent.hide_full' : 'consent.read_full', {}, l)}</button>
        {full && <div style={{ whiteSpace: 'pre-wrap', margin: '10px 0' }} data-testid="consent-full">{st.notice.text}</div>}
        <fieldset style={{ border: 0, padding: 0, margin: '14px 0' }}>
          <legend className="sr-only">Your choices</legend>
          {st.notice.items.map((i: any) => (
            <label key={i.id} className="check-item" style={{ alignItems: 'center', cursor: 'pointer' }}>
              <input type="checkbox" checked={choices[i.id] === true} onChange={(e) => setChoices({ ...choices, [i.id]: e.target.checked })} data-testid={`consent-${i.id}`} />
              <span>{tg(`consent.${i.id}` as 'consent.baseline', {}, l)}</span>
            </label>
          ))}
        </fieldset>
        {choices[first] !== true && <div className="dim" role="note">{tg('consent.pick_required', {}, l)}</div>}
        {err && <div className="banner warn" role="alert" style={{ margin: '8px 0' }}>{err}</div>}
        <div style={{ display: 'flex', gap: 10, margin: '12px 0' }}>
          <button className="btn primary" disabled={choices[first] !== true} onClick={() => void agree()} data-testid="consent-agree">{tg('consent.agree', {}, l)}</button>
          <button className="btn" onClick={() => void later()} data-testid="consent-not-now">{tg('consent.not_now', {}, l)}</button>
        </div>
        <div className="dim">{tg('consent.not_now_hint', {}, l)}</div>
      </div>
    </main>
  );
}

/** Banner shown while the device is not collecting (pending, restricted, work profile off). */
export function ConsentBanner({ status, nav }: { status: any; nav: PageProps['nav'] }) {
  if (!status || ['active', 'not_required'].includes(status.state)) return null;
  return (
    <div className="banner warn" role="status" data-testid="consent-banner">
      <span>{tg(`consent.banner.${status.state}` as 'consent.banner.pending')}</span>
      <button className="btn sm" onClick={() => nav('settings', { tab: 'privacy' })}>{tg(status.state === 'pending' ? 'consent.banner.review' : 'consent.banner.reenable')}</button>
    </div>
  );
}

function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { if (!ref.current?.open) ref.current?.showModal(); }, []);
  return <dialog ref={ref} className="reason-dialog" aria-labelledby="gov-dlg-title" onCancel={(e) => { e.preventDefault(); onClose(); }}><h2 id="gov-dlg-title">{title}</h2>{children}</dialog>;
}

/** Items 77 and 78 for the user: each capability with its status and a one-confirmation Withdraw, history and download. */
export function PrivacyConsent({ cfg }: { cfg: any }) {
  const q = useQuery<any>('consent.status', null, { interval: 5000 });
  const hist = useQuery<any>('consent.list', {}, { interval: 15_000 });
  const [pick, setPick] = useState<any | null>(null);
  const [comment, setComment] = useState('');
  const [share, setShare] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [lang, setLang] = useState('en');
  const s = q.data;
  const effect = (i: any) => i.tier === 'optional' ? tg('withdraw.optional') : i.tier === 'personal_device' ? tg('withdraw.work_profile', { hours: cfg.consent.byod_wipe_grace_h }) : tg('withdraw.baseline');
  const withdraw = async () => {
    try { const r = await invoke<any>('consent.withdraw', { items: [pick.id], comment: comment.trim() || undefined, share_comment: share }); setMsg(r.deletion?.held ? 'Withdrawn. A legal hold applies, so data collected earlier is kept for now.' : 'Withdrawn.'); } catch (e) { setMsg(ipcMessage(e)); }
    setPick(null); setComment(''); setShare(false); await q.refetch(); await hist.refetch();
  };
  const regive = async () => {
    try { await invoke('consent.give', { choices: Object.fromEntries(s.notice.items.map((i: any) => [i.id, true])), notice_version: s.notice.version }); setMsg(null); } catch (e) { setMsg(ipcMessage(e)); }
    await q.refetch(); await hist.refetch();
  };
  return (
    <>
      <Card title="Consent and notice" sub="what you agreed to, and how to change it">
        <State error={q.error} loading={q.loading && !s} retry={() => void q.refetch()}>
          {s && (<>
            {msg && <div className="banner" role="status" style={{ margin: '0 0 12px' }}>{msg}</div>}
            {s.state === 'pending' && <div className="banner warn" style={{ margin: '0 0 12px' }}>{tg('consent.banner.pending')}</div>}
            {s.byod_wipe_at && <div className="banner warn" style={{ margin: '0 0 12px' }}>Company data in the work profile is removed at {fmtDateTime(s.byod_wipe_at)} unless you re-enable.</div>}
            {s.mode === 'personal' && <p className="dim">This is a personal device: Cortextrace works exactly as before and nothing here gates monitoring. The notice is shown for transparency.</p>}
            {s.items.map((i: any) => (
              <div key={i.id} className="form-row" data-testid={`privacy-${i.id}`}>
                <div><div>{ITEM_LABEL[i.id] ?? i.id}</div><div className="desc">{i.tier === 'optional' ? 'Optional' : 'Required to use this device for work'}</div></div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <Badge ok={i.granted}>{i.granted ? tg('privacy.status.granted') : tg('privacy.status.off')}</Badge>
                  {s.mode !== 'personal' && (i.granted
                    ? <button className="btn sm" disabled={!!s.withdraw_available_at} onClick={() => setPick(i)}>{tg('withdraw.button')}</button>
                    : i === s.items[0] && <button className="btn sm primary" onClick={() => void regive()}>{tg('consent.banner.reenable')}</button>)}
                </div>
              </div>
            ))}
            {s.withdraw_available_at && <div className="dim" role="note">{tg('withdraw.rate', { time: fmtDateTime(s.withdraw_available_at) })}</div>}
            <h4 style={{ margin: '16px 0 6px' }}>Notice {s.notice.version}</h4>
            {s.notice.languages.length > 1 && <div className="toolbar"><Segmented label="Notice language" value={lang} onChange={setLang} options={s.notice.languages.map((x: string) => ({ id: x, label: x }))} /></div>}
            <p>{s.notice.summary}</p>
            <details><summary>{tg('consent.read_full')}</summary><div style={{ whiteSpace: 'pre-wrap' }}>{s.notice.text}</div></details>
          </>)}
        </State>
      </Card>
      <Card title={tg('privacy.escalations')} sub={tg('privacy.escalations.sub')}>
        {!s?.escalations?.length ? <Empty title={tg('privacy.none')} /> : (
          <table className="table"><thead><tr><th>When</th><th>What</th><th>Status</th></tr></thead>
            <tbody>{s.escalations.map((e: any) => <tr key={e.escalation_id}><td>{fmtDateTime(e.created_at)}</td><td>{e.trigger.replace(/_/g, ' ')}</td><td>{e.status}{e.resolution ? ` (${e.resolution.replace(/_/g, ' ')})` : ''}</td></tr>)}</tbody></table>
        )}
      </Card>
      <Card title={tg('privacy.history')} right={<button className="btn sm" onClick={() => void invoke('consent.export')}>{tg('privacy.export')}</button>} flush>
        <State error={hist.error} loading={hist.loading && !hist.data} retry={() => void hist.refetch()}>
          {!hist.data?.items.length ? <Empty title={tg('privacy.none')} /> : (
            <table className="table"><thead><tr><th>When</th><th>Status</th><th>Notice</th><th>Method</th><th>Audit #</th></tr></thead>
              <tbody>{hist.data.items.map((r: any) => <tr key={r.consent_id + r.status + r.audit_seq}><td>{fmtDateTime(r.given_at ?? r.withdrawn_at)}</td><td>{r.status}</td><td className="mono ellipsis" style={{ maxWidth: 200 }} title={r.notice_version}>{r.notice_version}</td><td>{r.method}</td><td className="mono dim">{r.audit_seq}</td></tr>)}</tbody></table>
          )}
        </State>
      </Card>
      {pick && (
        <Dialog title={`${tg('withdraw.confirm')}: ${ITEM_LABEL[pick.id] ?? pick.id}`} onClose={() => setPick(null)}>
          <p data-testid="withdraw-effect">{effect(pick)}</p>
          <label htmlFor="wd-comment">{tg('withdraw.comment')}</label>
          <textarea id="wd-comment" className="input" maxLength={2000} value={comment} onChange={(e) => setComment(e.target.value)} />
          <label className="check-item" style={{ alignItems: 'center' }}><input type="checkbox" checked={share} onChange={(e) => setShare(e.target.checked)} />{tg('withdraw.share')}</label>
          <div className="reason-actions"><button className="btn" onClick={() => setPick(null)}>{tg('withdraw.cancel')}</button><button className="btn primary" onClick={() => void withdraw()} data-testid="withdraw-confirm">{tg('withdraw.confirm')}</button></div>
        </Dialog>
      )}
    </>
  );
}

const sla = (e: any) => e.status === 'resolved' ? '—' : e.sla_due_at < Date.now() ? `overdue by ${fmtAgo(e.sla_due_at).replace(' ago', '')}` : `due ${fmtDateTime(e.sla_due_at)}`;

/** Item 79: IT queue. Acknowledge and resolve are desktop actions; every one is audited. */
export function EscalationsPage(_p: PageProps) {
  const [status, setStatus] = useState('');
  const q = useQuery<any>('escalation.list', { status: status || undefined }, { interval: 10_000 });
  const [sel, setSel] = useState<any | null>(null);
  const [resolution, setResolution] = useState('re_consented');
  const [note, setNote] = useState('');
  const [days, setDays] = useState(30);
  const [msg, setMsg] = useState<string | null>(null);
  const run = async (fn: () => Promise<unknown>) => { try { await fn(); setMsg(null); setSel(null); setNote(''); } catch (e) { setMsg(ipcMessage(e)); } await q.refetch(); };
  return (
    <div>
      {msg && <div className="banner warn" role="alert" style={{ margin: '0 0 12px' }}>{msg}</div>}
      <div className="toolbar"><Segmented label="Status" value={status} onChange={setStatus} options={[{ id: '', label: 'All' }, { id: 'open', label: 'Open' }, { id: 'acknowledged', label: 'Acknowledged' }, { id: 'resolved', label: 'Resolved' }]} /></div>
      <Card flush>
        <State error={q.error} loading={q.loading && !q.data} retry={() => void q.refetch()}>
          {!q.data?.items.length ? <Empty title="No escalations">When someone turns off a protection layer or withdraws consent, it appears here. Messages say that protection changed, never why.</Empty> : (
            <table className="table" data-testid="escalation-table">
              <thead><tr><th>Created</th><th>What</th><th>User</th><th>Device</th><th>Told</th><th>Status</th><th>Acknowledge by</th><th /></tr></thead>
              <tbody>{q.data.items.map((e: any) => (
                <tr key={e.escalation_id}>
                  <td title={new Date(e.created_at).toISOString()}>{fmtAgo(e.created_at)}</td><td>{e.trigger.replace(/_/g, ' ')}{e.group_count > 1 ? ` (${e.group_count} devices)` : ''}</td>
                  <td>{e.user_id ?? '—'}</td><td className="mono">{e.device_id ?? '—'}</td><td>{e.notified.join(', ')}{e.sla_escalated ? ' (escalated)' : ''}</td>
                  <td><span className="badge">{e.status}{e.resolution ? `: ${e.resolution.replace(/_/g, ' ')}` : ''}</span></td><td>{sla(e)}</td>
                  <td>{e.status === 'open' && <button className="btn sm" onClick={() => void run(() => invoke('escalation.ack', { id: e.escalation_id }))}>Acknowledge</button>}{e.status !== 'resolved' && <button className="btn sm" onClick={() => setSel(e)}>Resolve</button>}</td>
                </tr>))}</tbody>
            </table>
          )}
        </State>
      </Card>
      {sel && (
        <Dialog title="Resolve escalation" onClose={() => setSel(null)}>
          <label htmlFor="res-kind">Outcome</label>
          <select id="res-kind" className="input" value={resolution} onChange={(e) => setResolution(e.target.value)}>
            <option value="re_consented">Re-consented</option><option value="exception_granted">Exception granted</option><option value="device_retired">Device retired</option><option value="other">Other</option>
          </select>
          {resolution === 'exception_granted' && <><label htmlFor="res-days">Exception expires in (days)</label><input id="res-days" className="input num" type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} /></>}
          <label htmlFor="res-note">Note (required)</label>
          <textarea id="res-note" className="input" required maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          <p className="dim">Recorded in the audit log. Do not write wording that implies wrongdoing.</p>
          <div className="reason-actions"><button className="btn" onClick={() => setSel(null)}>Cancel</button>
            <button className="btn primary" disabled={!note.trim()} onClick={() => void run(() => invoke('escalation.resolve', { id: sel.escalation_id, resolution, note, ...(resolution === 'exception_granted' ? { exception_expires_at: Date.now() + days * 86400_000 } : {}) }))}>Resolve</button></div>
        </Dialog>
      )}
    </div>
  );
}

/** Item 77 admin view and item 76 preview: coverage, filters, export, notice versions with a diff. */
export function ConsentAdminPage({ nav }: PageProps) {
  const [status, setStatus] = useState('');
  const q = useQuery<any>('consent.list', { status: status || undefined }, { interval: 15_000 });
  const nv = useQuery<any>('notice.versions', null);
  const cur = (q.data?.items ?? []).filter((r: any) => r.current);
  const given = cur.filter((r: any) => r.status === 'given').length;
  const [ver, setVer] = useState<string | null>(null);
  const v = (nv.data ?? []).find((x: any) => x.version === ver) ?? nv.data?.[0];
  return (
    <div className="grid">
      <Card title="Coverage" sub="users with current consent on this device" right={<><button className="btn sm" onClick={() => nav('audit', { category: 'consent' })}>Consent audit trail</button> <button className="btn sm" onClick={() => void invoke('consent.export')}>Export</button></>}>
        <State error={q.error} loading={q.loading && !q.data} retry={() => void q.refetch()}>
          <div className="num" style={{ fontSize: 22 }}>{cur.length ? Math.round((given / cur.length) * 100) : 0}%</div>
          <div className="dim">{given} of {cur.length} user and device pairs. Fleet-wide coverage per group is in the web console.</div>
          <div className="toolbar"><Segmented label="Status filter" value={status} onChange={setStatus} options={[{ id: '', label: 'All' }, { id: 'given', label: 'Given' }, { id: 'withdrawn', label: 'Withdrawn' }, { id: 'superseded', label: 'Superseded' }]} /></div>
          {!q.data?.items.length ? <Empty title="No consent records yet" /> : (
            <table className="table"><thead><tr><th>When</th><th>User</th><th>Device</th><th>Status</th><th>Notice</th><th>Method</th></tr></thead>
              <tbody>{q.data.items.map((r: any) => <tr key={r.consent_id + r.status + r.audit_seq}><td>{fmtDateTime(r.given_at ?? r.withdrawn_at)}</td><td>{r.user_id}</td><td className="mono">{r.device_id}</td><td>{r.status}{r.current ? '' : ' (old)'}</td><td className="mono ellipsis" style={{ maxWidth: 180 }}>{r.notice_version}</td><td>{r.method}</td></tr>)}</tbody></table>
          )}
        </State>
      </Card>
      <Card title="Notice versions" sub="preview per language and what changed">
        <State error={nv.error} loading={nv.loading && !nv.data} retry={() => void nv.refetch()}>
          {!v ? <Empty title="No notice published yet" /> : (<>
            <div className="toolbar"><select className="input" aria-label="Notice version" value={v.version} onChange={(e) => setVer(e.target.value)}>{nv.data.map((x: any) => <option key={x.version} value={x.version}>{x.version} ({x.source})</option>)}</select>
              <span className="badge">{v.legal_review === 'pending' ? 'legal review pending' : 'organisation text'}</span></div>
            {Object.entries(v.texts as Record<string, string>).map(([lang, text]) => (
              <details key={lang} open={lang === 'en'}><summary>{lang}</summary>
                {(v.diff[lang] ?? []).length > 0 && <pre className="mono" aria-label={`Changes since the previous version (${lang})`}>{v.diff[lang].join('\n')}</pre>}
                <div style={{ whiteSpace: 'pre-wrap' }}>{text}</div></details>
            ))}
          </>)}
        </State>
      </Card>
    </div>
  );
}

/** Item 81: Settings > Backups and retention. */
export function BackupsTab() {
  const q = useQuery<any>('backup.status', null, { interval: 10_000 });
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [scope, setScope] = useState({ user: '', device: '', incident: '', reason: '' });
  const [rel, setRel] = useState<{ id: string; reason: string } | null>(null);
  const s = q.data;
  const act = async (name: string, fn: () => Promise<any>, ok: (r: any) => string) => {
    setBusy(name);
    try { setMsg(ok(await fn())); } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(null); await q.refetch(); }
  };
  const when = (r: any) => (r ? `${fmtAgo(r.finished_at ?? r.started_at)}${r.status === 'failed' ? ' (failed)' : ''}` : 'never');
  const list = (x: string) => x.split(',').map((v) => v.trim()).filter(Boolean);
  return (
    <>
      {msg && <div className="banner" role="status" style={{ margin: '0 0 12px' }}>{msg}</div>}
      {s?.last_backup?.status === 'failed' && <div className="banner warn" role="alert">The last backup failed: {s.last_backup.detail}. Nothing was deleted. Free disk space or check the replica location.</div>}
      <Card title="Backups" sub="encrypted copies of Cortextrace's own logs and records (not your files)" right={<><button className="btn sm" disabled={!!busy} onClick={() => void act('run', () => invoke('backup.run'), (r) => r.status === 'ok' ? 'Backup completed.' : 'Backup failed. See the alert for what to do.')}>Back up now</button> <button className="btn sm" disabled={!!busy} onClick={() => void act('verify', () => invoke('backup.verify'), (r) => r.detail)}>Verify now</button></>}>
        <State error={q.error} loading={q.loading && !s} retry={() => void q.refetch()}>
          {s && (<>
            <div className="form-row"><div>Last backup</div><div>{when(s.last_backup)}</div></div>
            <div className="form-row"><div>Last verified restore</div><div>{when(s.last_verified_restore)}{s.last_drill?.status === 'failed' && <Badge ok={false}>last drill failed</Badge>}</div></div>
            <div className="form-row"><div>Replica</div><div>{s.replica.configured ? <Badge ok={s.replica.healthy}>{s.replica.healthy ? 'healthy' : 'unreachable'}: {s.replica.location}</Badge> : <span className="dim">Not configured. Set backup.replica_location to copy backups off this device.</span>}</div></div>
            <div className="form-row"><div>Schedule</div><div>{s.schedule}, restore drill {s.drill}</div></div>
            <div className="form-row"><div>Encryption</div><div>{s.encryption.cipher}, key in {s.encryption.key_protection}, fingerprint <span className="mono">{s.encryption.key_fingerprint.slice(0, 16)}</span>{s.encryption.recovery_key ? ', recovery key set' : ''}</div></div>
            <p className="dim">Backups cannot be deleted by a person. They expire through the retention rules below, never while a legal hold applies.</p>
          </>)}
        </State>
      </Card>
      <Card title="Retention">
        {s && <table className="table"><thead><tr><th>Data</th><th>Kept</th></tr></thead><tbody>{s.retention.map((r: any) => <tr key={r.type}><td>{r.type}</td><td>{r.value}</td></tr>)}</tbody></table>}
      </Card>
      <Card title="Legal holds" sub="pause deletion for named people, devices or incidents">
        {s?.held && <div className="banner warn" role="status" style={{ margin: '0 0 12px' }}>A legal hold applies: retention deletion is paused.</div>}
        {!s?.holds.length ? <Empty title="No legal holds" /> : (
          <table className="table"><thead><tr><th>Scope</th><th>Reason</th><th>Created</th><th /></tr></thead>
            <tbody>{s.holds.map((h: any) => (
              <tr key={h.hold_id}><td>{Object.entries(h.scope).map(([k, v]) => `${k}: ${(v as string[]).join(', ')}`).join('; ')}</td><td>{h.reason}</td><td>{fmtDateTime(h.created_at)} by {h.created_by}</td>
                <td>{h.released_at ? <span className="dim">released {fmtAgo(h.released_at)}</span> : <button className="btn sm" onClick={() => setRel({ id: h.hold_id, reason: '' })}>Release</button>}</td></tr>))}</tbody></table>
        )}
        <div className="toolbar" style={{ marginTop: 12 }}>
          <input className="input" aria-label="Users (comma separated)" placeholder="Users" value={scope.user} onChange={(e) => setScope({ ...scope, user: e.target.value })} />
          <input className="input" aria-label="Devices (comma separated)" placeholder="Devices" value={scope.device} onChange={(e) => setScope({ ...scope, device: e.target.value })} />
          <input className="input" aria-label="Incidents (comma separated)" placeholder="Incidents" value={scope.incident} onChange={(e) => setScope({ ...scope, incident: e.target.value })} />
          <input className="input" aria-label="Reason (required)" placeholder="Reason (required)" value={scope.reason} onChange={(e) => setScope({ ...scope, reason: e.target.value })} />
          <button className="btn sm primary" disabled={!scope.reason.trim() || !(scope.user || scope.device || scope.incident)} onClick={() => void act('hold', () => invoke('hold.create', { users: list(scope.user), devices: list(scope.device), incidents: list(scope.incident), reason: scope.reason }), () => { setScope({ user: '', device: '', incident: '', reason: '' }); return 'Legal hold created.'; })}>Create hold</button>
        </div>
      </Card>
      {rel && (
        <Dialog title="Release legal hold" onClose={() => setRel(null)}>
          <label htmlFor="rel-reason">Reason (required)</label>
          <textarea id="rel-reason" className="input" maxLength={2000} value={rel.reason} onChange={(e) => setRel({ ...rel, reason: e.target.value })} />
          <p className="dim">Recorded in the audit log. Deletion under the retention rules resumes.</p>
          <div className="reason-actions"><button className="btn" onClick={() => setRel(null)}>Cancel</button><button className="btn primary" disabled={!rel.reason.trim()} onClick={() => { const r = rel; setRel(null); void act('rel', () => invoke('hold.release', { id: r.id, reason: r.reason }), () => 'Hold released.'); }}>Release hold</button></div>
        </Dialog>
      )}
    </>
  );
}
