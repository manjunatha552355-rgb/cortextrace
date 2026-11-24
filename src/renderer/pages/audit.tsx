import { useEffect, useState } from 'react';
import type { PageProps } from '../App.tsx';
import type { AuditEntry, VerifyResult } from '../../core/schema.ts';
import { invoke, useQuery, fmtDateTime, fmtAgo } from '../lib.ts';
import { Card, Drawer, Empty, ipcMessage } from '../ui.tsx';

const CATEGORIES = ['consent', 'policy', 'protection', 'privilege', 'identity', 'data_lifecycle', 'system'] as const;
const CATEGORY_LABEL: Record<string, string> = {
  consent: 'Consent', policy: 'Policy', protection: 'Protection', privilege: 'Privilege', identity: 'Identity', data_lifecycle: 'Data lifecycle', system: 'System',
};

export function VerifyBadge({ v }: { v: VerifyResult | null }) {
  if (!v) return <span className="verify-badge"><span className="sym" aria-hidden="true">…</span>Not verified yet</span>;
  const exact = new Date(v.verified_at).toLocaleString();
  if (v.ok) {
    const warnings = v.problems.length;
    return (
      <span className="verify-badge ok" role="status" title={exact}>
        <span className="sym" aria-hidden="true">✓</span>
        Chain verified {fmtAgo(v.verified_at)} · {v.checked.toLocaleString()} entries · 0 gaps{warnings ? ` · ${warnings} warning${warnings > 1 ? 's' : ''}` : ''}
      </span>
    );
  }
  return (
    <span className="verify-badge fail" role="alert" title={exact}>
      <span className="sym" aria-hidden="true">✕</span>
      Verification failed{v.first_bad_seq != null ? ` at entry ${v.first_bad_seq}` : ''} · CRITICAL
    </span>
  );
}

export function AuditPage({ route, nav }: PageProps) {
  const [category, setCategory] = useState(route.params.category ?? '');
  const [subject, setSubject] = useState(route.params.subject ?? '');
  const [actor, setActor] = useState('');
  const [pages, setPages] = useState<AuditEntry[][]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [selected, setSelected] = useState<AuditEntry | null>(null);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const filters = { category: category || undefined, subject: subject.trim() || undefined, actor: actor.trim() || undefined, limit: 100 };
  const first = useQuery<{ entries: AuditEntry[]; next_cursor: number | null }>('audit.list', filters, { interval: 15_000 });
  const sec = useQuery<any>('security.status', null, { interval: 30_000 });

  useEffect(() => { setPages([]); setCursor(first.data?.next_cursor ?? null); }, [first.data]);
  useEffect(() => { if (!verify && sec.data?.audit?.last_verify) setVerify(sec.data.audit.last_verify); }, [sec.data, verify]);

  const entries = [...(first.data?.entries ?? []), ...pages.flat()];
  const more = async () => {
    if (cursor == null) return;
    const r = await invoke<{ entries: AuditEntry[]; next_cursor: number | null }>('audit.list', { ...filters, cursor });
    setPages((p) => [...p, r.entries]);
    setCursor(r.next_cursor);
  };
  const runVerify = async () => {
    setBusy('verify');
    try { setVerify(await invoke<VerifyResult>('audit.verify')); } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(null); }
  };
  const runExport = async () => {
    setBusy('export');
    try {
      const r = await invoke<any>('audit.export');
      if (r) setMsg(`Exported ${r.count} entries to ${r.file}`);
      await first.refetch();
    } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(null); }
  };

  const remote = sec.data?.audit?.remote;
  return (
    <div>
      <div className="toolbar">
        <VerifyBadge v={verify} />
        <button className="btn sm" onClick={() => void runVerify()} disabled={busy === 'verify'}>{busy === 'verify' ? 'Verifying…' : 'Verify now'}</button>
        <span className="dim" style={{ fontSize: 12 }}>
          {remote ? `Remote anchors: ${remote.status ? `${remote.status.status} ${fmtAgo(remote.status.at)}` : 'not sent yet'}` : 'Remote anchors off: tamper-evident against accidents only.'}
          {' '}<button className="btn ghost sm" onClick={() => nav('settings', { tab: 'security' })}>Security settings</button>
        </span>
        <div className="grow" />
        <button className="btn sm" onClick={() => void runExport()} disabled={busy === 'export'}>Export JSONL</button>
      </div>
      {verify && !verify.ok && (
        <div className="banner warn" role="alert" style={{ margin: '0 0 12px', borderColor: 'var(--sev-critical)' }}>
          <div>
            <strong>CRITICAL: the audit log failed verification.</strong>
            <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>{verify.problems.filter((p) => p.severity === 'CRITICAL').slice(0, 5).map((p, i) => <li key={i}>{p.message}</li>)}</ul>
            <div className="dim" style={{ marginTop: 4 }}>What to do: keep this device as is, export the log, and compare it with your backups and the remote anchors.</div>
          </div>
        </div>
      )}
      {msg && <div className="banner" style={{ margin: '0 0 12px' }}>{msg}</div>}
      <div className="toolbar">
        <label className="dim" htmlFor="audit-category">Category</label>
        <select id="audit-category" className="input" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All</option>
          {CATEGORIES.map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}
        </select>
        <input className="input" aria-label="Subject (agent, device, person or policy)" placeholder="Subject" value={subject} onChange={(e) => setSubject(e.target.value)} />
        <input className="input" aria-label="Actor" placeholder="Actor" value={actor} onChange={(e) => setActor(e.target.value)} />
      </div>
      <Card flush>
        {first.loading && !first.data ? <div className="empty" aria-busy="true">Loading audit log…</div>
          : first.error ? <Empty title="Could not load the audit log">{first.error} <button className="btn sm" onClick={() => void first.refetch()}>Retry</button></Empty>
            : !entries.length ? <Empty title={category || subject || actor ? 'No entries match these filters' : 'No audit entries yet'}>Settings changes, alert triage, integrations, exports and other security-relevant actions are recorded here.</Empty>
              : (
                <table className="table">
                  <thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Category</th><th>Target</th><th>Reason</th></tr></thead>
                  <tbody>
                    {entries.map((e) => (
                      <tr key={e.seq} className="clickable" tabIndex={0} aria-selected={selected?.seq === e.seq} onClick={() => setSelected(e)} onKeyDown={(k) => { if (k.key === 'Enter') setSelected(e); }}>
                        <td className="mono dim">{e.seq}</td>
                        <td title={new Date(e.ts).toISOString()}>{fmtDateTime(e.ts)}</td>
                        <td>{e.actor.id}<span className="dim"> · {e.actor.type}{e.actor.via !== 'engine' ? `/${e.actor.via}` : ''}</span></td>
                        <td className="mono">{e.action}</td>
                        <td><span className="badge">{CATEGORY_LABEL[e.category] ?? e.category}</span></td>
                        <td className="ellipsis" style={{ maxWidth: 260 }} title={e.target}>{e.target}</td>
                        <td className="ellipsis dim" style={{ maxWidth: 240 }} title={e.reason ?? ''}>{e.reason ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
        {cursor != null && <div style={{ padding: 10, textAlign: 'center' }}><button className="btn sm" onClick={() => void more()}>Load older entries</button></div>}
      </Card>
      {selected && (
        <Drawer title={`Audit entry ${selected.seq}`} onClose={() => setSelected(null)}>
          <dl className="kv">
            <dt>Time</dt><dd>{new Date(selected.ts).toLocaleString()} <span className="dim">({new Date(selected.ts).toISOString()} UTC)</span></dd>
            <dt>Actor</dt><dd>{selected.actor.id} <span className="dim">({selected.actor.type}{selected.actor.role ? `, ${selected.actor.role}` : ''}, via {selected.actor.via})</span></dd>
            <dt>Action</dt><dd className="mono">{selected.action}</dd>
            <dt>Category</dt><dd>{CATEGORY_LABEL[selected.category] ?? selected.category}</dd>
            <dt>Target</dt><dd>{selected.target}</dd>
            {selected.subject && <><dt>Subject</dt><dd><button className="btn ghost sm" onClick={() => { setSubject(selected.subject!); setSelected(null); }}>{selected.subject}</button></dd></>}
            <dt>Reason</dt><dd>{selected.reason ?? <span className="dim">none</span>}</dd>
            <dt>Request</dt><dd className="mono dim">{selected.request_id}</dd>
          </dl>
          <div className="section-title">Before</div>
          <pre className="json">{JSON.stringify(selected.before, null, 2)}</pre>
          <div className="section-title">After</div>
          <pre className="json">{JSON.stringify(selected.after, null, 2)}</pre>
          {Object.keys(selected.links).length > 0 && <><div className="section-title">Links</div><pre className="json">{JSON.stringify(selected.links, null, 2)}</pre></>}
          <div className="section-title">Chain</div>
          <pre className="json">{`prev_hash ${selected.prev_hash}\nhash      ${selected.hash}`}</pre>
        </Drawer>
      )}
    </div>
  );
}
