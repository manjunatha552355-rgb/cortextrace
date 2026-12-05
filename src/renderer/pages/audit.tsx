import { useEffect, useState } from 'react';
import type { PageProps } from '../App.tsx';
import type { AuditEntry, VerifyResult } from '../../core/schema.ts';
import { invoke, useQuery, fmtDateTime, fmtAgo } from '../lib.ts';
import { useUrlChoice, useUrlParam } from '../ui/use-url-param.ts';
import { Card, Drawer, Empty, ipcMessage, t } from '../ui.tsx';

const CATEGORIES = ['consent', 'policy', 'protection', 'privilege', 'identity', 'data_lifecycle', 'system'] as const;
const CATEGORY_LABEL: Record<string, string> = {
  consent: t('pg.audit.consent'), policy: t('pg.audit.policy'), protection: t('pg.audit.protection'), privilege: t('pg.audit.privilege'), identity: t('pg.audit.identity'), data_lifecycle: t('pg.audit.data_lifecycle'), system: t('pg.audit.system'),
};

export function VerifyBadge({ v }: { v: VerifyResult | null }) {
  if (!v) return <span className="verify-badge"><span className="sym" aria-hidden="true">…</span>{t('pg.audit.not_verified_yet')}</span>;
  const exact = new Date(v.verified_at).toLocaleString();
  if (v.ok) {
    const warnings = v.problems.length;
    return (
      <span className="verify-badge ok" role="status" title={exact}>
        <span className="sym" aria-hidden="true">✓</span>
        {t('pg.audit.chain_verified', { ago: fmtAgo(v.verified_at), entries: v.checked.toLocaleString(), warnings: warnings ? ` · ${t(warnings > 1 ? 'pg.audit.warnings_many' : 'pg.audit.warnings_one', { n: warnings })}` : '' })}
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
  const [category, setCategory] = useUrlParam('category');
  const [subject, setSubject] = useUrlParam('subject');
  const [actor, setActor] = useUrlParam('actor');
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
      if (r) setMsg(t('pg.audit.exported', { count: r.count, file: r.file }));
      await first.refetch();
    } catch (e) { setMsg(ipcMessage(e)); } finally { setBusy(null); }
  };

  const remote = sec.data?.audit?.remote;
  return (
    <div>
      <div className="toolbar">
        <VerifyBadge v={verify} />
        <button className="btn sm" onClick={() => void runVerify()} disabled={busy === 'verify'}>{busy === 'verify' ? t('pg.audit.verifying') : t('pg.audit.verify_now')}</button>
        <span className="dim" style={{ fontSize: 12 }}>
          {remote ? `Remote anchors: ${remote.status ? `${remote.status.status} ${fmtAgo(remote.status.at)}` : 'not sent yet'}` : t('pg.audit.remote_anchors_off_tamper_evident')}
          {' '}<button className="btn ghost sm" onClick={() => nav('settings', { tab: 'security' })}>{t('pg.audit.security_settings')}</button>
        </span>
        <div className="grow" />
        <button className="btn sm" onClick={() => void runExport()} disabled={busy === 'export'}>{t('pg.audit.export_jsonl')}</button>
      </div>
      {verify && !verify.ok && (
        <div className="banner warn" role="alert" style={{ margin: '0 0 12px', borderColor: 'var(--sev-critical)' }}>
          <div>
            <strong>{t('pg.audit.critical_the_audit_log_failed')}</strong>
            <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>{verify.problems.filter((p) => p.severity === 'CRITICAL').slice(0, 5).map((p, i) => <li key={i}>{p.message}</li>)}</ul>
            <div className="dim" style={{ marginTop: 4 }}>{t('pg.audit.what_to_do_keep_this')}</div>
          </div>
        </div>
      )}
      {msg && <div className="banner" style={{ margin: '0 0 12px' }}>{msg}</div>}
      <div className="toolbar">
        <label className="dim" htmlFor="audit-category">{t('pg.audit.category')}</label>
        <select id="audit-category" className="input" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">{t('pg.audit.all')}</option>
          {CATEGORIES.map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}
        </select>
        <input className="input" aria-label={t('pg.audit.subject_agent_device_person_or')} placeholder={t('pg.audit.subject')} value={subject} onChange={(e) => setSubject(e.target.value)} />
        <input className="input" aria-label={t('pg.audit.actor')} placeholder={t('pg.audit.actor')} value={actor} onChange={(e) => setActor(e.target.value)} />
      </div>
      <Card flush>
        {first.loading && !first.data ? <div className="empty" aria-busy="true">{t('pg.audit.loading_audit_log')}</div>
          : first.error ? <Empty title={t('pg.audit.could_not_load_the_audit')}>{first.error} <button className="btn sm" onClick={() => void first.refetch()}>{t('pg.audit.retry')}</button></Empty>
            : !entries.length ? <Empty title={category || subject || actor ? t('pg.audit.no_entries_match_these_filters') : t('pg.audit.no_audit_entries_yet')}>{t('pg.audit.settings_changes_alert_triage_integrations')}<p><button className="btn sm primary" onClick={() => { setCategory(''); setSubject(''); setActor(''); }}>{t('cta.clear_filters')}</button></p></Empty>
              : (
                <table className="table">
                  <thead><tr><th>#</th><th>{t('pg.audit.time')}</th><th>{t('pg.audit.actor')}</th><th>{t('pg.audit.action')}</th><th>{t('pg.audit.category')}</th><th>{t('pg.audit.target')}</th><th>{t('pg.audit.reason')}</th></tr></thead>
                  <tbody>
                    {entries.map((e) => (
                      <tr key={e.seq} className="clickable" tabIndex={0} aria-selected={selected?.seq === e.seq} onClick={() => setSelected(e)} onKeyDown={(k) => { if (k.key === 'Enter') setSelected(e); }}>
                        <td className="mono dim">{e.seq}</td>
                        <td data-volatile="time" title={new Date(e.ts).toISOString()}>{fmtDateTime(e.ts)}</td>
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
        {cursor != null && <div style={{ padding: 10, textAlign: 'center' }}><button className="btn sm" onClick={() => void more()}>{t('pg.audit.load_older_entries')}</button></div>}
      </Card>
      {selected && (
        <Drawer title={`Audit entry ${selected.seq}`} onClose={() => setSelected(null)}>
          <dl className="kv">
            <dt>{t('pg.audit.time')}</dt><dd>{new Date(selected.ts).toLocaleString()} <span className="dim">({new Date(selected.ts).toISOString()} UTC)</span></dd>
            <dt>{t('pg.audit.actor')}</dt><dd>{selected.actor.id} <span className="dim">({selected.actor.type}{selected.actor.role ? `, ${selected.actor.role}` : ''}, via {selected.actor.via})</span></dd>
            <dt>{t('pg.audit.action')}</dt><dd className="mono">{selected.action}</dd>
            <dt>{t('pg.audit.category')}</dt><dd>{CATEGORY_LABEL[selected.category] ?? selected.category}</dd>
            <dt>{t('pg.audit.target')}</dt><dd>{selected.target}</dd>
            {selected.subject && <><dt>{t('pg.audit.subject')}</dt><dd><button className="btn ghost sm" onClick={() => { setSubject(selected.subject!); setSelected(null); }}>{selected.subject}</button></dd></>}
            <dt>{t('pg.audit.reason')}</dt><dd>{selected.reason ?? <span className="dim">{t('pg.audit.none')}</span>}</dd>
            <dt>{t('pg.audit.request')}</dt><dd className="mono dim">{selected.request_id}</dd>
          </dl>
          <div className="section-title">{t('pg.audit.before')}</div>
          <pre className="json">{JSON.stringify(selected.before, null, 2)}</pre>
          <div className="section-title">{t('pg.audit.after')}</div>
          <pre className="json">{JSON.stringify(selected.after, null, 2)}</pre>
          {Object.keys(selected.links).length > 0 && <><div className="section-title">{t('pg.audit.links')}</div><pre className="json">{JSON.stringify(selected.links, null, 2)}</pre></>}
          <div className="section-title">{t('pg.audit.chain')}</div>
          <pre className="json">{t('pg.audit.hashes', { prev: selected.prev_hash, hash: selected.hash })}</pre>
        </Drawer>
      )}
    </div>
  );
}
