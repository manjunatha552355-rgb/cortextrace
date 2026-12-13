// Audit log viewer with chain verification status (items 28, 80, 81). The server holds the hash chain; "Verify chain"
// asks it to recompute and shows the result. The signed JSONL export downloads the last 24 hours.
import { useState } from 'react';
import { ct } from '../strings.ts';
import { apiText, pageOf, post } from '../api.ts';
import { navigate, useParam } from '../router.ts';
import { AUDIT_CATEGORY_IDS } from '../vm/audit.ts';
import type { AuditEntry, AuditVerify } from '../types.ts';
import { FailureNotice, PageHeader, Time, Mono } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';
import { Drawer } from '../../../src/renderer/ui/components.tsx';

export function auditCols(): Col<AuditEntry>[] {
  return [
    { id: 'seq', header: ct('audit.col.seq'), cell: (e) => <span className="num">{e.seq}</span>, sort: (e) => e.seq, primary: true },
    { id: 'time', header: ct('common.at'), cell: (e) => <Time ts={e.ts} />, sort: (e) => e.ts, exp: (e) => new Date(e.ts).toISOString() },
    { id: 'actor', header: ct('audit.col.actor'), cell: (e) => `${e.actor.id} (${e.actor.type})`, sort: (e) => e.actor.id, exp: (e) => `${e.actor.type}:${e.actor.id}`, search: (e) => `${e.actor.id} ${e.actor.type} ${e.actor.via}` },
    { id: 'action', header: ct('audit.col.action'), cell: (e) => <span className="mono">{e.action}</span>, sort: (e) => e.action },
    { id: 'category', header: ct('audit.col.category'), cell: (e) => e.category, sort: (e) => e.category },
    { id: 'target', header: ct('audit.col.target'), cell: (e) => <Mono>{e.target}</Mono>, sort: (e) => e.target },
    { id: 'reason', header: ct('audit.col.reason'), cell: (e) => <span className="ellipsis">{e.reason ?? ''}</span>, exp: (e) => e.reason },
  ];
}

/** Asks the server to recompute a hash chain: its own (null) or the copy one device shipped. */
export function useChainCheck(deviceId: string | null) {
  const [verify, setVerify] = useState<{ busy: boolean; result: AuditVerify | null; error: unknown }>({ busy: false, result: null, error: null });
  const run = async () => {
    setVerify({ busy: true, result: null, error: null });
    try { setVerify({ busy: false, result: await post<AuditVerify>('/v2/audit/verify', { device_id: deviceId }), error: null }); } catch (e) { setVerify({ busy: false, result: null, error: e }); }
  };
  const v = verify.result;
  return {
    error: verify.error,
    button: <button className="btn primary" disabled={verify.busy} onClick={() => void run()}>{verify.busy ? ct('audit.verifying') : ct('audit.verify')}</button>,
    status: (
      <div className={`chain-status chain-${v ? (v.ok ? 'ok' : 'bad') : 'unknown'}`} role="status" aria-live="polite" data-testid="chain-status">
        {!v && !verify.error && ct('audit.unverified')}
        {v?.ok && <>✓ {ct('audit.verified', { checked: v.checked, seq: v.head_seq })}</>}
        {v && !v.ok && <>✗ {ct('audit.broken', { seq: v.first_bad_seq ?? 0, message: v.problems[0]?.message ?? '' })}</>}
      </div>
    ),
  };
}

export function Audit() {
  const [actor, setActor] = useParam('actor');
  const [action, setAction] = useParam('action');
  const [subject, setSubject] = useParam('subject');
  const [category, setCategory] = useParam('category');
  const check = useChainCheck(null);
  const [open, setOpen] = useState<AuditEntry | null>(null);
  const [exportError, setExportError] = useState<unknown>(null);
  const signedExport = async () => {
    setExportError(null);
    try {
      const now = Date.now();
      const text = await apiText('/v2/audit/export', { from: now - 86_400_000, to: now });
      const url = URL.createObjectURL(new Blob([text], { type: 'application/x-ndjson' }));
      const a = document.createElement('a'); a.href = url; a.download = `audit-${now}.jsonl`; document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { setExportError(e); }
  };
  return (
    <>
      <PageHeader title={ct('audit.title')}>
        <button className="btn" onClick={() => void signedExport()}>{ct('audit.export_signed')}</button>
        {check.button}
      </PageHeader>
      {check.status}
      <FailureNotice error={check.error ?? exportError} />
      <form className="filters" onSubmit={(e) => e.preventDefault()}>
        <label className="field"><span>{ct('audit.f.actor')}</span><input className="input" value={actor} maxLength={200} onChange={(e) => setActor(e.target.value)} /></label>
        <label className="field"><span>{ct('audit.f.action')}</span><input className="input" value={action} maxLength={100} onChange={(e) => setAction(e.target.value)} /></label>
        <label className="field"><span>{ct('audit.f.subject')}</span><input className="input" value={subject} maxLength={200} onChange={(e) => setSubject(e.target.value)} /></label>
        <label className="field"><span>{ct('audit.f.category')}</span>
          <select className="input" value={category} onChange={(e) => setCategory(e.target.value)}><option value="">{ct('list.filter_all')}</option>{AUDIT_CATEGORY_IDS.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>
      </form>
      <DataList<AuditEntry> name="audit" label={ct('audit.title')} columns={auditCols()} getKey={(e) => `${e.seq}:${e.hash}`} role="auditor" deps={[actor, action, subject, category]}
        load={pageOf<AuditEntry>('/v2/audit', { actor, action, subject, category, limit: 100 })} onOpen={setOpen}
        empty={{ title: ct('audit.empty.title'), cta: { label: ct('audit.empty.cta'), onClick: () => { setActor(''); setAction(''); setSubject(''); setCategory(''); navigate('/audit', true); } } }} />
      {open && <Drawer title={ct('audit.entry')} onClose={() => setOpen(null)}><pre className="json" tabIndex={0}>{JSON.stringify(open, null, 2)}</pre></Drawer>}
    </>
  );
}
