// Enrolment tokens: list, and create one (the token and the install commands are shown once; the server stores only a hash).
import { useState } from 'react';
import { ct } from '../strings.ts';
import { pageOf, post } from '../api.ts';
import type { EnrolmentToken } from '../types.ts';
import { CopyButton, FailureNotice, Field, Modal, PageHeader, Time } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const cols: Col<EnrolmentToken>[] = [
  { id: 'id', header: ct('enrol.col.id'), primary: true, cell: (t) => <span className="mono">{t.token_id}</span>, sort: (t) => t.token_id },
  { id: 'mode', header: ct('enrol.col.mode'), cell: (t) => t.mode, sort: (t) => t.mode },
  { id: 'used', header: ct('enrol.col.used'), cell: (t) => <span className="num">{t.used} / {t.max_uses}</span>, sort: (t) => t.used, exp: (t) => `${t.used}/${t.max_uses}` },
  { id: 'expires', header: ct('enrol.col.expires'), cell: (t) => <Time ts={t.expires_at} />, sort: (t) => t.expires_at, exp: (t) => new Date(t.expires_at).toISOString() },
  { id: 'by', header: ct('enrol.col.by'), cell: (t) => t.created_by, sort: (t) => t.created_by },
  { id: 'tags', header: ct('enrol.col.tags'), cell: (t) => t.tags.join(', '), exp: (t) => t.tags.join(' ') },
];

function NewToken({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [mode, setMode] = useState<'managed' | 'work_profile' | 'headless'>('managed');
  const [uses, setUses] = useState('10');
  const [hours, setHours] = useState('24');
  const [tags, setTags] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [made, setMade] = useState<EnrolmentToken | null>(null);
  const valid = Number(uses) >= 1 && Number(hours) >= 1;
  const create = async () => {
    setBusy(true); setError(null);
    try {
      setMade(await post<EnrolmentToken>('/v2/enrolment-tokens', {
        mode, max_uses: Math.floor(Number(uses)), expires_at: Date.now() + Math.floor(Number(hours)) * 3_600_000,
        tags: tags.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean), ...(note.trim() ? { note: note.trim() } : {}),
      }));
      onCreated();
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  if (made) {
    return (
      <Modal title={ct('enrol.created')} wide onClose={onClose} footer={<button className="btn primary" onClick={onClose}>{ct('common.close')}</button>}>
        <p className="muted">{ct('common.shown_once')}</p>
        <h3 className="section-title">{ct('enrol.token')}</h3>
        <p><code className="token mono" data-testid="enrol-token">{made.token}</code> <CopyButton value={made.token ?? ''} /></p>
        {made.install_commands && <h3 className="section-title">{ct('enrol.install')}</h3>}
        {Object.entries(made.install_commands ?? {}).map(([os, cmd]) => (
          <div key={os}><strong>{os}</strong> <CopyButton value={cmd} /><pre className="json" tabIndex={0}>{cmd}</pre></div>
        ))}
      </Modal>
    );
  }
  return (
    <Modal title={ct('enrol.new')} onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{ct('common.cancel')}</button><button className="btn primary" disabled={busy || !valid} onClick={() => void create()}>{busy ? ct('common.working') : ct('common.create')}</button></>}>
      <Field label={ct('enrol.f.mode')}>{(id) => <select id={id} className="input" value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}><option value="managed">managed</option><option value="work_profile">work_profile</option><option value="headless">headless</option></select>}</Field>
      <Field label={ct('enrol.f.uses')}>{(id) => <input id={id} className="input" type="number" min={1} max={100000} value={uses} onChange={(e) => setUses(e.target.value)} />}</Field>
      <Field label={ct('enrol.f.hours')}>{(id) => <input id={id} className="input" type="number" min={1} max={8760} value={hours} onChange={(e) => setHours(e.target.value)} />}</Field>
      <Field label={ct('enrol.f.tags')}>{(id) => <input id={id} className="input" value={tags} onChange={(e) => setTags(e.target.value)} />}</Field>
      <Field label={ct('enrol.f.note')}>{(id) => <input id={id} className="input" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />}</Field>
      <FailureNotice error={error} />
    </Modal>
  );
}

export function Enrolment() {
  const [open, setOpen] = useState(false);
  const [n, setN] = useState(0);
  return (
    <>
      <PageHeader title={ct('enrol.title')}><button className="btn primary" onClick={() => setOpen(true)}>{ct('enrol.new')}</button></PageHeader>
      <DataList<EnrolmentToken> name="enrolment-tokens" label={ct('enrol.title')} columns={cols} getKey={(t) => t.token_id} role="admin" deps={[n]} load={pageOf<EnrolmentToken>('/v2/enrolment-tokens')}
        empty={{ title: ct('enrol.empty.title'), cta: { label: ct('enrol.empty.cta'), onClick: () => setOpen(true) } }} />
      {open && <NewToken onClose={() => setOpen(false)} onCreated={() => setN((x) => x + 1)} />}
    </>
  );
}
