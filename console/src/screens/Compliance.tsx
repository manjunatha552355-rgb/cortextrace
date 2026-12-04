// Consent, escalations, backups and legal holds. These routes answer 503 on a server that does not include the
// feature: the list then says "not available on this server yet" (DataList maps 503 to that state). Nothing is faked.
import { ct } from '../strings.ts';
import { pageOf } from '../api.ts';
import { navigate } from '../router.ts';
import type { BackupRun, ConsentView, Escalation, LegalHold } from '../types.ts';
import { PageHeader, Pill, Time } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const iso = (ts: number | null) => (ts ? new Date(ts).toISOString() : null);

export function Consent() {
  const cols: Col<ConsentView>[] = [
    { id: 'user', header: ct('consent.col.user'), primary: true, cell: (c) => c.user_id, sort: (c) => c.user_id },
    { id: 'device', header: ct('consent.col.device'), cell: (c) => <span className="mono">{c.device_id}</span>, sort: (c) => c.device_id },
    { id: 'notice', header: ct('consent.col.notice'), cell: (c) => c.notice_version, sort: (c) => c.notice_version },
    { id: 'status', header: ct('consent.col.status'), cell: (c) => <Pill tone={c.status === 'given' ? 'good' : 'warn'}>{c.status}</Pill>, sort: (c) => c.status, exp: (c) => c.status },
    { id: 'given', header: ct('consent.col.given'), cell: (c) => <Time ts={c.given_at} />, sort: (c) => c.given_at, exp: (c) => iso(c.given_at) },
  ];
  return (
    <>
      <PageHeader title={ct('consent.title')} />
      <DataList<ConsentView> name="consent" label={ct('consent.title')} columns={cols} getKey={(c) => c.consent_id} role="auditor" deps={[]} unavailable="unavail.consent" load={pageOf<ConsentView>('/v2/consents')}
        empty={{ title: ct('consent.empty.title'), cta: { label: ct('consent.empty.cta'), onClick: () => navigate('/devices') } }} />
    </>
  );
}

export function Escalations() {
  const cols: Col<Escalation>[] = [
    { id: 'trigger', header: ct('esc.col.trigger'), primary: true, cell: (e) => e.trigger.replace(/_/g, ' '), sort: (e) => e.trigger },
    { id: 'status', header: ct('esc.col.status'), cell: (e) => <Pill tone={e.status === 'open' ? 'warn' : 'neutral'}>{e.status}</Pill>, sort: (e) => e.status, exp: (e) => e.status },
    { id: 'device', header: ct('esc.col.device'), cell: (e) => <span className="mono">{e.device_id ?? ''}</span>, sort: (e) => e.device_id },
    { id: 'due', header: ct('esc.col.due'), cell: (e) => <Time ts={e.sla_due_at} />, sort: (e) => e.sla_due_at, exp: (e) => iso(e.sla_due_at) },
  ];
  return (
    <>
      <PageHeader title={ct('esc.title')} />
      <DataList<Escalation> name="escalations" label={ct('esc.title')} columns={cols} getKey={(e) => e.escalation_id} role="responder" deps={[]} unavailable="unavail.escalations" load={pageOf<Escalation>('/v2/escalations')}
        empty={{ title: ct('esc.empty.title'), cta: { label: ct('esc.empty.cta'), onClick: () => navigate('/devices') } }} />
    </>
  );
}

export function Backups() {
  const cols: Col<BackupRun>[] = [
    { id: 'type', header: ct('backups.col.type'), primary: true, cell: (b) => b.type, sort: (b) => b.type },
    { id: 'started', header: ct('backups.col.started'), cell: (b) => <Time ts={b.started_at} />, sort: (b) => b.started_at, exp: (b) => iso(b.started_at) },
    { id: 'size', header: ct('backups.col.size'), cell: (b) => <span className="num">{b.size}</span>, sort: (b) => b.size },
    { id: 'status', header: ct('backups.col.status'), cell: (b) => <Pill tone={b.status === 'ok' ? 'good' : b.status === 'failed' ? 'bad' : 'neutral'}>{b.status}</Pill>, sort: (b) => b.status, exp: (b) => b.status },
    { id: 'verified', header: ct('backups.col.verified'), cell: (b) => (b.verified ? ct('common.yes') : ct('common.no')), sort: (b) => (b.verified ? 1 : 0), exp: (b) => b.verified },
  ];
  const holdCols: Col<LegalHold>[] = [
    { id: 'id', header: ct('holds.col.id'), primary: true, cell: (h) => <span className="mono">{h.hold_id}</span>, sort: (h) => h.hold_id },
    { id: 'reason', header: ct('holds.col.reason'), cell: (h) => <span className="ellipsis">{h.reason}</span>, exp: (h) => h.reason },
    { id: 'by', header: ct('holds.col.by'), cell: (h) => h.created_by, sort: (h) => h.created_by },
    { id: 'released', header: ct('holds.col.released'), cell: (h) => <Time ts={h.released_at} />, sort: (h) => h.released_at, exp: (h) => iso(h.released_at) },
  ];
  return (
    <>
      <PageHeader title={ct('backups.title')} />
      <DataList<BackupRun> name="backups" label={ct('backups.title')} columns={cols} getKey={(b) => b.backup_id} role="auditor" deps={[]} unavailable="unavail.backups" load={pageOf<BackupRun>('/v2/backups')}
        empty={{ title: ct('backups.empty.title'), cta: { label: ct('backups.empty.cta'), onClick: () => navigate('/audit') } }} />
      <h2 className="section-title">{ct('holds.title')}</h2>
      <DataList<LegalHold> name="legal-holds" label={ct('holds.title')} columns={holdCols} getKey={(h) => h.hold_id} role="auditor" deps={[]} unavailable="unavail.holds" load={pageOf<LegalHold>('/v2/legal-holds')}
        empty={{ title: ct('holds.empty.title'), cta: { label: ct('holds.empty.cta'), onClick: () => navigate('/audit') } }} />
    </>
  );
}
