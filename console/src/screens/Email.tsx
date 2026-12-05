// Email security (item 67): verdict counts, the people and sender domains flagged mail points at, and each verdict with
// its signals in plain words. Only verdicts and hashes are stored; the screen says so and shows nothing it was not given.
import { useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { get, pageOf } from '../api.ts';
import { useAsync } from '../hooks.ts';
import { navigate, useParam } from '../router.ts';
import type { MailSummary, MailVerdict } from '../types.ts';
import { PageHeader, Pill, StateView, Time, failureState, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const tone = (v: string) => (v === 'phishing' ? 'bad' : v === 'suspicious' ? 'warn' : 'good') as 'bad' | 'warn' | 'good';
const cols: Col<MailVerdict>[] = [
  { id: 'ts', header: ct('ep.when'), cell: (m) => <Time ts={m.ts} />, sort: (m) => m.ts, exp: (m) => new Date(m.ts).toISOString() },
  { id: 'verdict', header: ct('ep.mail.col.verdict'), cell: (m) => <Pill tone={tone(m.verdict)}>{ct(`ep.mail.v.${m.verdict}` as ConsoleKey)}</Pill>, sort: (m) => m.verdict, exp: (m) => m.verdict },
  { id: 'domain', header: ct('ep.mail.col.domain'), cell: (m) => <span className="mono">{m.sender_domain}</span>, sort: (m) => m.sender_domain, exp: (m) => m.sender_domain },
  { id: 'signals', header: ct('ep.mail.col.signals'), cell: (m) => <span title={m.signals.join('; ')}>{m.signals.join('; ') || ct('common.none')}</span>, search: (m) => m.signals.join(' '), exp: (m) => m.signals.join('; ') },
  { id: 'action', header: ct('ep.mail.col.action'), cell: (m) => ct(`ep.mail.a.${m.action}` as ConsoleKey), sort: (m) => m.action, exp: (m) => m.action },
  { id: 'target', header: ct('ep.mail.col.target'), cell: (m) => m.target_user ?? '', sort: (m) => m.target_user, exp: (m) => m.target_user },
  { id: 'host', header: ct('ep.host'), cell: (m) => <button className="link-btn" onClick={() => navigate(`/devices/${encodeURIComponent(m.device_id)}`)}>{m.hostname ?? m.device_id}</button>, sort: (m) => m.hostname, exp: (m) => m.hostname },
];

export function Email() {
  const s = useAsync(() => get<MailSummary>('/v2/mail/summary'), []);
  const [verdict, setVerdict] = useParam('verdict');
  return (
    <>
      <PageHeader title={ct('ep.mail.title')} />
      <p className="muted">{ct('ep.mail.sub')}</p>
      {s.loading && !s.data ? <Skeleton rows={2} /> : !s.data ? <StateView state={failureState(s.error, s.reload, 'analyst')}>{null}</StateView> : (
        <div className="sev-tiles">
          {(['clean', 'suspicious', 'phishing'] as const).map((v) => <div key={v} className="sev-tile"><span className="num big">{s.data!.counts[v]}</span><Pill tone={tone(v)}>{ct(`ep.mail.v.${v}` as ConsoleKey)}</Pill></div>)}
        </div>
      )}
      {s.data && (
        <div className="two-col">
          <Card title={ct('ep.mail.targets')}>
            {s.data.top_targets.length ? <ol className="actions">{s.data.top_targets.map((t) => <li key={t.user}>{t.user} <span className="muted">{ct('ep.mail.count', { n: t.count })}</span></li>)}</ol> : <p className="muted">{ct('ep.mail.none')}</p>}
          </Card>
          <Card title={ct('ep.mail.domains')}>
            {s.data.top_domains.length ? <ol className="actions">{s.data.top_domains.map((t) => <li key={t.domain}><span className="mono">{t.domain}</span> <span className="muted">{ct('ep.mail.count', { n: t.count })}</span></li>)}</ol> : <p className="muted">{ct('ep.mail.none')}</p>}
          </Card>
        </div>
      )}
      <DataList<MailVerdict> name="mail-verdicts" label={ct('ep.mail.title')} columns={cols} getKey={(m) => `${m.device_id}:${m.message_id_hash}`} role="analyst" deps={[verdict]} load={pageOf<MailVerdict>('/v2/mail/verdicts', { verdict })}
        empty={{ title: ct('ep.mail.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }}
        toolbar={<label className="facet"><span className="facet-l">{ct('ep.mail.f.verdict')}</span><select className="input" value={verdict} onChange={(e) => setVerdict(e.target.value)}><option value="">{ct('list.filter_all')}</option>{(['phishing', 'suspicious', 'clean'] as const).map((v) => <option key={v} value={v}>{ct(`ep.mail.v.${v}` as ConsoleKey)}</option>)}</select></label>} />
      <p className="muted">{ct('ep.mail.empty_hint')}</p>
    </>
  );
}
