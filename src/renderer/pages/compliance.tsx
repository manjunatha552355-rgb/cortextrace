// Compliance screen (item 29): a card per framework, a control table with drill-down to evidence, the Generate pack
// dialog and the list of generated packs. Informational mapping, not legal advice: the disclaimer is always visible.
import { Fragment, useEffect, useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime } from '../lib.ts';
import { Card, Empty, mutate, ipcMessage } from '../ui.tsx';
import { t } from '../ui/strings.ts';

type Status = 'met' | 'partial' | 'gap';
const ICON: Record<Status, string> = { met: '✓', partial: '◐', gap: '✕' };
const DAY = 86400_000;

export function StatusChip({ s }: { s: Status }) {
  return <span className={`badge cstat-${s}`}><span aria-hidden="true">{ICON[s]}</span> {t(`compliance.${s}`)}</span>;
}
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);

function ErrorBox({ message, retry }: { message: string; retry: () => void }) {
  const denied = /admin_required|only an admin|role/i.test(message);
  return (
    <div className="banner warn" role="alert" style={{ margin: 0 }}>
      <strong>{denied ? t('state.denied.title') : t('state.error.title')}.</strong> {message}
      {!denied && <button className="btn sm" style={{ marginLeft: 8 }} onClick={retry}>{t('state.error.retry')}</button>}
    </div>
  );
}

function FrameworkCard({ f, selected, onSelect }: { f: any; selected: boolean; onSelect: () => void }) {
  const s = f.last_snapshot;
  const total = s ? s.met + s.partial + s.gap : 0;
  return (
    <button className="card fw-card" aria-pressed={selected} onClick={onSelect} data-testid={`fw-${f.framework}`}>
      <div><strong>{f.name}</strong>{f.source === 'community' && <span className="badge" style={{ marginLeft: 6 }}>community</span>}</div>
      <div className="dim" style={{ fontSize: 12 }}>{f.source_version}</div>
      {s ? (
        <>
          <div className="num" style={{ fontSize: 22, fontWeight: 620 }}>{t('compliance.percent_met', { pct: s.percent_met })}</div>
          <div className="pct-bar" role="img" aria-label={`${s.met} met, ${s.partial} partial, ${s.gap} gap`}>
            <span className="m" style={{ width: `${(s.met / total) * 100}%` }} /><span className="p" style={{ width: `${(s.partial / total) * 100}%` }} /><span className="g" style={{ width: `${(s.gap / total) * 100}%` }} />
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}><StatusChip s="met" /> {s.met} <StatusChip s="partial" /> {s.partial} <StatusChip s="gap" /> {s.gap}</div>
        </>
      ) : <div className="dim">{f.controls} controls · not evaluated yet</div>}
    </button>
  );
}

function ControlTable({ status }: { status: any }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <table className="table" aria-label={t('compliance.controls')}>
      <thead><tr><th>Control</th><th>Status</th><th>Why</th></tr></thead>
      <tbody>
        {status.controls.map((c: any) => {
          const weak = c.checks.filter((k: any) => k.status !== 'met');
          const range = c.checks.find((k: any) => k.gap_from && k.gap_to);
          return (
            <Fragment key={c.id}>
              <tr onClick={() => setOpen(open === c.id ? null : c.id)} style={{ cursor: 'pointer' }}>
                <td><button className="btn ghost sm" aria-expanded={open === c.id} aria-controls={`ctl-${c.id}`}>{open === c.id ? '▾' : '▸'}</button> <strong className="mono">{c.id}</strong> {c.title}</td>
                <td><StatusChip s={c.status} /></td>
                <td className="dim">{(weak[0]?.detail ?? c.checks[0]?.detail ?? '')}{range ? ` (${t('compliance.gap_range', { from: day(range.gap_from), to: day(range.gap_to) })})` : ''}</td>
              </tr>
              {open === c.id && (
                <tr id={`ctl-${c.id}`}><td colSpan={3} style={{ background: 'var(--surface-2, transparent)' }}>
                  <div className="dim" style={{ marginBottom: 6 }}>{c.description}</div>
                  {c.checks.map((k: any) => (
                    <div key={k.evidence} style={{ marginBottom: 8 }}>
                      <StatusChip s={k.status} /> <span className="mono">{k.evidence}</span> {k.detail}
                      <div className="kv-list">{Object.entries(k.metrics).map(([m, v]) => <Fragment key={m}><span className="dim">{m}</span><span className="mono">{String(v)}</span></Fragment>)}</div>
                    </div>
                  ))}
                </td></tr>
              )}
            </Fragment>
          );
        })}
      </tbody>
    </table>
  );
}

function GenerateDialog({ frameworks, initial, onClose, onStarted }: { frameworks: any[]; initial: string; onClose: () => void; onStarted: () => void }) {
  const [fw, setFw] = useState(initial);
  const [days, setDays] = useState(30);
  const [mode, setMode] = useState<'summary' | 'full'>('summary');
  const [identify, setIdentify] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr(null);
    try {
      const to = Date.now();
      const r = await mutate('compliance.generate', { framework: fw, from: to - days * DAY, to, mode, identify_users: identify || undefined });
      if (r) { onStarted(); onClose(); }
    } catch (e) { setErr(ipcMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Card title={t('compliance.generate')} right={<button className="btn sm ghost" onClick={onClose}>{t('confirm.cancel')}</button>}>
      <div className="grid" style={{ gap: 10 }}>
        <label>Framework <select className="input" value={fw} onChange={(e) => setFw(e.target.value)}>{frameworks.map((f) => <option key={f.framework} value={f.framework}>{f.name}</option>)}</select></label>
        <label>Period <select className="input" value={days} onChange={(e) => setDays(Number(e.target.value))}>{[30, 90, 180, 365].map((d) => <option key={d} value={d}>Last {d} days</option>)}</select></label>
        <fieldset style={{ border: 0, padding: 0 }}>
          <legend className="dim">Content</legend>
          <label><input type="radio" name="mode" checked={mode === 'summary'} onChange={() => setMode('summary')} /> {t('compliance.generate.mode.summary')}</label><br />
          <label><input type="radio" name="mode" checked={mode === 'full'} onChange={() => setMode('full')} /> {t('compliance.generate.mode.full')}</label>
        </fieldset>
        <label><input type="checkbox" checked={identify} onChange={(e) => setIdentify(e.target.checked)} /> {t('compliance.generate.identify')}</label>
        <div className="dim">{t('compliance.generate.note')}</div>
        {err && <div className="banner warn" role="alert" style={{ margin: 0 }}>{err}</div>}
        <div><button className="btn primary" disabled={busy} onClick={() => void go()}>{t('compliance.generate.start')}</button></div>
      </div>
    </Card>
  );
}

export function CompliancePage(_: PageProps) {
  const { data, error, loading, refetch } = useQuery<any>('compliance.frameworks', null, { interval: 30_000 });
  const [sel, setSel] = useState<string | null>(null);
  const [dialog, setDialog] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const enabled = useMemo(() => (data?.items ?? []).filter((f: any) => f.enabled), [data]);
  useEffect(() => { if (!sel && enabled[0]) setSel(enabled[0].framework); }, [enabled, sel]);
  const { data: status, error: sErr, refetch: refetchStatus } = useQuery<any>('compliance.status', { framework: sel ?? 'iso27001' }, { enabled: !!sel, interval: 60_000 });
  const { data: packs, refetch: refetchPacks } = useQuery<any[]>('compliance.packs', {}, { interval: 3000 });
  useEffect(() => { if (data) void refetch(); /* snapshot changes after status loads */ }, [status?.generated_at]); // eslint-disable-line react-hooks/exhaustive-deps

  if (error) return <ErrorBox message={error} retry={() => void refetch()} />;
  if (loading && !data) return <div className="muted" aria-busy="true">{t('state.loading')}</div>;
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="banner" role="note" style={{ margin: 0 }}>{t('compliance.disclaimer')}</div>
      {msg && <div className="banner" role="status" style={{ margin: 0 }}>{msg}</div>}
      <div className="toolbar" style={{ marginBottom: 0 }}>
        <h2 style={{ margin: 0, fontSize: 15 }}>{t('compliance.title')}</h2>
        <div className="grow" />
        <button className="btn primary" disabled={!enabled.length} onClick={() => setDialog(true)}>{t('compliance.generate')}</button>
      </div>
      {!enabled.length ? <Empty title={t('compliance.empty.title')}>{t('compliance.empty.cta')}: add a framework id (iso27001, soc2, eu_ai_act, nist_ai_rmf, dpdp) to <span className="mono">compliance.frameworks</span> in Settings.</Empty> : (
        <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))' }}>
          {enabled.map((f: any) => <FrameworkCard key={f.framework} f={f} selected={sel === f.framework} onSelect={() => setSel(f.framework)} />)}
        </div>
      )}
      {dialog && <GenerateDialog frameworks={enabled} initial={sel ?? enabled[0]?.framework} onClose={() => setDialog(false)} onStarted={() => { setMsg('Pack generation started. You will be notified when it is ready.'); void refetchPacks(); }} />}
      {sel && (
        <Card title={status?.name ?? sel} sub={status ? <>source: {status.source_version} · last 30 days · evaluated {fmtAgo(status.generated_at)}</> : undefined} flush
          right={<button className="btn sm" onClick={() => void refetchStatus()}>Refresh</button>}>
          {sErr ? <ErrorBox message={sErr} retry={() => void refetchStatus()} /> : !status ? <div className="muted" aria-busy="true" style={{ padding: 12 }}>{t('state.loading')}</div> : <ControlTable status={status} />}
        </Card>
      )}
      <Card title={t('compliance.gaps')} sub="from the latest daily snapshot">
        {!data?.tasks?.length ? <div className="dim">{t('compliance.gaps.none')}</div> : (
          <ul style={{ margin: 0, paddingLeft: 18 }}>{data.tasks.map((k: any) => <li key={`${k.framework}${k.control_id}`}><strong className="mono">{k.control_id}</strong> ({k.framework}) {k.title}: <span className="dim">{k.detail} Since {k.since}.</span></li>)}</ul>
        )}
      </Card>
      <Card title={t('compliance.packs')} sub={data?.signing_key ? <>signing key <span className="mono" title={data.signing_key.fingerprint}>{data.signing_key.key_id}</span></> : undefined} flush>
        {!packs?.length ? <Empty title={t('compliance.packs')}>{t('compliance.packs.none')}</Empty> : (
          <table className="table">
            <thead><tr><th>Framework</th><th>Period</th><th>Content</th><th>Status</th><th>Created</th><th /></tr></thead>
            <tbody>{packs.map((p: any) => (
              <tr key={p.pack_id}>
                <td>{p.framework}</td><td className="dim">{day(p.period_from)} to {day(p.period_to)}</td>
                <td>{p.mode === 'full' ? 'with records' : 'summary'}{p.pseudonymised ? '' : ' · real names'}</td>
                <td>{p.status === 'generating' ? t('compliance.pack.generating') : p.status === 'failed' ? <span className="badge cstat-gap">✕ failed: {p.error}</span> : <span className="badge cstat-met">✓ ready · {p.files.length} files · {(p.bytes / 1024).toFixed(0)} KB</span>}</td>
                <td className="dim" title={fmtDateTime(p.generated_at)}>{fmtAgo(p.generated_at)}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  {p.status === 'ready' && <button className="btn sm" onClick={() => void invoke<string | null>('compliance.pack_export', { pack_id: p.pack_id }).then((f) => f && setMsg(`Saved ${f}`)).catch((e) => setMsg(ipcMessage(e)))}>{t('compliance.pack.export')}</button>}
                  <button className="btn sm danger" onClick={() => void mutate('compliance.pack_remove', { pack_id: p.pack_id }).then(() => refetchPacks()).catch((e) => setMsg(ipcMessage(e)))}>{t('compliance.pack.remove')}</button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

