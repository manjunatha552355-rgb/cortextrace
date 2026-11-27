// Health check card (item 60): one row per check with a state (icon and text, never colour alone) and a Fix button or
// exact instructions, plus the safe self-test (synthetic events only).
import { useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery } from '../lib.ts';
import { ipcMessage } from '../ui.tsx';
import { Card, Skeleton, healthItems, healthProgress, HEALTH_ICON, t, type HealthState } from '../ui.tsx';

const STATE_TEXT: Record<HealthState, string> = { ok: t('health.ok'), warn: t('health.warn'), fail: t('health.fail'), info: t('health.info') };

export function HealthCheck({ nav }: { nav: PageProps['nav'] }) {
  const sys = useQuery<any>('system', null, { interval: 5000 });
  const integ = useQuery<any[]>('integrations', null, { interval: 30_000 });
  const egress = useQuery<any>('egress.status', null, { interval: 10_000 });
  const cfg = useQuery<any>('config.get', null, { interval: 30_000 });
  const [test, setTest] = useState<{ state: 'idle' | 'running' | 'done' | 'error'; text?: string }>({ state: 'idle' });
  const [open, setOpen] = useState<string | null>(null);
  if (!sys.data || !cfg.data) return <Card title={t('health.title')}><Skeleton rows={5} /></Card>;
  const items = healthItems({
    paused: !!sys.data.paused, database: sys.data.database, disk_free_mb: sys.data.disk_free_mb ?? null, collectors: sys.data.collectors, collectors_enabled: sys.data.collectors.length > 0,
    integrations: integ.data ?? [], egress: egress.data ? { mode: egress.data.mode, listening: !!egress.data.listening } : null, gate_mode: cfg.data.config.gate.mode, fleet: null, config_error: sys.data.config_error,
  });
  const p = healthProgress(items);
  const runTest = async () => {
    setTest({ state: 'running' });
    try { const r = await invoke<{ session_id: string; approval: boolean }>('selftest.run'); setTest({ state: 'done', text: `${t('onboarding.selftest_done')}${r.approval ? ' Answer the demo approval when it appears.' : ' The gate only observes, so no demo approval is held.'}` }); }
    catch (e) { setTest({ state: 'error', text: ipcMessage(e) }); }
  };
  return (
    <Card title={t('health.title')} sub={`${p.done} of ${p.total} checks fine`} right={<button className="btn sm" disabled={test.state === 'running'} onClick={() => void runTest()}>{t('onboarding.selftest')}</button>}>
      <progress className="sr-only" max={p.total} value={p.done} aria-label="Health checks passing" />
      {test.state === 'done' && <div className="banner" role="status">{test.text}</div>}
      {test.state === 'error' && <div className="banner warn" role="alert">{test.text}</div>}
      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {items.map((it) => (
          <li key={it.id} className="health-row">
            <span className={`health-ic health-${it.state}`} aria-hidden="true">{HEALTH_ICON[it.state]}</span>
            <strong>{it.label}</strong>
            <span><span className={`health-${it.state}`} style={{ fontWeight: 600 }}>{STATE_TEXT[it.state]}</span> · <span className="dim">{it.detail}</span>
              {open === it.id && it.fix && 'instructions' in it.fix && <code className="mono" style={{ display: 'block', marginTop: 4 }}>{it.fix.instructions}</code>}</span>
            {(() => { const f = it.fix; return f && ('target' in f
              ? <button className="btn sm" onClick={() => nav(f.target, f.params)}>{f.label}</button>
              : <button className="btn sm" aria-expanded={open === it.id} onClick={() => setOpen(open === it.id ? null : it.id)}>{f.label}</button>); })()}
          </li>
        ))}
      </ul>
    </Card>
  );
}
