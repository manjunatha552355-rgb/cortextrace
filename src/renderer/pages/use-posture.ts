// Local posture (items 27 and 52 in personal mode): the same score the home page shows, from IPC data. Shared by Home and Reports.
import { useMemo, useState } from 'react';
import { useQuery } from '../lib.ts';
import { scorePosture, localPostureFactors, type LocalPostureInput, type Posture } from '../ui.tsx';

interface Sources { alerts: any[]; suppressed: any[] | null; pending: any[]; agents: any[]; sys: any; cfg: any; integ: any[] | null }

export function localPostureInput(d: Sources): LocalPostureInput {
  const open = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const a of d.alerts) if (a.severity in open) open[a.severity as keyof typeof open]++;
  const hooked = new Set((d.integ ?? []).filter((i) => i.kind === 'hooks' && i.installed).map((i) => i.adapter_id));
  const hookable = new Set((d.integ ?? []).filter((i) => i.kind === 'hooks').map((i) => i.adapter_id));
  const running = d.agents.filter((a) => a.running);
  return {
    open_alerts: open, suppressed_alerts: d.suppressed?.length ?? 0,
    agents_without_hooks: running.filter((a) => hookable.has(a.agent_type) && !hooked.has(a.agent_type)).length,
    gate_mode: d.cfg.config.gate.mode, egress_mode: d.cfg.config.egress.mode,
    untrusted_agents_active: running.filter((a) => a.trust === 'untrusted').length, pending_approvals: d.pending.length,
    monitoring_paused: !!d.cfg.config.monitoring.paused, collectors_degraded: d.sys.collectors.filter((c: any) => c.state === 'degraded').length,
  };
}

export function useLocalPosture(): { posture: Posture | null; error: string | null; refetch: () => void } {
  // the query arguments are the cache key: a clock read on every render would refetch on every render
  const [t0] = useState(Date.now());
  const alerts = useQuery<any[]>('alerts', { status: 'open', from: t0 - 90 * 86400_000 }, { interval: 10_000 });
  const suppressed = useQuery<any[]>('alerts', { status: 'suppressed', from: t0 - 30 * 86400_000 }, { interval: 60_000 });
  const pending = useQuery<any[]>('gate.pending', null, { interval: 5000 });
  const agents = useQuery<any[]>('agents', null, { interval: 30_000 });
  const sys = useQuery<any>('system', null, { interval: 15_000 });
  const integ = useQuery<any[]>('integrations', null, { interval: 60_000 });
  const cfg = useQuery<any>('config.get', null, { interval: 30_000 });
  const posture = useMemo(() => (alerts.data && pending.data && agents.data && sys.data && cfg.data
    ? scorePosture(localPostureFactors(localPostureInput({ alerts: alerts.data, suppressed: suppressed.data, pending: pending.data, agents: agents.data, sys: sys.data, cfg: cfg.data, integ: integ.data })))
    : null), [alerts.data, suppressed.data, pending.data, agents.data, sys.data, cfg.data, integ.data]);
  const err = [alerts, pending, agents, sys, cfg].find((q) => q.error);
  return { posture, error: err?.error ?? null, refetch: () => { void err?.refetch(); } };
}
