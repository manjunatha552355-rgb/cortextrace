import { useMemo, useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo, fmtDateTime, DIM_LABEL, SEVERITIES, sevRank, agentName } from '../lib.ts';
import { openRow, Card, Stat, SevBadge, AgentChip, Empty, SearchInput, Segmented, Switch, Drawer, mutate, t, queryGate } from '../ui.tsx';
import { BarList } from '../charts.tsx';
import { DetectionDrawer } from './agents.tsx';
import { InjectionActions } from './supply.tsx';
import type { Detection, Severity } from '../../core/schema.ts';

export function ThreatsPage({ nav, from, route }: PageProps) {
  const [view, setView] = useState<'alerts' | 'detections'>('alerts');
  const [status, setStatus] = useState<'open' | 'acknowledged' | 'suppressed' | 'all'>('open');
  const [minSev, setMinSev] = useState<Severity>('LOW');
  const [search, setSearch] = useState(route.params.rule ?? '');
  const [classFilter, setClassFilter] = useState('all');
  const [openDet, setOpenDet] = useState<Detection | null>(null);
  const alertsQ = useQuery<any[]>('alerts', { from, status: status === 'all' ? undefined : status }, { interval: 5000 });
  const detsQ = useQuery<Detection[]>('detections', { from, min_severity: minSev, limit: 2000 }, { interval: 5000 });
  const dets = detsQ.data ?? [];

  const incidents = useMemo(() => {
    const q = search.toLowerCase();
    const m = new Map<string, any[]>();
    for (const a of alertsQ.data ?? []) {
      if (sevRank(a.severity) < sevRank(minSev)) continue;
      if (q && !a.title.toLowerCase().includes(q) && !a.rule_id.includes(q) && !agentName(a.agent_type).toLowerCase().includes(q)) continue;
      const arr = m.get(a.incident_id);
      if (arr) arr.push(a); else m.set(a.incident_id, [a]);
    }
    return [...m.entries()].map(([id, alerts]) => ({ id, alerts, top: alerts.reduce((x, y) => (sevRank(y.severity) > sevRank(x.severity) ? y : x)), last: Math.max(...alerts.map((a) => a.last_ts)) }))
      .sort((a, b) => sevRank(b.top.severity) - sevRank(a.top.severity) || b.last - a.last);
  }, [alertsQ.data, minSev, search]);

  const filteredDets = useMemo(() => {
    const q = search.toLowerCase();
    return dets.filter((d) => (classFilter === 'all' || d.classification === classFilter) && (!q || d.rule_name.toLowerCase().includes(q) || d.rule_id.includes(q) || d.evidence.join(' ').toLowerCase().includes(q)));
  }, [dets, classFilter, search]);

  const setAlert = async (id: string, s: string) => { await mutate('alert.status', { alert_id: id, status: s }); await alertsQ.refetch(); };
  const openAlert = async (a: any) => {
    const d = dets.find((x) => x.detection_id === a.detection_id) ?? (await invoke<Detection[]>('detections', { session_id: a.session_id, limit: 2000 })).find((x) => x.detection_id === a.detection_id);
    if (d) setOpenDet(d);
  };
  const sevCount = (s: Severity) => dets.filter((d) => d.severity === s).length;
  const dimCounts = Object.entries(dets.reduce<Record<string, number>>((acc, d) => { if (d.severity !== 'INFO') acc[d.dimension] = (acc[d.dimension] ?? 0) + 1; return acc; }, {})).map(([key, n]) => ({ key, n })).sort((a, b) => b.n - a.n);

  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="stats">
        <Stat label={t('pg.threats.open_incidents')} value={incidents.length} />
        <Stat label={t('pg.threats.critical')} value={sevCount('CRITICAL')} tone="CRITICAL" />
        <Stat label={t('pg.threats.high')} value={sevCount('HIGH')} tone="HIGH" />
        <Stat label={t('pg.threats.medium')} value={sevCount('MEDIUM')} tone="MEDIUM" />
        <Stat label={t('pg.threats.low')} value={sevCount('LOW')} tone="LOW" />
        <Stat label={t('pg.threats.policy_violations')} value={dets.filter((d) => d.classification === 'policy_violation').length} />
      </div>
      <div className="grid cols-4" style={{ alignItems: 'start' }}>
        <div className="span-3">
          <div className="toolbar">
            <Segmented label={t('pg.threats.view')} value={view} onChange={setView} options={[{ id: 'alerts', label: t('pg.threats.incidents') }, { id: 'detections', label: t('pg.threats.all_detections') }]} />
            {view === 'alerts'
              ? <Segmented label={t('pg.threats.status')} value={status} onChange={setStatus} options={[{ id: 'open', label: t('pg.threats.open') }, { id: 'acknowledged', label: t('pg.threats.acknowledged') }, { id: 'suppressed', label: t('pg.threats.suppressed') }, { id: 'all', label: t('pg.threats.all') }]} />
              : <Segmented label={t('pg.threats.classification')} value={classFilter} onChange={setClassFilter} options={[{ id: 'all', label: t('pg.threats.all') }, { id: 'policy_violation', label: t('pg.threats.violations_2') }, { id: 'suspicious_indicator', label: t('pg.threats.indicators_2') }, { id: 'observation', label: t('pg.threats.observations_2') }]} />}
            <select className="input" value={minSev} onChange={(e) => setMinSev(e.target.value as Severity)} aria-label={t('pg.threats.minimum_severity')}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s === 'INFO' ? t('pg.threats.all_severities') : `${s} and above`}</option>)}
            </select>
            <SearchInput value={search} onChange={setSearch} placeholder={t('pg.threats.rule_agent_or_evidence')} />
          </div>
          {view === 'alerts' ? (
            incidents.length === 0 ? <div className="card"><Empty title={t('pg.threats.no_incidents')}>{t('pg.threats.alerts_at_or_above_the')}<p><button className="btn sm primary" onClick={() => { setStatus('all'); setMinSev('LOW'); setSearch(''); }}>{t('cta.clear_filters')}</button></p></Empty></div> : incidents.map((inc) => (
              <div className="card" key={inc.id} style={{ marginBottom: 10 }}>
                <div className="card-h">
                  <SevBadge s={inc.top.severity} />
                  <h2>{inc.top.title}{inc.alerts.length > 1 && <span className="muted"> + {inc.alerts.length - 1} related</span>}</h2>
                  <span className="sub">{fmtAgo(inc.last)}</span>
                  <div className="right">
                    <AgentChip type={inc.top.agent_type} />
                    <button className="btn sm primary" onClick={() => nav('incident', { id: inc.id })}>{t('incident.open')}</button>
                    {inc.top.session_id && <button className="btn sm" onClick={() => nav('sessions', { id: inc.top.session_id })}>{t('pg.threats.session')}</button>}
                  </div>
                </div>
                <div className="card-b" style={{ paddingTop: 8 }}>
                  <table className="table">
                    <tbody>
                      {inc.alerts.map((a) => (
                        <tr key={a.alert_id} {...openRow(() => void openAlert(a))}>
                          <td style={{ width: 90 }}><SevBadge s={a.severity} /></td>
                          <td>{a.title}{a.count > 1 && <span className="badge" style={{ marginLeft: 6 }} title={t('pg.threats.deduplicated_occurrences')}>×{a.count}</span>}</td>
                          <td className="muted" style={{ width: 150 }}>{fmtDateTime(a.last_ts)}</td>
                          <td style={{ width: 230, textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                            {a.status !== 'acknowledged' && <button className="btn sm" onClick={() => void setAlert(a.alert_id, 'acknowledged')}>{t('pg.threats.acknowledge')}</button>}{' '}
                            {a.status !== 'open' ? <button className="btn sm" onClick={() => void setAlert(a.alert_id, 'open')}>{t('pg.threats.reopen')}</button>
                              : <button className="btn sm ghost" onClick={() => void setAlert(a.alert_id, 'suppressed')}>{t('pg.threats.suppress')}</button>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          ) : (
            <div className="card" style={{ maxHeight: 'calc(100vh - 290px)', overflow: 'auto' }}>
              {filteredDets.length === 0 ? <Empty title={t('pg.threats.no_detections')}><p><button className="btn sm primary" onClick={() => { setClassFilter('all'); setMinSev('LOW'); setSearch(''); }}>{t('cta.clear_filters')}</button></p></Empty> : (
                <table className="table">
                  <thead><tr><th>{t('pg.threats.severity')}</th><th>{t('pg.threats.rule')}</th><th>{t('pg.threats.class')}</th><th>{t('pg.threats.agent')}</th><th>{t('pg.threats.evidence')}</th><th>{t('pg.threats.confidence')}</th><th>{t('pg.threats.when')}</th></tr></thead>
                  <tbody>
                    {filteredDets.map((d) => (
                      <tr key={d.detection_id} {...openRow(() => setOpenDet(d))}>
                        <td><SevBadge s={d.severity} /></td>
                        <td>{d.rule_name}</td>
                        <td className="dim">{d.classification === 'policy_violation' ? t('pg.threats.violation') : d.classification === 'observation' ? t('pg.threats.observation') : t('pg.threats.indicator')}</td>
                        <td><AgentChip type={d.agent_type} /></td>
                        <td className="mono ellipsis dim" style={{ maxWidth: 320 }} title={d.evidence[0]}>{d.evidence[0]}</td>
                        <td className="num">{Math.round(d.confidence * 100)}%</td>
                        <td className="muted">{fmtAgo(d.timestamp)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
        <div className="grid" style={{ gap: 14 }}>
          <Card title={t('pg.threats.by_risk_dimension')}><BarList items={dimCounts} render={(k) => <span style={{ fontFamily: 'system-ui' }}>{DIM_LABEL[k] ?? k}</span>} /></Card>
          <Card title={t('pg.threats.principle')}>
            <div className="dim" style={{ fontSize: 12.5 }}>
              <p style={{ marginTop: 0 }}><strong>{t('pg.threats.observations')}</strong> {t('pg.threats.are_facts_worth_knowing_a')}</p>
              <p><strong>{t('pg.threats.indicators')}</strong> {t('pg.threats.look_suspicious_and_need_a')}</p>
              <p style={{ marginBottom: 0 }}><strong>{t('pg.threats.violations')}</strong> {t('pg.threats.broke_a_policy_you_configured')}</p>
            </div>
          </Card>
        </div>
      </div>
      {openDet && <DetectionDrawer d={openDet} onClose={() => setOpenDet(null)} extra={
        <>
        {openDet.rule_id.startsWith('injection.') && <InjectionActions d={openDet} nav={nav} />}
        <div style={{ display: 'flex', gap: 6, marginTop: 14 }}>
          {openDet.session_id && <button className="btn" onClick={() => nav('sessions', { id: openDet.session_id! })}>{t('pg.threats.open_session_timeline')}</button>}
          <button className="btn" onClick={async () => {
            const cfg = (await invoke<any>('config.get')).config;
            await mutate('config.update', { patch: { alerts: { suppressions: [...cfg.alerts.suppressions, { rule_id: openDet.rule_id, agent_type: openDet.agent_type }] } } });
            setOpenDet(null);
          }}>{t('pg.threats.suppress_rule_for', { agent: agentName(openDet.agent_type) })}</button>
        </div>
        </>
      } />}
    </div>
  );
}

const EMPTY_POLICY = { // i18n-ok: sample policy data
  id: 'my-policy', name: t('pg.threats.new_policy_2'), description: '', enabled: true, mode: 'alert', severity: 'MEDIUM', dimension: 'policy',
  event_types: ['command_execution'], agent_types: [], conditions: [{ field: 'payload.command', op: 'contains', value: 'terraform apply' }],
  recommended_action: 'Confirm with the owner before applying infrastructure changes.', // i18n-ok: sample policy data
};

export function PoliciesPage(_: PageProps) {
  const cq = useQuery<any>('config.get', null);
  const rq = useQuery<any>('rules', null);
  const { data: cfg, refetch } = cq;
  const rules = rq.data;
  const [editing, setEditing] = useState<{ index: number | null; text: string; error?: string } | null>(null);
  const [ruleSearch, setRuleSearch] = useState('');
  if (!cfg || !rules) return queryGate(cq.data ? rq : cq);
  const policies: any[] = cfg.config.policies;
  const disabled: string[] = cfg.config.detection.disabled_rules;

  const save = async (next: any[]) => { await mutate('config.update', { patch: { policies: next } }); await refetch(); };
  const commit = async () => {
    if (!editing) return;
    try {
      const p = JSON.parse(editing.text);
      const next = [...policies];
      if (editing.index == null) next.push(p); else next[editing.index] = p;
      await save(next);
      setEditing(null);
    } catch (e) {
      setEditing({ ...editing, error: (e as Error).message });
    }
  };
  const toggleRule = async (id: string) => {
    const next = disabled.includes(id) ? disabled.filter((r) => r !== id) : [...disabled, id];
    await mutate('config.update', { patch: { detection: { disabled_rules: next } } });
    await refetch();
  };
  const q = ruleSearch.toLowerCase();

  return (
    <div className="grid" style={{ gap: 14 }}>
      <Card title={t('pg.threats.policies')} sub={t('pg.threats.your_rules_for_what_should')} right={<button className="btn primary sm" onClick={() => setEditing({ index: null, text: JSON.stringify(EMPTY_POLICY, null, 2) })}>{t('pg.threats.new_policy')}</button>}>
        <div className="dim" style={{ marginBottom: 10, fontSize: 12.5 }}>
          <strong>{t('pg.threats.observe')}</strong> {t('pg.threats.records_matches_without_alerting')} <strong>{t('pg.threats.alert')}</strong> {t('pg.threats.raises_a_confirmed_policy_violation')} <strong>{t('pg.threats.require_approval')}</strong> additionally asks the agent to get human approval before acting; this works where the runtime supports blocking hooks (Claude Code PreToolUse, Codex, Cursor before-hooks). Elsewhere it behaves like Alert.
        </div>
        {policies.length === 0 ? <Empty title={t('pg.threats.no_policies')}><p><button className="btn sm primary" onClick={() => setEditing({ index: null, text: JSON.stringify(EMPTY_POLICY, null, 2) })}>{t('cta.new_policy')}</button></p></Empty> : (
          <table className="table">
            <thead><tr><th>{t('pg.threats.enabled')}</th><th>{t('pg.threats.policy')}</th><th>{t('pg.threats.mode')}</th><th>{t('pg.threats.severity')}</th><th>{t('pg.threats.applies_to')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>
              {policies.map((p, i) => (
                <tr key={p.id}>
                  <td><Switch checked={p.enabled} label={`Enable ${p.name}`} onChange={(v) => void save(policies.map((x, j) => (j === i ? { ...x, enabled: v } : x)))} /></td>
                  <td><div>{p.name}</div><div className="muted" style={{ fontSize: 12 }}>{p.description}</div></td>
                  <td>
                    <select className="input" value={p.mode} aria-label={t('pg.threats.mode')} onChange={(e) => void save(policies.map((x, j) => (j === i ? { ...x, mode: e.target.value } : x)))}>
                      <option value="observe">{t('pg.threats.observe')}</option><option value="alert">{t('pg.threats.alert')}</option><option value="require_approval">{t('pg.threats.require_approval')}</option>
                    </select>
                  </td>
                  <td><SevBadge s={p.severity} /></td>
                  <td className="dim" style={{ fontSize: 12 }}>{p.event_types.join(', ')}</td>
                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <button className="btn sm" onClick={() => setEditing({ index: i, text: JSON.stringify(p, null, 2) })}>{t('pg.threats.edit')}</button>{' '}
                    <button className="btn sm danger" onClick={() => void save(policies.filter((_, j) => j !== i))}>{t('pg.threats.delete')}</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title={t('pg.threats.detection_rules')} sub={t('pg.threats.rules_sub', { total: rules.rules.length, off: disabled.length })} right={<SearchInput value={ruleSearch} onChange={setRuleSearch} placeholder={t('pg.threats.search_rules')} />}>
        <table className="table">
          <thead><tr><th>{t('pg.threats.on')}</th><th>{t('pg.threats.rule')}</th><th>{t('pg.threats.severity')}</th><th>{t('pg.threats.dimension')}</th><th>{t('pg.threats.class')}</th><th>{t('pg.threats.applies_to')}</th></tr></thead>
          <tbody>
            {rules.rules.filter((r: any) => !q || r.name.toLowerCase().includes(q) || r.id.includes(q) || r.description.toLowerCase().includes(q)).map((r: any) => (
              <tr key={r.id}>
                <td><Switch checked={!disabled.includes(r.id)} label={`Enable ${r.name}`} onChange={() => void toggleRule(r.id)} /></td>
                <td><div>{r.name}</div><div className="muted" style={{ fontSize: 12 }}>{r.description}</div><div className="mono muted" style={{ fontSize: 11 }}>{r.id}{r.references?.length ? ` · ${r.references.join(', ')}` : ''}</div></td>
                <td><SevBadge s={r.severity} /></td>
                <td className="dim">{DIM_LABEL[r.dimension]}</td>
                <td className="dim">{r.classification === 'observation' ? t('pg.threats.observation') : t('pg.threats.indicator')}</td>
                <td className="dim" style={{ fontSize: 12 }}>{r.event_types.join(', ')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {editing && (
        <Drawer title={editing.index == null ? t('pg.threats.new_policy_2') : t('pg.threats.edit_policy')} onClose={() => setEditing(null)} actions={<button className="btn primary sm" onClick={() => void commit()}>{t('pg.threats.save')}</button>}>
          <div className="dim" style={{ fontSize: 12.5, marginBottom: 8 }}>
            Condition fields use dotted paths into the event (for example <span className="mono">{t('pg.threats.payload_command')}</span>, <span className="mono">{t('pg.threats.payload_path')}</span>, <span className="mono">{t('pg.threats.payload_host')}</span>, <span className="mono">{t('pg.threats.payload_mcp_server')}</span>, <span className="mono">{t('pg.threats.agent_type')}</span>, <span className="mono">{t('pg.threats.workspace')}</span>). Operators: equals, contains, matches (regex), glob, in, not_in, gt, lt, exists. All conditions must match.
          </div>
          <textarea className="input" style={{ width: '100%', minHeight: 420 }} value={editing.text} onChange={(e) => setEditing({ ...editing, text: e.target.value, error: undefined })} spellCheck={false} aria-label={t('pg.threats.policy_json')} />
          {editing.error && <div className="banner warn" style={{ margin: '8px 0 0' }}>{editing.error}</div>}
        </Drawer>
      )}
    </div>
  );
}
