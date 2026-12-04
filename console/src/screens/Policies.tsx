// Policies: list with versions, dry-run test, promote (dry run to enforce) and restore; signed bundles with staged
// rollout status. The server has no bundle list route, so the Bundles tab keeps the IDs built or looked up in this tab.
import { useState } from 'react';
import { Drawer } from '../../../src/renderer/ui/components.tsx';
import { ct } from '../strings.ts';
import { get, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, params, useLocation } from '../router.ts';
import { can } from '../vm/permissions.ts';
import type { BundleStatus, BundleSummary, Page, PolicySaveResult, PolicySummary, PolicyTestResult, PolicyVersion } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { FailureNotice, Field, Modal, PageHeader, Pill, Skeleton, StateView, TabPanel, Tabs, Time, failureState, Mono } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const modeTone = (m: PolicySummary['mode']) => (m === 'enforce' ? 'bad' : m === 'dry_run' ? 'warn' : 'neutral') as 'bad' | 'warn' | 'neutral';
const cols: Col<PolicySummary>[] = [
  { id: 'name', header: ct('policies.col.name'), primary: true, cell: (p) => p.name, sort: (p) => p.name, search: (p) => `${p.name} ${p.policy_id}` },
  { id: 'mode', header: ct('policies.col.mode'), cell: (p) => <Pill tone={modeTone(p.mode)}>{ct(`policies.mode.${p.mode}`)}</Pill>, sort: (p) => p.mode, exp: (p) => p.mode },
  { id: 'decision', header: ct('policies.col.decision'), cell: (p) => p.decision, sort: (p) => p.decision },
  { id: 'version', header: ct('policies.col.version'), cell: (p) => <span className="num">v{p.version}</span>, sort: (p) => p.version, exp: (p) => p.version },
  { id: 'hits', header: ct('policies.col.hits'), cell: (p) => <span className="num">{p.hits_24h}</span>, sort: (p) => p.hits_24h },
  { id: 'updated', header: ct('policies.col.updated'), cell: (p) => <Time ts={p.updated_at} />, sort: (p) => p.updated_at, exp: (p) => new Date(p.updated_at).toISOString() },
];

function NewPolicy({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [yaml, setYaml] = useState('apiVersion: cortextrace.io/v2\nkind: Policy\nmetadata: { id: my-policy, name: My policy }\nspec: { mode: dry_run, decision: ask, match: { action: [command] } }\n');
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState<PolicySaveResult | null>(null);
  const save = async () => {
    setBusy(true); setError(null);
    try { setSaved(await post<PolicySaveResult>('/v2/policies', { yaml, comment: comment.trim() })); onSaved(); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <Modal title={ct('policies.new')} wide onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{saved ? ct('common.close') : ct('common.cancel')}</button>{!saved && <button className="btn primary" disabled={busy || !comment.trim() || !yaml.trim()} onClick={() => void save()}>{busy ? ct('common.working') : ct('common.create')}</button>}</>}>
      <Field label={ct('policies.yaml')}>{(id) => <textarea id={id} className="input code" rows={10} value={yaml} onChange={(e) => setYaml(e.target.value)} spellCheck={false} />}</Field>
      <Field label={ct('policies.comment')}>{(id) => <input id={id} className="input" value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)} />}</Field>
      {saved && <p className="notice notice-ok" role="status">{ct('policies.saved', { list: saved.saved.map((s) => `${s.policy_id} v${s.version}`).join(', ') })}{saved.warnings.length ? ` | ${saved.warnings.join('; ')}` : ''}</p>}
      <FailureNotice error={error} />
    </Modal>
  );
}

function PolicyDrawer({ policy, onClose, onChanged }: { policy: PolicySummary; onClose: () => void; onChanged: () => void }) {
  const { me } = useApp();
  const versions = useAsync(() => get<Page<PolicyVersion>>(`/v2/policies/${encodeURIComponent(policy.policy_id)}/versions`, { limit: 100 }), [policy.policy_id, policy.version]);
  const [eventId, setEventId] = useState('');
  const [test, setTest] = useState<{ r: PolicyTestResult | null; error: unknown; busy: boolean }>({ r: null, error: null, busy: false });
  const [promote, setPromote] = useState(false);
  const [restore, setRestore] = useState<PolicyVersion | null>(null);
  const canWrite = can(me, 'promotePolicy');
  const base = `/v2/policies/${encodeURIComponent(policy.policy_id)}`;
  const run = async () => {
    setTest({ r: null, error: null, busy: true });
    try { setTest({ r: await post<PolicyTestResult>(`${base}/test`, { event_id: eventId.trim() }), error: null, busy: false }); } catch (e) { setTest({ r: null, error: e, busy: false }); }
  };
  return (
    <Drawer title={policy.name} onClose={onClose}>
      <p><Pill tone={modeTone(policy.mode)}>{ct(`policies.mode.${policy.mode}`)}</Pill> {policy.decision} <span className="num">v{policy.version}</span></p>
      {canWrite && (policy.mode === 'dry_run'
        ? <button className="btn primary" onClick={() => setPromote(true)}>{ct('policies.promote')}</button>
        : <p className="muted">{ct('policies.promote.needs_dry')}</p>)}
      <h3 className="section-title">{ct('policies.tab.dryrun')}</h3>
      {can(me, 'testPolicy') && (
        <>
          <Field label={ct('policies.test.event_id')}>{(id) => <input id={id} className="input" value={eventId} maxLength={128} onChange={(e) => setEventId(e.target.value)} />}</Field>
          <button className="btn" disabled={!eventId.trim() || test.busy} onClick={() => void run()}>{ct('policies.test.run')}</button>
          {test.r && <div className="notice notice-ok" role="status"><p>{ct('policies.test.result', { decision: test.r.decision })}</p><p>{test.r.matched.length ? ct('policies.test.matched', { ids: test.r.matched.join(', ') }) : ct('policies.test.none')}</p><p className="muted">{test.r.explanation}</p></div>}
          <FailureNotice error={test.error} />
        </>
      )}
      <h3 className="section-title">{ct('policies.tab.versions')}</h3>
      {versions.loading ? <Skeleton rows={3} /> : versions.error ? <StateView state={failureState(versions.error, versions.reload, 'analyst')}>{null}</StateView> : (
        <ul className="versions">
          {versions.data?.items.map((v) => (
            <li key={v.version}>
              <strong>v{v.version}</strong> <span className="muted">{ct('policies.version.by', { who: v.author, time: new Date(v.created_at).toISOString().slice(0, 16).replace('T', ' ') })}</span>
              <div>{v.change_comment}</div>
              <div><Pill tone={v.signature ? 'good' : 'neutral'}>{v.signature ? ct('policies.version.signed') : ct('policies.version.unsigned')}</Pill> <Mono>{v.sha256.slice(0, 12)}</Mono>
                {canWrite && v.version !== policy.version && <button className="btn sm" onClick={() => setRestore(v)}>{ct('policies.rollback')}</button>}</div>
            </li>
          ))}
        </ul>
      )}
      <ConfirmDialog open={promote} title={ct('policies.promote.title', { name: policy.name })} destructive confirmLabel={ct('policies.promote')} impact={[ct('policies.promote.impact'), ct('device.impact.audited')]}
        onCancel={() => setPromote(false)} onConfirm={async (reason) => { await post(`${base}/promote`, { comment: reason }); setPromote(false); onChanged(); }} />
      {restore && <ConfirmDialog open title={ct('policies.rollback.title', { v: restore.version, name: policy.name })} destructive confirmLabel={ct('policies.rollback')} impact={[ct('policies.rollback.impact', { v: restore.version }), ct('device.impact.audited')]}
        onCancel={() => setRestore(null)} onConfirm={async (reason) => { await post(`${base}/rollback`, { version: restore.version, comment: reason, reason }); setRestore(null); onChanged(); }} />}
    </Drawer>
  );
}

const KNOWN = 'ct_console_bundles';
const known = (): string[] => { try { return JSON.parse(sessionStorage.getItem(KNOWN) ?? '[]') as string[]; } catch { return []; } };
const remember = (id: string) => { try { sessionStorage.setItem(KNOWN, JSON.stringify([id, ...known().filter((x) => x !== id)].slice(0, 20))); } catch { /* memory only */ } };

function BundleCard({ id, canWrite }: { id: string; canWrite: boolean }) {
  const q = useAsync(() => get<BundleStatus>(`/v2/bundles/${encodeURIComponent(id)}/status`), [id]);
  const [mode, setMode] = useState<'rollout' | 'rollback' | null>(null);
  const [canary, setCanary] = useState('5');
  const [group, setGroup] = useState('');
  const [soak, setSoak] = useState('10');
  const [mult, setMult] = useState('3');
  if (q.loading && !q.data) return <Skeleton rows={2} />;
  if (!q.data) return <StateView state={failureState(q.error, q.reload, 'policy_admin')}>{null}</StateView>;
  const b = q.data;
  return (
    <div className="bundle card-b">
      <h4><Mono>{b.bundle_id}</Mono> <Pill>{b.status}</Pill> <span className="muted">{ct('bundles.seq', { n: b.sequence })} {b.scope.type}:{b.scope.id}</span></h4>
      <p className="mono muted">{b.sha256}</p>
      {b.block_rate != null && <p>{ct('bundles.block_rate', { rate: b.block_rate.toFixed(3), base: b.baseline_block_rate?.toFixed(3) ?? '-' })}</p>}
      <ol className="stages">{b.stages.map((s, i) => <li key={i}>{ct('bundles.stage', { n: i + 1, percent: s.percent, state: s.state })} - {ct('bundles.stage_counts', { applied: s.applied, pending: s.pending, errors: s.errors })}</li>)}</ol>
      <div className="row-actions">
        <button className="btn sm" onClick={q.reload}>{ct('common.refresh')}</button>
        {canWrite && <button className="btn sm" onClick={() => setMode('rollout')}>{ct('bundles.rollout')}</button>}
        {canWrite && <button className="btn sm danger" onClick={() => setMode('rollback')}>{ct('bundles.rollback')}</button>}
      </div>
      {mode === 'rollout' && (
        <ConfirmDialog open title={ct('bundles.rollout.title', { id: b.bundle_id })} destructive={false} confirmLabel={ct('bundles.rollout')} impact={[ct('bundles.rollout.impact'), ct('device.impact.audited')]}
          onCancel={() => setMode(null)}
          onConfirm={async () => {
            await post(`/v2/bundles/${encodeURIComponent(id)}/rollout`, {
              stages: [{ percent: Math.min(99, Math.max(1, Math.floor(Number(canary)))), ...(group.trim() ? { selector: { groups: [group.trim()] } } : {}), min_soak_s: Math.max(0, Math.floor(Number(soak) * 60)) }, { percent: 100, min_soak_s: 0 }],
              auto_rollback_multiplier: Math.max(1, Number(mult)),
            });
            setMode(null); q.reload();
          }}>
          <Field label={ct('bundles.canary')}>{(i) => <input id={i} className="input" type="number" min={1} max={99} value={canary} onChange={(e) => setCanary(e.target.value)} />}</Field>
          <Field label={ct('bundles.canary_group')}>{(i) => <input id={i} className="input" value={group} onChange={(e) => setGroup(e.target.value)} />}</Field>
          <Field label={ct('bundles.soak')}>{(i) => <input id={i} className="input" type="number" min={0} value={soak} onChange={(e) => setSoak(e.target.value)} />}</Field>
          <Field label={ct('bundles.multiplier')}>{(i) => <input id={i} className="input" type="number" min={1} step="0.5" value={mult} onChange={(e) => setMult(e.target.value)} />}</Field>
        </ConfirmDialog>
      )}
      {mode === 'rollback' && (
        <ConfirmDialog open title={ct('bundles.rollback.title', { id: b.bundle_id })} destructive confirmLabel={ct('bundles.rollback')} impact={[ct('bundles.rollback.impact'), ct('device.impact.audited')]}
          onCancel={() => setMode(null)} onConfirm={async (reason) => { await post(`/v2/bundles/${encodeURIComponent(id)}/rollback`, { reason }); setMode(null); q.reload(); }} />
      )}
    </div>
  );
}

function Bundles() {
  const { me } = useApp();
  const canWrite = can(me, 'buildBundle');
  const [ids, setIds] = useState<string[]>(known);
  const [scopeType, setScopeType] = useState<'tenant' | 'group' | 'device_tag' | 'device'>('tenant');
  const [scopeId, setScopeId] = useState(me.tenant_id);
  const [priority, setPriority] = useState('100');
  const [comment, setComment] = useState('');
  const [lookup, setLookup] = useState('');
  const [built, setBuilt] = useState<BundleSummary | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const add = (id: string) => { remember(id); setIds(known()); };
  const build = async () => {
    setBusy(true); setError(null);
    try { const b = await post<BundleSummary>('/v2/bundles/build', { scope: { type: scopeType, id: scopeId.trim() }, priority: Math.floor(Number(priority)), comment: comment.trim() }); setBuilt(b); add(b.bundle_id); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <>
      {canWrite && (
        <div className="card"><div className="card-h"><h3>{ct('bundles.build')}</h3></div>
          <form className="card-b filters" onSubmit={(e) => { e.preventDefault(); void build(); }}>
            <Field label={ct('bundles.scope_type')}>{(id) => <select id={id} className="input" value={scopeType} onChange={(e) => { const v = e.target.value as typeof scopeType; setScopeType(v); setScopeId(v === 'tenant' ? me.tenant_id : ''); }}>{['tenant', 'group', 'device_tag', 'device'].map((s) => <option key={s} value={s}>{s}</option>)}</select>}</Field>
            <Field label={ct('bundles.scope_id')}>{(id) => <input id={id} className="input" value={scopeId} onChange={(e) => setScopeId(e.target.value)} required />}</Field>
            <Field label={ct('bundles.priority')}>{(id) => <input id={id} className="input" type="number" min={0} max={100000} value={priority} onChange={(e) => setPriority(e.target.value)} />}</Field>
            <Field label={ct('bundles.comment')}>{(id) => <input id={id} className="input" value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)} required />}</Field>
            <button className="btn primary" type="submit" disabled={busy || !comment.trim() || !scopeId.trim()}>{busy ? ct('common.working') : ct('bundles.build')}</button>
          </form>
          {built && <p className="notice notice-ok" role="status">{ct('bundles.built', { id: built.bundle_id, seq: built.sequence })}</p>}
          <FailureNotice error={error} />
        </div>
      )}
      <div className="card"><div className="card-h"><h3>{ct('bundles.known')}</h3></div>
        <div className="card-b">
          <form className="filters" onSubmit={(e) => { e.preventDefault(); if (lookup.trim()) { add(lookup.trim()); setLookup(''); } }}>
            <Field label={ct('bundles.lookup')}>{(id) => <input id={id} className="input" value={lookup} onChange={(e) => setLookup(e.target.value)} />}</Field>
            <button className="btn" type="submit" disabled={!lookup.trim()}>{ct('bundles.lookup_btn')}</button>
          </form>
          {ids.length === 0 ? <p className="muted">{ct('bundles.none')}</p> : ids.map((id) => <BundleCard key={id} id={id} canWrite={canWrite} />)}
        </div>
      </div>
    </>
  );
}

export function Policies() {
  const loc = useLocation();
  const tab = params(loc.search).get('tab') === 'bundles' ? 'bundles' : 'list';
  const [open, setOpen] = useState<PolicySummary | null>(null);
  const [creating, setCreating] = useState(false);
  const [n, setN] = useState(0);
  const { me } = useApp();
  const tabs = [{ id: 'list' as const, label: ct('policies.title') }, { id: 'bundles' as const, label: ct('policies.tab.bundles') }];
  return (
    <>
      <PageHeader title={ct('policies.title')}>{can(me, 'createPolicies') && tab === 'list' && <button className="btn primary" onClick={() => setCreating(true)}>{ct('policies.new')}</button>}</PageHeader>
      <Tabs tabs={tabs} active={tab} onChange={(t) => navigate(`/policies?tab=${t}`, true)} />
      <TabPanel id={tab}>
        {tab === 'bundles' ? <Bundles /> : (
          <DataList<PolicySummary> name="policies" label={ct('policies.title')} columns={cols} getKey={(p) => p.policy_id} role="analyst" deps={[n]} load={pageOf<PolicySummary>('/v2/policies')}
            onOpen={setOpen} selectedKey={open?.policy_id}
            empty={{ title: ct('policies.empty.title'), cta: { label: ct('policies.empty.cta'), onClick: () => setCreating(true) } }} />
        )}
      </TabPanel>
      {open && <PolicyDrawer policy={open} onClose={() => setOpen(null)} onChanged={() => { setOpen(null); setN((x) => x + 1); }} />}
      {creating && <NewPolicy onClose={() => setCreating(false)} onSaved={() => setN((x) => x + 1)} />}
    </>
  );
}
