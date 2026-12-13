// Visual no-code policy builder (item 55). Edits the YAML text through policy-model.ts, so the code editor and the
// builder stay in sync both ways; whatever the builder cannot represent is shown read-only as "Edited in code".
import { useMemo } from 'react';
import {
  ACTION_KINDS, ACTION_LABEL, OPS, OP_LABEL, DECISIONS, MODES, FIELDS, TEMPLATES, parseDocs, toModel, applyModel, docsToYaml, builderProblems, sentence, t,
  type BuilderModel, type BuilderCond, type Leaf, type Op, type ActionKind,
} from '../ui.tsx';

const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
const valText = (v: unknown) => (Array.isArray(v) ? v.join(', ') : v == null ? '' : String(v));
const parseVal = (op: Op, s: string): unknown => (op === 'in' || op === 'not_in' ? list(s) : op === 'exists' ? undefined : (op === 'gt' || op === 'lt') && s.trim() !== '' && Number.isFinite(Number(s)) ? Number(s) : s);

function LeafRow({ leaf, onChange, onDelete, onDup, label }: { leaf: Leaf; onChange: (l: Leaf) => void; onDelete: () => void; onDup: () => void; label: string }) {
  const known = FIELDS.some((f) => f.id === leaf.field);
  return (
    <div className="cond-row" role="group" aria-label={label}>
      <input className="input" list="builder-fields" aria-label={t('builder.aria.field', { label })} value={leaf.field} onChange={(e) => onChange({ ...leaf, field: e.target.value })} style={{ width: 150 }} />
      <select className="input" aria-label={t('builder.aria.operator', { label })} value={leaf.op} onChange={(e) => { const op = e.target.value as Op; onChange({ field: leaf.field, op, value: parseVal(op, valText(leaf.value)) }); }}>{OPS.map((o) => <option key={o} value={o}>{OP_LABEL[o]}</option>)}</select>
      {leaf.op !== 'exists' && <input className="input" aria-label={t('builder.aria.value', { label })} value={valText(leaf.value)} list={known && FIELDS.find((f) => f.id === leaf.field && 'values' in f) ? `builder-v-${leaf.field}` : undefined} onChange={(e) => onChange({ ...leaf, value: parseVal(leaf.op, e.target.value) })} style={{ width: 200 }} />}
      <button className="btn ghost sm" onClick={onDup} aria-label={t('builder.aria.duplicate', { label })}>{t('builder.duplicate')}</button>
      <button className="btn ghost sm danger" onClick={onDelete} aria-label={t('builder.aria.delete', { label })}>{t('builder.delete')}</button>
    </div>
  );
}

export function PolicyBuilder({ text, onText, matched }: { text: string; onText: (y: string) => void; matched?: { matched: number; scanned: number; days: number; samples: { event_id: string; timestamp: number; agent_type: string; summary: string | null }[] } | null }) {
  const parsed = useMemo(() => parseDocs(text), [text]);
  const idx = 0; // the first document; extra documents are kept untouched by applyModel
  const doc = parsed.docs[idx];
  const m = useMemo(() => (doc ? toModel(doc) : null), [doc]);
  const set = (patch: Partial<BuilderModel>) => m && onText(applyModel(text, idx, { ...m, ...patch }));
  const setCond = (i: number, c: BuilderCond | null, at?: number) => {
    if (!m) return;
    const conds = [...m.conditions];
    if (c == null) conds.splice(i, 1); else if (at != null) conds.splice(at, 0, c); else conds[i] = c;
    set({ conditions: conds });
  };
  const moveCond = (i: number, d: -1 | 1) => { if (!m) return; const j = i + d; if (j < 0 || j >= m.conditions.length) return; const c = [...m.conditions]; [c[i], c[j]] = [c[j]!, c[i]!]; set({ conditions: c }); };
  if (parsed.error) return <div className="banner warn" role="alert">{t('builder.yaml_error', { error: parsed.error })}</div>;
  if (!m) return <div className="muted">{t('builder.start')}</div>;
  const problems = builderProblems(m);
  const newLeaf = (): Leaf => ({ field: 'target', op: 'glob', value: '' });
  return (
    <div className="grid" style={{ gap: 10 }}>
      <datalist id="builder-fields">{FIELDS.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}</datalist>
      {FIELDS.filter((f) => 'values' in f).map((f) => <datalist key={f.id} id={`builder-v-${f.id}`}>{(f as { values: readonly string[] }).values.map((v) => <option key={v} value={v} />)}</datalist>)}
      <p className="builder-sentence" aria-live="polite"><strong>{sentence(m)}</strong></p>
      <div className="cond-row">
        <label className="chip dim">{t('builder.id')}<input className="input" value={m.id} onChange={(e) => set({ id: e.target.value })} style={{ width: 160 }} aria-invalid={problems.some((p) => p.field === 'id')} /></label>
        <label className="chip dim">{t('builder.name')}<input className="input" value={m.name} onChange={(e) => set({ name: e.target.value })} style={{ width: 220 }} aria-invalid={problems.some((p) => p.field === 'name')} /></label>
        <label className="chip dim">{t('builder.mode')}<select className="input" value={m.mode} onChange={(e) => set({ mode: e.target.value as BuilderModel['mode'] })}>{MODES.map((x) => <option key={x} value={x}>{x.replace('_', ' ')}</option>)}</select></label>
        <label className="chip dim">{t('builder.priority')}<input className="input" type="number" value={m.priority} onChange={(e) => set({ priority: Number(e.target.value) || 0 })} style={{ width: 80 }} /></label>
      </div>
      <fieldset className="cond-group"><legend>{t('builder.when')}</legend>
        <label className="chip dim">{t('builder.agent')}<input className="input" value={m.agents.join(', ')} onChange={(e) => set({ agents: list(e.target.value) })} placeholder={t('builder.agent_ph')} style={{ width: 220 }} /></label>
        <div className="cond-row" role="group" aria-label={t('builder.actions')}>
          <span className="dim">{t('builder.does')}</span>
          {ACTION_KINDS.map((a) => <label key={a} className="chip"><input type="checkbox" checked={m.actions.includes(a)} onChange={(e) => set({ actions: e.target.checked ? [...m.actions, a] : m.actions.filter((x) => x !== a) as ActionKind[] })} /> {ACTION_LABEL[a]}</label>)}
        </div>
        <label className="chip dim">{t('builder.target')}<input className="input" value={m.targets.join(', ')} onChange={(e) => set({ targets: list(e.target.value) })} placeholder={t('builder.target_ph')} style={{ width: 280 }} aria-invalid={problems.some((p) => p.field === 'targets')} /></label>
      </fieldset>
      <fieldset className="cond-group"><legend>{t('builder.and')}</legend>
        {m.conditions.length === 0 && <span className="muted">{t('builder.no_conditions')}</span>}
        {m.conditions.map((c, i) => (
          <div key={i} className={c.kind === 'raw' ? 'raw-block' : undefined}>
            {c.kind === 'leaf' && <LeafRow label={t('builder.condition', { n: i + 1 })} leaf={c.cond} onChange={(l) => setCond(i, { kind: 'leaf', cond: l })} onDelete={() => setCond(i, null)} onDup={() => setCond(i, { ...c }, i + 1)} />}
            {c.kind === 'group' && (
              <div className="cond-group" role="group" aria-label={t('builder.group', { n: i + 1 })}>
                <label className="chip dim">{t('builder.match')} <select className="input" value={c.mode} onChange={(e) => setCond(i, { ...c, mode: e.target.value as 'all' | 'any' })}><option value="all">{t('builder.all_of')}</option><option value="any">{t('builder.any_of')}</option></select></label>
                {c.conds.map((l, j) => <LeafRow key={j} label={t('builder.group_condition', { n: i + 1, m: j + 1 })} leaf={l} onChange={(nl) => setCond(i, { ...c, conds: c.conds.map((x, k) => (k === j ? nl : x)) })} onDelete={() => setCond(i, { ...c, conds: c.conds.filter((_, k) => k !== j) })} onDup={() => setCond(i, { ...c, conds: [...c.conds.slice(0, j + 1), { ...l }, ...c.conds.slice(j + 1)] })} />)}
                <div className="cond-row"><button className="btn sm" onClick={() => setCond(i, { ...c, conds: [...c.conds, newLeaf()] })}>{t('builder.add_condition')}</button></div>
              </div>
            )}
            {c.kind === 'raw' && <><strong>{t('builder.edited_in_code')}</strong> <span className="dim">{t('builder.raw_note')}</span><pre className="json">{JSON.stringify(c.value, null, 2)}</pre></>}
            <div className="cond-row">
              <button className="btn ghost sm" onClick={() => moveCond(i, -1)} disabled={i === 0} aria-label={t('builder.aria.move_up', { n: i + 1 })}>{t('home.move_up')}</button>
              <button className="btn ghost sm" onClick={() => moveCond(i, 1)} disabled={i === m.conditions.length - 1} aria-label={t('builder.aria.move_down', { n: i + 1 })}>{t('home.move_down')}</button>
              {c.kind !== 'leaf' && <button className="btn ghost sm danger" onClick={() => setCond(i, null)} aria-label={t(c.kind === 'group' ? 'builder.aria.delete_group' : 'builder.aria.delete_block', { n: i + 1 })}>{t('builder.delete')}</button>}
              {c.kind === 'group' && <button className="btn ghost sm" onClick={() => setCond(i, { ...c, conds: c.conds.map((x) => ({ ...x })) }, i + 1)}>{t('builder.duplicate')}</button>}
            </div>
          </div>
        ))}
        <div className="cond-row">
          <button className="btn sm" onClick={() => set({ conditions: [...m.conditions, { kind: 'leaf', cond: newLeaf() }] })}>{t('builder.add_condition')}</button>
          <button className="btn sm" onClick={() => set({ conditions: [...m.conditions, { kind: 'group', mode: 'any', conds: [newLeaf()] }] })}>{t('builder.add_group')}</button>
        </div>
      </fieldset>
      <fieldset className="cond-group"><legend>{t('builder.then')}</legend>
        <div className="cond-row">
          <label className="chip dim">{t('builder.decision')}<select className="input" value={m.decision} onChange={(e) => set({ decision: e.target.value as BuilderModel['decision'] })}>{DECISIONS.map((d) => <option key={d} value={d}>{d[0]!.toUpperCase() + d.slice(1)}</option>)}</select></label>
          {m.decision === 'ask' && <label className="chip dim">{t('builder.approvers')}<input className="input" value={m.approvers.join(', ')} onChange={(e) => set({ approvers: list(e.target.value) })} placeholder={t('builder.approvers_ph')} style={{ width: 180 }} /></label>}
        </div>
        <label className="chip dim">{t('builder.message')}<input className="input" value={m.message} onChange={(e) => set({ message: e.target.value })} style={{ width: 'min(100%, 460px)' }} /></label>
      </fieldset>
      <div role="status" aria-live="polite">
        {problems.map((p) => <div key={p.field + p.message} className={`problem ${p.level}`}><span aria-hidden="true">{p.level === 'error' ? '✕' : '!'}</span><span><span className="sr-only">{p.level}: </span>{p.message}</span></div>)}
      </div>
      <section aria-label={t('builder.sample')}>
        <h3 style={{ margin: '4px 0', fontSize: '1em' }}>{t('builder.sample')}</h3>
        {!matched ? <div className="muted">{t('builder.sample_wait')}</div> : (
          <><div className="dim">{t('builder.matched', { matched: matched.matched, scanned: matched.scanned, days: matched.days })}</div>
            {matched.samples.length ? <ul className="tight mono">{matched.samples.map((s) => <li key={s.event_id}>{new Date(s.timestamp).toLocaleString()} · {s.agent_type} · {s.summary}</li>)}</ul> : <div className="muted">{t('builder.no_match')}</div>}</>
        )}
      </section>
    </div>
  );
}

export function PolicyTemplates({ onPick }: { onPick: (yaml: string) => void }) {
  return (
    <div className="template-grid" role="list" aria-label={t('builder.templates')}>
      {TEMPLATES.map((x) => (
        <div key={x.id} role="listitem" className="card"><div className="card-b"><strong>{x.title}</strong><p className="dim" style={{ margin: '4px 0 8px' }}>{x.description}</p><button className="btn sm" onClick={() => onPick(docsToYaml([x.doc]))}>{t('builder.use_template')}</button></div></div>
      ))}
    </div>
  );
}
