// Application rules (item 65), device control rules (item 66) and DLP rules and events (item 68). One rule dialog and one
// list serve all three kinds; every write needs a reason, is audited by the server, and reaches devices only in the
// signed bundle. Nothing here pretends a rule is enforced before a bundle carrying it has been rolled out.
import { useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { api, get, pageOf, post } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, useParam } from '../router.ts';
import { can } from '../vm/permissions.ts';
import { ApiFailure } from '../vm/errors.ts';
import type { AppAudit, AppRule, DeviceControlRule, DlpEvent, DlpRule } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { Field, PageHeader, Pill, StateView, TabPanel, Tabs, Time, failureState, Skeleton } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

type Kind = 'app' | 'device_control' | 'dlp';
type AnyRule = (AppRule | DeviceControlRule | DlpRule) & { rule_id: string; scope: { groups?: string[]; tags?: string[] }; expires_at: number | null };
const PATH: Record<Kind, string> = { app: '/v2/app-rules', device_control: '/v2/device-control-rules', dlp: '/v2/dlp-rules' };
const OPS: Record<Kind, { create: string; update: string; delete: string }> = {
  app: { create: 'createAppRule', update: 'updateAppRule', delete: 'deleteAppRule' },
  device_control: { create: 'createDeviceControlRule', update: 'updateDeviceControlRule', delete: 'deleteDeviceControlRule' },
  dlp: { create: 'createDlpRule', update: 'updateDlpRule', delete: 'deleteDlpRule' },
};
const MATCH = ['hash', 'signer', 'path', 'bundle_id', 'package', 'category'] as const;
const CLASSES = ['mass_storage', 'mtp', 'bluetooth', 'thunderbolt', 'hid', 'other'] as const;
const DC_MODES = ['allow', 'read_only', 'block', 'encrypted_only'] as const;
const CHANNELS = ['removable_media', 'cloud_sync', 'browser_upload', 'clipboard', 'print', 'screen_capture', 'email_attachment', 'agent_egress'] as const;
const DATA_CLASSES = ['public', 'internal', 'confidential', 'restricted'] as const;
const DLP_ACTIONS = ['allow', 'warn', 'block', 'log'] as const;
const csv = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
const scopeText = (r: AnyRule) => [...(r.scope.groups ?? []), ...(r.scope.tags ?? []).map((t) => `tag:${t}`)].join(', ') || ct('ep.rule.scope_all');
const expText = (r: AnyRule) => (r.expires_at == null ? ct('ep.rule.never') : new Date(r.expires_at).toISOString().slice(0, 10));

/** The form body for one kind from the dialog's text state. Throws a 422-style failure naming what is missing. */
function bodyOf(kind: Kind, f: Record<string, any>): Record<string, unknown> {
  const scope = csv(f.scope ?? '');
  const days = f.expires === '' ? null : Number(f.expires);
  if (days !== null && (!Number.isFinite(days) || days < 1)) throw new ApiFailure(422, 'validation_failed', ct('ep.rule.invalid', { what: ct('ep.rule.expires') }), '-');
  const common = { scope: scope.length ? { groups: scope } : {}, expires_at: days === null ? null : Date.now() + Math.floor(days) * 86_400_000, ...(f.note?.trim() ? { note: f.note.trim() } : {}) };
  if (kind === 'app') {
    if (!f.value?.trim()) throw new ApiFailure(422, 'validation_failed', ct('ep.rule.invalid', { what: ct('ep.rule.field.value') }), '-');
    return { match_type: f.match_type, value: f.value.trim(), action: f.action, mode: f.mode, ...common };
  }
  if (kind === 'device_control') return { device_class: f.device_class, mode: f.mode, vendor_id: f.vendor?.trim() || null, product_id: f.product?.trim() || null, serial: f.serial?.trim() || null, ...common };
  if (!f.channels?.length) throw new ApiFailure(422, 'validation_failed', ct('ep.rule.invalid', { what: ct('ep.rule.field.channels') }), '-');
  return { channels: f.channels, classifications: f.classes ?? [], destinations: csv(f.dest ?? ''), action: f.action, needs_content: !!f.needs_content, ...common };
}
function initial(kind: Kind, r: AnyRule | null): Record<string, any> {
  const x = (r ?? {}) as Record<string, any>;
  const days = r?.expires_at ? String(Math.max(1, Math.ceil((r.expires_at - Date.now()) / 86_400_000))) : '';
  const common = { scope: (r?.scope.groups ?? []).join(', '), expires: days, note: x.note ?? '' };
  if (kind === 'app') return { match_type: x.match_type ?? 'hash', value: x.value ?? '', action: x.action ?? 'audit', mode: x.mode ?? 'audit', ...common };
  if (kind === 'device_control') return { device_class: x.device_class ?? 'mass_storage', mode: x.mode ?? 'read_only', vendor: x.vendor_id ?? '', product: x.product_id ?? '', serial: x.serial ?? '', ...common };
  return { channels: x.channels ?? [], classes: x.classifications ?? [], dest: (x.destinations ?? []).join(', '), action: x.action ?? 'block', needs_content: !!x.needs_content, ...common };
}

function Checks<T extends string>({ label, all, value, onChange, name }: { label: string; all: readonly T[]; value: T[]; onChange: (v: T[]) => void; name: (v: T) => string }) {
  return (
    <fieldset className="field"><legend>{label}</legend>
      {all.map((v) => <label key={v} className="check"><input type="checkbox" checked={value.includes(v)} onChange={(e) => onChange(e.target.checked ? [...value, v] : value.filter((x) => x !== v))} /> {name(v)}</label>)}
    </fieldset>
  );
}

function RuleDialog({ kind, rule, onClose, onSaved }: { kind: Kind; rule: AnyRule | null; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState(() => initial(kind, rule));
  const set = (k: string, v: unknown) => setF((p) => ({ ...p, [k]: v }));
  const text = (k: string, label: string, max = 1024) => <Field label={label}>{(id) => <input id={id} className="input" value={f[k] ?? ''} maxLength={max} onChange={(e) => set(k, e.target.value)} />}</Field>;
  const select = (k: string, label: string, opts: readonly string[], name: (o: string) => string) => <Field label={label}>{(id) => <select id={id} className="input" value={f[k]} onChange={(e) => set(k, e.target.value)}>{opts.map((o) => <option key={o} value={o}>{name(o)}</option>)}</select>}</Field>;
  return (
    <ConfirmDialog open destructive={false} title={rule ? ct('ep.rule.edit') : ct(kind === 'app' ? 'ep.apps.new' : kind === 'device_control' ? 'ep.dc.new' : 'ep.dlp.new')} confirmLabel={ct('common.save')} impact={[ct('ep.rule.impact'), ct('ep.bundle_note')]} onCancel={onClose}
      onConfirm={async (reason) => {
        const body = { ...bodyOf(kind, f), reason };
        if (rule) await api('PUT', `${PATH[kind]}/${encodeURIComponent(rule.rule_id)}`, { body }); else await post(PATH[kind], body);
        onSaved(); onClose();
      }}>
      {kind === 'app' && <>
        {select('match_type', ct('ep.apps.col.match'), MATCH, (o) => ct(`ep.apps.mt.${o}` as ConsoleKey))}
        {text('value', ct('ep.apps.col.value'))}
        {select('action', ct('ep.apps.col.action'), ['allow', 'block', 'audit'], (o) => ct(`ep.apps.a.${o}` as ConsoleKey))}
        {select('mode', ct('ep.apps.col.mode'), ['audit', 'block', 'allow_only'], (o) => ct(`ep.apps.m.${o}` as ConsoleKey))}
      </>}
      {kind === 'device_control' && <>
        {select('device_class', ct('ep.dc.col.class'), CLASSES, (o) => ct(`ep.dc.c.${o}` as ConsoleKey))}
        {select('mode', ct('ep.dc.col.mode'), DC_MODES, (o) => ct(`ep.dc.m.${o}` as ConsoleKey))}
        {text('vendor', ct('ep.dc.vendor'), 8)}{text('product', ct('ep.dc.product'), 8)}{text('serial', ct('ep.dc.serial'), 128)}
      </>}
      {kind === 'dlp' && <>
        <Checks label={ct('ep.dlp.col.channels')} all={CHANNELS} value={f.channels} onChange={(v) => set('channels', v)} name={(v) => ct(`ep.dlp.ch.${v}` as ConsoleKey)} />
        <Checks label={ct('ep.dlp.col.classes')} all={DATA_CLASSES} value={f.classes} onChange={(v) => set('classes', v)} name={(v) => ct(`ep.dlp.cl.${v}` as ConsoleKey)} />
        {text('dest', ct('ep.dlp.dest'), 2000)}
        {select('action', ct('ep.dlp.col.action'), DLP_ACTIONS, (o) => ct(`ep.dlp.a.${o}` as ConsoleKey))}
        <label className="check"><input type="checkbox" checked={!!f.needs_content} onChange={(e) => set('needs_content', e.target.checked)} /> {ct('ep.dlp.needs_content')}</label>
      </>}
      {text('scope', ct('ep.rule.scope'), 1000)}
      {text('expires', ct('ep.rule.expires'), 5)}
      {text('note', ct('ep.rule.note'), 500)}
    </ConfirmDialog>
  );
}

function RulesList({ kind, cols, titleKey, emptyKey, extra }: { kind: Kind; cols: Col<AnyRule>[]; titleKey: ConsoleKey; emptyKey: ConsoleKey; extra?: (r: AnyRule) => React.ReactNode }) {
  const { me } = useApp();
  const [dialog, setDialog] = useState<{ rule: AnyRule | null } | null>(null);
  const [del, setDel] = useState<AnyRule | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const canWrite = can(me, OPS[kind].create);
  const actions = (r: AnyRule) => (canWrite ? <span className="row-actions">
    <button className="btn sm" onClick={() => { setNote(null); setDialog({ rule: r }); }}>{ct('ep.rule.edit')}</button>{' '}
    {extra?.(r)}{' '}
    <button className="btn sm danger" onClick={() => { setNote(null); setDel(r); }}>{ct('ep.rule.delete')}</button>
  </span> : null);
  const columns: Col<AnyRule>[] = [...cols, { id: 'act', header: ct('ep.actions'), cell: actions }];
  return (
    <>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      <DataList<AnyRule> name={`rules-${kind}`} label={ct(titleKey)} columns={columns} getKey={(r) => r.rule_id} role="analyst" deps={[rev]} load={pageOf<AnyRule>(PATH[kind])}
        toolbar={canWrite ? <button className="btn primary sm" onClick={() => { setNote(null); setDialog({ rule: null }); }}>{ct(kind === 'app' ? 'ep.apps.new' : kind === 'device_control' ? 'ep.dc.new' : 'ep.dlp.new')}</button> : undefined}
        empty={{ title: ct(emptyKey), cta: { label: ct('ep.cta.new_rule'), onClick: () => (canWrite ? setDialog({ rule: null }) : navigate('/policies')) } }} />
      <p className="muted">{ct('ep.bundle_note')}</p>
      {dialog && <RuleDialog kind={kind} rule={dialog.rule} onClose={() => setDialog(null)} onSaved={() => { setNote(ct('ep.rule.saved')); setRev((n) => n + 1); }} />}
      {del && (
        <ConfirmDialog open destructive title={ct('ep.rule.delete_title', { id: del.rule_id })} confirmLabel={ct('ep.rule.delete')} typedConfirmation={del.rule_id} impact={[ct('ep.rule.delete_impact'), ct('ep.audited')]} onCancel={() => setDel(null)}
          onConfirm={async (reason) => { await api('DELETE', `${PATH[kind]}/${encodeURIComponent(del.rule_id)}`, { query: { reason } }); setDel(null); setNote(ct('ep.rule.deleted')); setRev((n) => n + 1); }} />
      )}
    </>
  );
}

export function Applications() {
  const audit = useAsync(() => get<AppAudit>('/v2/app-rules/audit'), []);
  const { me } = useApp();
  const [promote, setPromote] = useState<AppRule | null>(null);
  const [rev, setRev] = useState(0);
  const cols: Col<AnyRule>[] = [
    { id: 'match', header: ct('ep.apps.col.match'), cell: (r) => ct(`ep.apps.mt.${(r as AppRule).match_type}` as ConsoleKey), sort: (r) => (r as AppRule).match_type },
    { id: 'value', header: ct('ep.apps.col.value'), cell: (r) => <span className="mono ellipsis">{(r as AppRule).value}</span>, sort: (r) => (r as AppRule).value, exp: (r) => (r as AppRule).value },
    { id: 'action', header: ct('ep.apps.col.action'), cell: (r) => <Pill tone={(r as AppRule).action === 'block' ? 'bad' : (r as AppRule).action === 'allow' ? 'good' : 'neutral'}>{ct(`ep.apps.a.${(r as AppRule).action}` as ConsoleKey)}</Pill>, sort: (r) => (r as AppRule).action, exp: (r) => (r as AppRule).action },
    { id: 'mode', header: ct('ep.apps.col.mode'), cell: (r) => ct(`ep.apps.m.${(r as AppRule).mode}` as ConsoleKey), sort: (r) => (r as AppRule).mode, exp: (r) => (r as AppRule).mode },
    { id: 'scope', header: ct('ep.apps.col.scope'), cell: scopeText, exp: scopeText },
    { id: 'exp', header: ct('ep.apps.col.expires'), cell: expText, exp: expText },
  ];
  return (
    <>
      <PageHeader title={ct('ep.apps.title')} />
      <p className="muted">{ct('ep.apps.sub')}</p>
      <Card title={ct('ep.apps.audit.title')}>
        {audit.loading && !audit.data ? <Skeleton rows={1} /> : !audit.data ? <StateView state={failureState(audit.error, audit.reload, 'analyst')}>{null}</StateView> : audit.data.allowed + audit.data.audited + audit.data.blocked === 0 ? <p className="muted">{ct('ep.apps.audit.none')}</p> : (
          <>
            <p><strong className="num big">{audit.data.would_block}</strong> {ct('ep.apps.audit.would', { n: audit.data.would_block })}</p>
            <p className="muted">{ct('ep.apps.audit.blocked', { n: audit.data.blocked })} · {ct('ep.apps.audit.allowed', { n: audit.data.allowed })}</p>
          </>
        )}
        {audit.data && <p className="muted">{audit.data.allow_only_ready ? ct('ep.apps.audit.ready') : ct('ep.apps.audit.not_ready')}</p>}
      </Card>
      <RulesList key={rev} kind="app" cols={cols} titleKey="ep.apps.title" emptyKey="ep.apps.empty.title"
        extra={(r) => (can(me, 'updateAppRule') && (r as AppRule).mode === 'audit' ? <button className="btn sm" onClick={() => setPromote(r as AppRule)}>{ct('ep.apps.promote')}</button> : null)} />
      {promote && (
        <ConfirmDialog open destructive title={ct('ep.apps.promote_title')} confirmLabel={ct('ep.apps.promote')} impact={[ct('ep.apps.promote_impact'), ct('ep.audited')]} onCancel={() => setPromote(null)}
          onConfirm={async (reason) => {
            const { rule_id: id, created_by: _c, created_at: _a, updated_at: _u, ...rest } = promote;
            await api('PUT', `${PATH.app}/${encodeURIComponent(id)}`, { body: { ...rest, mode: 'block', reason } });
            setPromote(null); setRev((n) => n + 1); audit.reload();
          }} />
      )}
    </>
  );
}
export function DeviceControl() {
  const cols: Col<AnyRule>[] = [
    { id: 'class', header: ct('ep.dc.col.class'), cell: (r) => ct(`ep.dc.c.${(r as DeviceControlRule).device_class}` as ConsoleKey), sort: (r) => (r as DeviceControlRule).device_class },
    { id: 'mode', header: ct('ep.dc.col.mode'), cell: (r) => <Pill tone={(r as DeviceControlRule).mode === 'block' ? 'bad' : (r as DeviceControlRule).mode === 'allow' ? 'good' : 'warn'}>{ct(`ep.dc.m.${(r as DeviceControlRule).mode}` as ConsoleKey)}</Pill>, sort: (r) => (r as DeviceControlRule).mode, exp: (r) => (r as DeviceControlRule).mode },
    { id: 'ids', header: ct('ep.dc.col.ids'), cell: (r) => <span className="mono">{[(r as DeviceControlRule).vendor_id, (r as DeviceControlRule).product_id].filter(Boolean).join(':') || ct('ep.rule.scope_all')}</span>, exp: (r) => [(r as DeviceControlRule).vendor_id, (r as DeviceControlRule).product_id].filter(Boolean).join(':') },
    { id: 'scope', header: ct('ep.dc.col.scope'), cell: scopeText, exp: scopeText },
    { id: 'exp', header: ct('ep.dc.col.expires'), cell: expText, exp: expText },
  ];
  return (
    <>
      <PageHeader title={ct('ep.dc.title')} />
      <p className="muted">{ct('ep.dc.sub')}</p>
      <RulesList kind="device_control" cols={cols} titleKey="ep.dc.title" emptyKey="ep.dc.empty.title" />
    </>
  );
}

const eventCols: Col<DlpEvent>[] = [
  { id: 'ts', header: ct('ep.when'), cell: (e) => <Time ts={e.ts} />, sort: (e) => e.ts, exp: (e) => new Date(e.ts).toISOString() },
  { id: 'host', header: ct('ep.host'), cell: (e) => <button className="link-btn" onClick={() => navigate(`/devices/${encodeURIComponent(e.device_id)}`)}>{e.hostname ?? e.device_id}</button>, sort: (e) => e.hostname, exp: (e) => e.hostname },
  { id: 'channel', header: ct('ep.dlp.col.channel'), cell: (e) => ct(`ep.dlp.ch.${e.channel}` as ConsoleKey), sort: (e) => e.channel, exp: (e) => e.channel },
  { id: 'action', header: ct('ep.dlp.col.action'), cell: (e) => <Pill tone={e.action === 'block' ? 'bad' : e.action === 'warn' ? 'warn' : 'neutral'}>{ct(`ep.dlp.a.${e.action}` as ConsoleKey)}</Pill>, sort: (e) => e.action, exp: (e) => e.action },
  { id: 'rule', header: ct('ep.dlp.col.rule'), cell: (e) => <span className="mono">{e.rule_id}</span>, sort: (e) => e.rule_id },
  { id: 'class', header: ct('ep.dlp.col.class'), cell: (e) => (e.classification ? ct(`ep.dlp.cl.${e.classification}` as ConsoleKey) : ''), sort: (e) => e.classification, exp: (e) => e.classification },
  { id: 'dest', header: ct('ep.dlp.col.dest'), cell: (e) => <span className="ellipsis">{e.destination ?? ''}</span>, exp: (e) => e.destination },
  { id: 'just', header: ct('ep.dlp.col.just'), cell: (e) => (e.justification_given ? ct('ep.dlp.just_given') : ct('ep.dlp.just_none')), exp: (e) => e.justification_given },
];

export function Dlp() {
  const [tabP, setTabP] = useParam('tab', 'rules');
  const tab: 'rules' | 'events' = tabP === 'events' ? 'events' : 'rules';
  const setTab = (t: 'rules' | 'events') => setTabP(t);
  const [channel, setChannel] = useParam('channel');
  const [action, setAction] = useParam('action');
  const cols: Col<AnyRule>[] = [
    { id: 'channels', header: ct('ep.dlp.col.channels'), cell: (r) => (r as DlpRule).channels.map((c) => ct(`ep.dlp.ch.${c}` as ConsoleKey)).join(', '), exp: (r) => (r as DlpRule).channels.join(' ') },
    { id: 'classes', header: ct('ep.dlp.col.classes'), cell: (r) => (r as DlpRule).classifications.map((c) => ct(`ep.dlp.cl.${c}` as ConsoleKey)).join(', '), exp: (r) => (r as DlpRule).classifications.join(' ') },
    { id: 'dest', header: ct('ep.dlp.col.dest'), cell: (r) => <span className="ellipsis">{(r as DlpRule).destinations.join(', ')}</span>, exp: (r) => (r as DlpRule).destinations.join(' ') },
    { id: 'action', header: ct('ep.dlp.col.action'), cell: (r) => <Pill tone={(r as DlpRule).action === 'block' ? 'bad' : (r as DlpRule).action === 'warn' ? 'warn' : 'neutral'}>{ct(`ep.dlp.a.${(r as DlpRule).action}` as ConsoleKey)}</Pill>, sort: (r) => (r as DlpRule).action, exp: (r) => (r as DlpRule).action },
    { id: 'content', header: ct('ep.dlp.col.content'), cell: (r) => ((r as DlpRule).needs_content ? ct('common.yes') : ct('common.no')), exp: (r) => (r as DlpRule).needs_content },
    { id: 'scope', header: ct('ep.apps.col.scope'), cell: scopeText, exp: scopeText },
  ];
  return (
    <>
      <PageHeader title={ct('ep.dlp.title')} />
      <p className="muted">{ct('ep.dlp.sub')}</p>
      <Tabs tabs={[{ id: 'rules' as const, label: ct('ep.dlp.rules') }, { id: 'events' as const, label: ct('ep.dlp.events') }]} active={tab} onChange={setTab} />
      <TabPanel id={tab}>
        {tab === 'rules' && <RulesList kind="dlp" cols={cols} titleKey="ep.dlp.rules" emptyKey="ep.dlp.empty.title" />}
        {tab === 'events' && (
          <DataList<DlpEvent> name="dlp-events" label={ct('ep.dlp.events')} columns={eventCols} getKey={(e) => `${e.device_id}:${e.event_id}`} role="analyst" deps={[channel, action]} load={pageOf<DlpEvent>('/v2/dlp/events', { channel, action })}
            empty={{ title: ct('ep.dlp.events_empty.title'), cta: { label: ct('ep.cta.privileged'), onClick: () => navigate('/privileged') } }}
            toolbar={<>
              <label className="facet"><span className="facet-l">{ct('ep.dlp.f.channel')}</span><select className="input" value={channel} onChange={(e) => setChannel(e.target.value)}><option value="">{ct('list.filter_all')}</option>{CHANNELS.map((c) => <option key={c} value={c}>{ct(`ep.dlp.ch.${c}` as ConsoleKey)}</option>)}</select></label>
              <label className="facet"><span className="facet-l">{ct('ep.dlp.f.action')}</span><select className="input" value={action} onChange={(e) => setAction(e.target.value)}><option value="">{ct('list.filter_all')}</option>{DLP_ACTIONS.map((c) => <option key={c} value={c}>{ct(`ep.dlp.a.${c}` as ConsoleKey)}</option>)}</select></label>
            </>} />
        )}
      </TabPanel>
    </>
  );
}
