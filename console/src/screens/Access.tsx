// Users, groups and roles (item 19) and tenants (item 20). The server has no user directory route, so users and
// groups are derived from role bindings; custom and deny roles use the role routes. Tenants list, create and switch.
import { useState } from 'react';
import { ct, type ConsoleKey } from '../strings.ts';
import { allPages, pageOf, post, api } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate, params, useLocation } from '../router.ts';
import { ROLE_IDS as ROLES, can } from '../vm/permissions.ts';
import { groupBindings } from '../vm/access.ts';
import type { CustomRole, Role, RoleBinding, Tenant } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { FailureNotice, Field, Modal, PageHeader, TabPanel, Tabs, Time } from '../components/common.tsx';
import { DataList, type Col } from '../components/DataList.tsx';

const scopeText = (b: RoleBinding) => (b.scope.type === 'tenant' ? ct('access.scope.tenant') : `${ct(`access.scope.${b.scope.type}` as ConsoleKey)}: ${b.scope.id}`);
const bindingCols = (): Col<RoleBinding>[] => [
  { id: 'subject', header: ct('access.col.subject'), primary: true, cell: (b) => <span className="mono">{b.subject}</span>, sort: (b) => b.subject },
  { id: 'role', header: ct('access.col.role'), cell: (b) => b.role, sort: (b) => b.role },
  { id: 'scope', header: ct('access.col.scope'), cell: scopeText, sort: scopeText },
  { id: 'by', header: ct('access.col.by'), cell: (b) => b.created_by, sort: (b) => b.created_by },
  { id: 'created', header: ct('access.col.created'), cell: (b) => <Time ts={b.created_at} />, sort: (b) => b.created_at, exp: (b) => new Date(b.created_at).toISOString() },
];

function NewBinding({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const { me } = useApp();
  const [subject, setSubject] = useState('user:');
  const [role, setRole] = useState<string>('analyst');
  // custom roles (WSC-29) bind through the same route as `custom:<id>`; a role the caller cannot see or may not bind is refused by the server
  const customs = useAsync(() => (can(me, 'listRoles') ? allPages(pageOf<CustomRole>('/v2/roles')) : Promise.resolve([] as CustomRole[])), []);
  const [scope, setScope] = useState<'tenant' | 'device_group' | 'business_unit'>('tenant');
  const [scopeId, setScopeId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const valid = /^(user|group):.+/.test(subject) && (scope === 'tenant' || scopeId.trim() !== '');
  const save = async () => {
    setBusy(true); setError(null);
    try { await post('/v2/role-bindings', { subject: subject.trim(), role, scope: { type: scope, id: scope === 'tenant' ? null : scopeId.trim() } }); onSaved(); onClose(); } catch (e) { setError(e); setBusy(false); }
  };
  return (
    <Modal title={ct('access.bind.new')} onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{ct('common.cancel')}</button><button className="btn primary" disabled={busy || !valid} onClick={() => void save()}>{busy ? ct('common.working') : ct('common.create')}</button></>}>
      <Field label={ct('access.bind.subject')}>{(id) => <input id={id} className="input" value={subject} maxLength={200} onChange={(e) => setSubject(e.target.value)} />}</Field>
      <Field label={ct('access.bind.role')}>{(id) => <select id={id} className="input" value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map((r) => <option key={r} value={r}>{r}</option>)}{(customs.data ?? []).map((r) => <option key={r.role_id} value={`custom:${r.role_id}`}>{r.name} ({ct(r.effect === 'deny' ? 'access.role.deny' : 'access.role.allow')})</option>)}</select>}</Field>
      <Field label={ct('access.bind.scope')}>{(id) => <select id={id} className="input" value={scope} onChange={(e) => setScope(e.target.value as typeof scope)}>{(['tenant', 'device_group', 'business_unit'] as const).map((s) => <option key={s} value={s}>{ct(`access.scope.${s}`)}</option>)}</select>}</Field>
      {scope !== 'tenant' && <Field label={ct('access.bind.scope_id')}>{(id) => <input id={id} className="input" value={scopeId} onChange={(e) => setScopeId(e.target.value)} />}</Field>}
      <FailureNotice error={error} />
    </Modal>
  );
}

function RoleForm({ role, onClose, onSaved }: { role: CustomRole | null; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(role?.name ?? '');
  const [effect, setEffect] = useState<'allow' | 'deny'>(role?.effect ?? 'allow');
  const [perms, setPerms] = useState((role?.permissions ?? []).join('\n'));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const list = perms.split(/\s+/).map((p) => p.trim()).filter(Boolean);
  const save = async () => {
    setBusy(true); setError(null);
    try {
      if (role) await api('PUT', `/v2/roles/${encodeURIComponent(role.role_id)}`, { body: { name: name.trim(), effect, permissions: list } });
      else await post('/v2/roles', { name: name.trim(), effect, permissions: list });
      onSaved(); onClose();
    } catch (e) { setError(e); setBusy(false); }
  };
  return (
    <Modal title={role ? `${ct('access.role.edit')}: ${role.name}` : ct('access.role.new')} onClose={onClose}
      footer={<><button className="btn" data-close onClick={onClose}>{ct('common.cancel')}</button><button className="btn primary" disabled={busy || !name.trim() || !list.length} onClick={() => void save()}>{busy ? ct('common.working') : ct('common.save')}</button></>}>
      <Field label={ct('access.role.name')}>{(id) => <input id={id} className="input" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} />}</Field>
      <Field label={ct('access.role.effect')}>{(id) => <select id={id} className="input" value={effect} onChange={(e) => setEffect(e.target.value as typeof effect)}><option value="allow">{ct('access.role.allow')}</option><option value="deny">{ct('access.role.deny')}</option></select>}</Field>
      <Field label={ct('access.role.perms')}>{(id) => <textarea id={id} className="input code" rows={6} value={perms} onChange={(e) => setPerms(e.target.value)} spellCheck={false} />}</Field>
      <FailureNotice error={error} />
    </Modal>
  );
}

export function Access() {
  const { me } = useApp();
  const loc = useLocation();
  const t = params(loc.search).get('tab');
  const tab = t === 'groups' || t === 'roles' || t === 'bindings' ? t : 'users';
  const [n, setN] = useState(0);
  const [newBinding, setNewBinding] = useState(false);
  const [roleForm, setRoleForm] = useState<{ role: CustomRole | null } | null>(null);
  const [delBinding, setDelBinding] = useState<RoleBinding | null>(null);
  const [delRole, setDelRole] = useState<CustomRole | null>(null);
  const canWrite = can(me, 'createRoleBinding');
  const tabs = (['users', 'groups', 'roles', 'bindings'] as const).map((id) => ({ id, label: ct(`access.tab.${id}`) }));
  const derived = (prefix: 'user:' | 'group:') => async () => ({ items: groupBindings(await allPages(pageOf<RoleBinding>('/v2/role-bindings')), prefix), next_cursor: null });
  const subjCols: Col<ReturnType<typeof groupBindings>[number]>[] = [
    { id: 'subject', header: ct('access.col.subject'), primary: true, cell: (r) => <span className="mono">{r.subject}</span>, sort: (r) => r.subject },
    { id: 'roles', header: ct('access.col.roles'), cell: (r) => r.roles.join(', '), sort: (r) => r.roles.join(','), exp: (r) => r.roles.join(' ') },
    { id: 'scopes', header: ct('access.col.scope'), cell: (r) => r.scopes.join('; '), exp: (r) => r.scopes.join('; ') },
  ];
  const addCta = { label: ct('access.empty.cta'), onClick: () => setNewBinding(true) };
  const roleCols: Col<CustomRole>[] = [
    { id: 'name', header: ct('access.role.name'), primary: true, cell: (r) => r.name, sort: (r) => r.name },
    { id: 'effect', header: ct('access.role.effect'), cell: (r) => (r.effect === 'deny' ? ct('access.role.deny') : ct('access.role.allow')), sort: (r) => r.effect },
    { id: 'perms', header: ct('access.role.perms'), cell: (r) => ct('access.role.perm_count', { count: r.permissions.length }), exp: (r) => r.permissions.join(' ') },
    { id: 'updated', header: ct('access.col.created'), cell: (r) => <Time ts={r.updated_at} />, sort: (r) => r.updated_at, exp: (r) => new Date(r.updated_at).toISOString() },
  ];
  return (
    <>
      <PageHeader title={ct('access.title')}>
        {canWrite && tab !== 'roles' && <button className="btn primary" onClick={() => setNewBinding(true)}>{ct('access.bind.new')}</button>}
        {tab === 'roles' && can(me, 'createRole') && <button className="btn primary" onClick={() => setRoleForm({ role: null })}>{ct('access.role.new')}</button>}
      </PageHeader>
      <Tabs tabs={tabs} active={tab} onChange={(x) => navigate(`/access?tab=${x}`, true)} />
      <TabPanel id={tab}>
        {tab === 'users' && <><p className="muted">{ct('access.users.note')}</p><DataList name="users" label={ct('access.tab.users')} columns={subjCols} getKey={(r) => r.subject} role="admin" deps={[n]} load={derived('user:')} empty={{ title: ct('access.empty.title'), cta: addCta }} /></>}
        {tab === 'groups' && <><p className="muted">{ct('access.groups.note')}</p><DataList name="groups" label={ct('access.tab.groups')} columns={subjCols} getKey={(r) => r.subject} role="admin" deps={[n]} load={derived('group:')} empty={{ title: ct('access.empty.title'), cta: addCta }} /></>}
        {tab === 'bindings' && (
          <DataList<RoleBinding> name="role-bindings" label={ct('access.tab.bindings')} columns={[...bindingCols(), ...(canWrite ? [{ id: 'del', header: '', cell: (b: RoleBinding) => <button className="btn sm danger" onClick={() => setDelBinding(b)}>{ct('access.bind.delete')}</button>, exp: () => null } as Col<RoleBinding>] : [])]}
            getKey={(b) => b.binding_id} role="admin" deps={[n]} load={pageOf<RoleBinding>('/v2/role-bindings')} empty={{ title: ct('access.empty.title'), cta: addCta }} />
        )}
        {tab === 'roles' && (
          <>
            <h3 className="section-title">{ct('access.role.builtin')}</h3>
            <ul className="builtin-roles">{ROLES.map((r) => <li key={r}><strong>{r}</strong> <span className="muted">{ct(`role.${r}`)}</span></li>)}</ul>
            <h3 className="section-title">{ct('access.role.custom')}</h3>
            <p className="muted">{ct('access.role.bind_note')}</p>
            <DataList<CustomRole> name="custom-roles" label={ct('access.role.custom')} columns={[...roleCols, ...(can(me, 'deleteRole') ? [{ id: 'del', header: '', cell: (r: CustomRole) => <button className="btn sm danger" onClick={() => setDelRole(r)}>{ct('access.bind.delete')}</button>, exp: () => null } as Col<CustomRole>] : [])]}
              getKey={(r) => r.role_id} role="admin" deps={[n]} load={pageOf<CustomRole>('/v2/roles')} onOpen={can(me, 'updateRole') ? (r) => setRoleForm({ role: r }) : undefined}
              empty={{ title: ct('access.role.none'), cta: { label: ct('access.role.new'), onClick: () => setRoleForm({ role: null }) } }} />
          </>
        )}
      </TabPanel>
      {newBinding && <NewBinding onClose={() => setNewBinding(false)} onSaved={() => setN((x) => x + 1)} />}
      {roleForm && <RoleForm role={roleForm.role} onClose={() => setRoleForm(null)} onSaved={() => setN((x) => x + 1)} />}
      {delBinding && <ConfirmDialog open destructive confirmLabel={ct('access.bind.delete')} title={ct('access.bind.delete_title', { role: delBinding.role, subject: delBinding.subject })} impact={[ct('access.bind.delete_impact'), ct('access.delete_reason_note')]}
        onCancel={() => setDelBinding(null)} onConfirm={async () => { await api('DELETE', `/v2/role-bindings/${encodeURIComponent(delBinding.binding_id)}`); setDelBinding(null); setN((x) => x + 1); }} />}
      {delRole && <ConfirmDialog open destructive confirmLabel={ct('access.bind.delete')} title={ct('access.role.delete_title', { name: delRole.name })} impact={[ct('access.role.delete_impact'), ct('access.delete_reason_note')]}
        onCancel={() => setDelRole(null)} onConfirm={async () => { await api('DELETE', `/v2/roles/${encodeURIComponent(delRole.role_id)}`); setDelRole(null); setN((x) => x + 1); }} />}
    </>
  );
}

export function Tenants() {
  const { me, switchTenant } = useApp();
  const [n, setN] = useState(0);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [region, setRegion] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const cols: Col<Tenant>[] = [
    { id: 'name', header: ct('tenants.col.name'), primary: true, cell: (t) => t.name, sort: (t) => t.name, search: (t) => `${t.name} ${t.tenant_id}` },
    { id: 'region', header: ct('tenants.col.region'), cell: (t) => t.region, sort: (t) => t.region },
    { id: 'plan', header: ct('tenants.col.plan'), cell: (t) => t.plan, sort: (t) => t.plan },
    { id: 'parent', header: ct('tenants.col.parent'), cell: (t) => t.parent_tenant_id ?? '', sort: (t) => t.parent_tenant_id },
    { id: 'switch', header: '', exp: () => null, cell: (t) => t.tenant_id === me.tenant_id ? <span className="muted">{ct('tenants.current')}</span> : <button className="btn sm" onClick={() => void switchTenant(t.tenant_id)}>{ct('tenants.switch')}</button> },
  ];
  const create = async () => {
    setBusy(true); setError(null);
    try { await post('/v2/tenants', { name: name.trim(), region: region.trim() || 'local', parent_tenant_id: null, quotas: {} }); setCreating(false); setN((x) => x + 1); } catch (e) { setError(e); } finally { setBusy(false); }
  };
  return (
    <>
      <PageHeader title={ct('tenants.title')}>{can(me, 'createTenant') && <button className="btn primary" onClick={() => setCreating(true)}>{ct('tenants.new')}</button>}</PageHeader>
      <DataList<Tenant> name="tenants" label={ct('tenants.title')} columns={cols} getKey={(t) => t.tenant_id} role="owner" deps={[n]} load={pageOf<Tenant>('/v2/tenants')}
        empty={{ title: ct('tenants.empty.title'), cta: { label: ct('tenants.empty.cta'), onClick: () => setCreating(true) } }} />
      {creating && (
        <Modal title={ct('tenants.new')} onClose={() => setCreating(false)}
          footer={<><button className="btn" data-close onClick={() => setCreating(false)}>{ct('common.cancel')}</button><button className="btn primary" disabled={busy || !name.trim()} onClick={() => void create()}>{busy ? ct('common.working') : ct('common.create')}</button></>}>
          <Field label={ct('tenants.f.name')}>{(id) => <input id={id} className="input" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label={ct('tenants.f.region')}>{(id) => <input id={id} className="input" value={region} maxLength={32} onChange={(e) => setRegion(e.target.value)} />}</Field>
          <FailureNotice error={error} />
        </Modal>
      )}
    </>
  );
}
