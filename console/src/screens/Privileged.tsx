// Privileged mode (item 75): a per-group, deliberate switch with a capability checklist, the plain-words impact, the device
// count and the notice employees see first. The server needs an owner or admin with a recent sign-in, a reason and a
// notice version; a change reaches devices only in the next signed bundle, and the page says so.
import { useState } from 'react';
import { Card } from '../../../src/renderer/ui/components.tsx';
import { ct, type ConsoleKey } from '../strings.ts';
import { api, get } from '../api.ts';
import { useApp } from '../app-context.tsx';
import { useAsync } from '../hooks.ts';
import { navigate } from '../router.ts';
import { can } from '../vm/permissions.ts';
import type { PrivilegedMode } from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { PageHeader, Pill, StateView, failureState, Skeleton } from '../components/common.tsx';

const CAPS = ['edr', 'device_control', 'dlp_content_inspection', 'isolation', 'ransomware_protection'] as const;
type Cap = (typeof CAPS)[number];

function Editor({ g, onClose, onSaved }: { g: PrivilegedMode; onClose: () => void; onSaved: (g: string) => void }) {
  const [enabled, setEnabled] = useState(g.enabled);
  const [caps, setCaps] = useState<Cap[]>(g.capabilities);
  const [notice, setNotice] = useState(g.notice_version);
  const [covers, setCovers] = useState(false);
  return (
    <ConfirmDialog open destructive={!enabled || g.enabled} title={ct('ep.pm.title_dialog', { group: g.group_id })} confirmLabel={enabled ? ct('ep.pm.confirm_on') : ct('ep.pm.confirm_off')} typedConfirmation={g.group_id}
      impact={[enabled ? ct('ep.pm.impact.on') : ct('ep.pm.impact.off'), ct('ep.pm.bundle_note'), ct('ep.audited')]} onCancel={onClose}
      onConfirm={async (reason) => {
        await api('PUT', `/v2/groups/${encodeURIComponent(g.group_id)}/privileged-mode`, { body: { enabled, capabilities: enabled ? caps : [], notice_version: enabled ? notice.trim() : '', notice_covers_content_inspection: covers, reason } });
        onClose(); onSaved(g.group_id);
      }}>
      <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {ct('ep.pm.enable')}</label>
      {enabled && (
        <>
          <fieldset className="field"><legend>{ct('ep.pm.caps')}</legend>
            {CAPS.map((c) => <label key={c} className="check"><input type="checkbox" checked={caps.includes(c)} onChange={(e) => setCaps(e.target.checked ? [...caps, c] : caps.filter((x) => x !== c))} /> {ct(`ep.cap.${c}` as ConsoleKey)}</label>)}
          </fieldset>
          <div className="field"><label htmlFor="pm-notice">{ct('ep.pm.notice')}</label><input id="pm-notice" className="input" value={notice} maxLength={64} onChange={(e) => setNotice(e.target.value)} /></div>
          {caps.includes('dlp_content_inspection') && <label className="check"><input type="checkbox" checked={covers} onChange={(e) => setCovers(e.target.checked)} /> {ct('ep.pm.covers')}</label>}
        </>
      )}
    </ConfirmDialog>
  );
}

export function Privileged() {
  const { me } = useApp();
  const q = useAsync(() => get<{ items: PrivilegedMode[] }>('/v2/groups/privileged-mode'), []);
  const [edit, setEdit] = useState<PrivilegedMode | null>(null);
  const [note, setNote] = useState<string | null>(null);
  if (q.loading && !q.data) return <><PageHeader title={ct('ep.pm.title')} /><Skeleton /></>;
  if (!q.data) return <><PageHeader title={ct('ep.pm.title')} /><StateView state={failureState(q.error, q.reload, 'analyst')}>{null}</StateView></>;
  const canSet = can(me, 'setPrivilegedMode');
  return (
    <>
      <PageHeader title={ct('ep.pm.title')} />
      <p className="muted">{ct('ep.pm.sub')}</p>
      {note && <p className="notice notice-ok" role="status">{note}</p>}
      {!q.data.items.length ? (
        <StateView state={{ kind: 'empty', title: ct('ep.pm.empty.title'), cta: { label: ct('ep.cta.devices'), onClick: () => navigate('/devices') } }}>{null}</StateView>
      ) : q.data.items.map((g) => (
        <Card key={g.group_id} title={<>{g.group_id} <Pill tone={g.enabled ? 'good' : 'neutral'}>{g.enabled ? ct('ep.pm.on') : ct('ep.pm.off')}</Pill></>}
          right={canSet ? <button className="btn" onClick={() => { setNote(null); setEdit(g); }}>{ct('ep.pm.change')}</button> : undefined}>
          <dl className="kv">
            <div className="kv-row"><dt>{ct('ep.pm.col.devices')}</dt><dd className="num">{g.devices}</dd></div>
            <div className="kv-row"><dt>{ct('ep.pm.col.caps')}</dt><dd>{g.capabilities.length ? g.capabilities.map((c) => ct(`ep.cap.${c}` as ConsoleKey)).join(', ') : ct('common.none')}</dd></div>
            <div className="kv-row"><dt>{ct('ep.pm.col.notice')}</dt><dd>{g.notice_version || ct('common.none')}</dd></div>
            <div className="kv-row"><dt>{ct('ep.pm.col.active')}</dt><dd className="num">{g.active_devices}</dd></div>
            <div className="kv-row"><dt>{ct('ep.pm.col.degraded')}</dt><dd className="num">{g.degraded_devices}</dd></div>
          </dl>
          {g.enabled && g.impact.length > 0 && <ul className="impact">{g.impact.map((i) => <li key={i}>{i}</li>)}</ul>}
        </Card>
      ))}
      <p className="muted">{ct('ep.pm.bundle_note')}</p>
      <p className="muted">{ct('ep.pm.degraded_note')}</p>
      {edit && <Editor g={edit} onClose={() => setEdit(null)} onSaved={(g) => { setNote(ct('ep.pm.saved', { group: g })); q.reload(); }} />}
    </>
  );
}
