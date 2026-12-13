// Report branding and scheduled delivery (item 61). Settings live in config `reports.*`; the engine runs the schedules.
// Adding a delivery folder is a weakening change: the main process asks for a reason (mutate) and audits it.
import { useState } from 'react';
import { useQuery } from '../lib.ts';
import { Card, Skeleton, StateView, mutate, ipcMessage, useConfirm, t, supportId, resolveBranding, contrastRatio, readableOn, textAccent, LOGO_MAX_CHARS, REPORT_TYPES, type StringKey } from '../ui.tsx';

const CADENCES = ['daily', 'weekly', 'monthly'] as const;
const FORMATS = ['html', 'pptx', 'md', 'csv'] as const;
interface Sched { id: string; type: string; cadence: (typeof CADENCES)[number]; hour: number; formats: (typeof FORMATS)[number][]; folder: string; enabled: boolean }

export function ReportSettings() {
  const cfg = useQuery<any>('config.get', null, {});
  const confirm = useConfirm();
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [accent, setAccent] = useState<string | null>(null);
  const [logo, setLogo] = useState<string | null | undefined>(undefined);
  const [logoError, setLogoError] = useState(false);
  const [form, setForm] = useState<{ type: string; cadence: Sched['cadence']; hour: number; formats: Sched['formats']; folder: string }>({ type: 'weekly', cadence: 'weekly', hour: 7, formats: ['pptx'], folder: '' });

  if (cfg.error && !cfg.data) return <StateView state={{ kind: 'error', message: cfg.error, support_id: supportId(cfg.error), onRetry: cfg.refetch }}>{null}</StateView>;
  if (!cfg.data) return <Skeleton rows={4} />;
  const rep = cfg.data.config.reports as { branding: { accent: string; logo_data_url: string | null }; schedules: Sched[] };
  const curAccent = accent ?? rep.branding.accent, curLogo = logo === undefined ? rep.branding.logo_data_url : logo;
  const brand = resolveBranding({ accent: curAccent, logo_data_url: curLogo });
  const on = readableOn(brand.accent), head = textAccent(brand.accent);
  const save = async (patch: unknown, reason?: string) => {
    try { await mutate('config.update', { patch: patch as Record<string, unknown>, ...(reason ? { reason } : {}) }); setError(null); await cfg.refetch(); return true; } catch (e) { setError(ipcMessage(e)); return false; }
  };
  const onLogo = (f: File | undefined) => {
    if (!f) return;
    const r = new FileReader();
    r.onload = () => { const url = String(r.result); if (url.length <= LOGO_MAX_CHARS && resolveBranding({ logo_data_url: url }).logo) { setLogo(url); setLogoError(false); } else setLogoError(true); };
    r.readAsDataURL(f);
  };
  const addSchedule = async () => {
    const folder = form.folder.trim();
    const reason = await confirm.ask({ title: t('report.sched_add_title'), impact: [t('report.sched_add_impact', { folder })], confirmLabel: t('report.sched_add'), reasonRequired: true, destructive: false });
    if (reason == null) return;
    const id = `${form.type}-${form.cadence}-${Date.now().toString(36)}`;
    if (await save({ reports: { schedules: [...rep.schedules, { id, ...form, folder, enabled: true }] } }, reason)) setForm({ ...form, folder: '' });
  };
  const remove = async (s: Sched) => {
    const reason = await confirm.ask({ title: t('report.sched_remove_title'), impact: [t('report.sched_remove_impact', { folder: s.folder })], confirmLabel: t('report.sched_remove'), destructive: true, reasonRequired: true });
    if (reason != null) await save({ reports: { schedules: rep.schedules.filter((x) => x.id !== s.id) } }, reason);
  };
  const label = (k: string) => t(`report.${k}` as StringKey);
  return (
    <>
      {confirm.dialog}
      {error && <div className="banner warn" role="alert">{t('report.sched_error', { error })}</div>}
      <Card title={t('report.branding')} sub={t('report.branding_sub')}>
        <div className="grid" style={{ gap: 10 }}>
          <label>{t('report.accent')} <input type="color" className="input" value={brand.accent} onChange={(e) => { setAccent(e.target.value); setSaved(false); }} /> <span className="mono">{brand.accent}</span></label>
          <div role="group" aria-label={t('report.contrast_title')}>
            <div style={{ background: brand.accent, color: on, padding: '6px 10px', borderRadius: 4 }}>{t('report.contrast_band', { colour: t(on === '#000000' ? 'report.black' : 'report.white'), ratio: contrastRatio(brand.accent, on).toFixed(1) })}</div>
            <p className="dim" style={{ margin: '6px 0 0' }}>{t('report.contrast_head', { hex: head, ratio: contrastRatio(head, '#ffffff').toFixed(1) })}</p>
          </div>
          <label>{t('report.logo')} <input type="file" accept="image/png,image/jpeg" onChange={(e) => onLogo(e.target.files?.[0])} /></label>
          {logoError && <div className="banner warn" role="alert">{t('report.logo_bad')}</div>}
          {brand.logo ? <div><img alt={t('report.logo_alt')} src={curLogo!} style={{ maxHeight: 48, background: '#fff' }} /> <button className="btn sm" onClick={() => { setLogo(null); setSaved(false); }}>{t('report.logo_remove')}</button></div> : <p className="dim" style={{ margin: 0 }}>{t('report.logo_none')}</p>}
          <div><button className="btn sm primary" onClick={async () => { if (await save({ reports: { branding: { accent: brand.accent, logo_data_url: brand.logo ? curLogo : null } } })) { setSaved(true); setAccent(null); setLogo(undefined); } }}>{t('report.branding_save')}</button> {saved && <span role="status" className="dim">{t('report.branding_saved')}</span>}</div>
        </div>
      </Card>
      <Card title={t('report.schedules')} sub={t('report.schedules_sub')}>
        {rep.schedules.length === 0 ? <p className="dim">{t('report.schedules_none')}</p> : (
          <ul style={{ paddingLeft: 18 }}>{rep.schedules.map((s) => (
            <li key={s.id}>{t('report.sched_summary', { type: REPORT_TYPES.find((x) => x.id === s.type)?.label ?? s.type, cadence: label(`cad_${s.cadence}`), hour: s.hour, formats: s.formats.map((f) => label(`fmt_${f}`)).join(', ') })} <span className="mono dim">{s.folder}</span>{!s.enabled && <> <span className="badge">{t('report.sched_disabled')}</span></>} <button className="btn sm" onClick={() => void remove(s)}>{t('report.sched_remove')}</button></li>
          ))}</ul>
        )}
        <form className="grid" style={{ gap: 8 }} onSubmit={(e) => { e.preventDefault(); if (form.folder.trim() && form.formats.length) void addSchedule(); }}>
          <label>{t('report.sched_type')} <select className="input" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>{REPORT_TYPES.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}</select></label>
          <label>{t('report.sched_cadence')} <select className="input" value={form.cadence} onChange={(e) => setForm({ ...form, cadence: e.target.value as Sched['cadence'] })}>{CADENCES.map((c) => <option key={c} value={c}>{label(`cad_${c}`)}</option>)}</select></label>
          <label>{t('report.sched_hour')} <input className="input num" type="number" min={0} max={23} value={form.hour} onChange={(e) => setForm({ ...form, hour: Math.max(0, Math.min(23, Math.round(Number(e.target.value) || 0))) })} /></label>
          <fieldset><legend>{t('report.sched_formats')}</legend>{FORMATS.map((f) => <label key={f} style={{ marginRight: 10 }}><input type="checkbox" checked={form.formats.includes(f)} onChange={(e) => setForm({ ...form, formats: e.target.checked ? [...form.formats, f] : form.formats.filter((x) => x !== f) })} /> {label(`fmt_${f}`)}</label>)}</fieldset>
          <label>{t('report.sched_folder')} <input className="input" style={{ width: '100%' }} value={form.folder} placeholder={t('report.sched_folder_ph')} onChange={(e) => setForm({ ...form, folder: e.target.value })} required /></label>
          <div><button type="submit" className="btn sm primary" disabled={!form.folder.trim() || !form.formats.length}>{t('report.sched_add')}</button></div>
        </form>
      </Card>
    </>
  );
}
