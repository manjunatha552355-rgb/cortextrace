// Marketplace screen (item 36): browse and install signed community packs. Packs are data only, verified against
// trusted publisher keys, installed to dry-run first and then promoted by a person.
import { useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo } from '../lib.ts';
import { useUrlChoice, useUrlParam } from '../ui/use-url-param.ts';
import { Card, Empty, Drawer, SearchInput, Segmented, mutate, ipcMessage, queryGate, useConfirm } from '../ui.tsx';
import { t } from '../ui/strings.ts';
import type { StringKey } from '../ui/strings.ts';

const TYPE_IDS = ['all', 'gate_policy', 'detection_rule', 'compliance_mapping', 'mcp_reputation', 'egress_template'] as const;
const TYPE_KEY: Record<string, StringKey> = {
  all: 'pg.marketplace.type_all', gate_policy: 'pg.marketplace.type_gate_policy', detection_rule: 'pg.marketplace.type_detection_rule', compliance_mapping: 'pg.marketplace.type_compliance_mapping',
  mcp_reputation: 'pg.marketplace.type_mcp_reputation', egress_template: 'pg.marketplace.type_egress_template',
};
const typeLabel = (id: string) => (TYPE_KEY[id] ? t(TYPE_KEY[id]!) : id);

function ItemDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery<any>('marketplace.item', { item_id: id });
  const { data } = q;
  return (
    <Drawer title={data?.name ?? id} onClose={onClose}>
      {queryGate(q, 6)}
      {data && (
        <div className="grid" style={{ gap: 10 }}>
          <div className="kv-list"><span className="dim">{t('pg.marketplace.id')}</span><span className="mono">{data.item_id}</span><span className="dim">{t('pg.marketplace.type')}</span><span>{typeLabel(data.type)}</span><span className="dim">{t('pg.marketplace.version')}</span><span>{t('pg.marketplace.version_by', { version: data.version, author: data.author })}</span>
            <span className="dim">{t('pg.marketplace.mode')}</span><span>{data.mode}</span><span className="dim">{t('pg.marketplace.signed_by')}</span><span className="mono">{data.key_id}</span></div>
          {data.type !== 'compliance_mapping' && <div>{t('pg.marketplace.hits', { detections: data.hits.detections, gate: data.hits.gate_matches, last: data.hits.last_detection ? t('pg.marketplace.hits_last', { when: fmtAgo(data.hits.last_detection) }) : '' })}</div>}
          <h3 style={{ margin: 0, fontSize: 13 }}>{t('pg.marketplace.rule_logic')}</h3>
          <pre className="json">{data.content ?? t('pg.marketplace.not_available')}</pre>
          {data.tests && (
            <>
              <h3 style={{ margin: 0, fontSize: 13 }}>{t('pg.marketplace.examples')}</h3>
              <div className="dim">{t('pg.marketplace.must_match')}</div><pre className="json">{JSON.stringify(data.tests.positive, null, 2)}</pre>
              <div className="dim">{t('pg.marketplace.must_not_match')}</div><pre className="json">{JSON.stringify(data.tests.negative, null, 2)}</pre>
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}

export function MarketplacePage(_: PageProps) {
  const confirm = useConfirm();
  const [type, setType] = useUrlChoice<(typeof TYPE_IDS)[number]>('type', TYPE_IDS, 'all');
  const [search, setSearch] = useUrlParam('search');
  const q = useQuery<any>('marketplace.catalog', { search: search || undefined, type: type === 'all' ? undefined : type }, { interval: 15_000 });
  const { data, refetch } = q;
  const [msg, setMsg] = useState<{ text: string; bad?: boolean } | null>(null);
  const [detail, setDetail] = useState<string | null>(null);
  const [src, setSrc] = useState<string | null>(null);
  const [key, setKey] = useState({ public_key: '', label: '' });
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try { const r = await fn(); if (r !== null) setMsg({ text: ok }); } catch (e) { setMsg({ text: ipcMessage(e), bad: true }); } finally { setBusy(false); await refetch(); }
  };
  const gate = queryGate(q, 6);
  if (gate) return gate;
  const noKeys = !data.trusted_keys.length;
  const revoked = data.installed.filter((i: any) => i.status === 'revoked');
  const revokedPacks = [...new Set(revoked.map((i: any) => i.pack_id))];
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="banner" role="note" style={{ margin: 0 }}>{t('marketplace.safety')}</div>
      {revokedPacks.map((p) => <div key={String(p)} className="banner warn" role="alert" style={{ margin: 0 }}><strong>{t('marketplace.revoked')}.</strong> {t('marketplace.revoked.banner', { pack: String(p) })}</div>)}
      {noKeys && <div className="banner warn" role="status" style={{ margin: 0 }}>{t('marketplace.no_keys')}</div>}
      {msg && <div className={`banner ${msg.bad ? 'warn' : ''}`} role={msg.bad ? 'alert' : 'status'} style={{ margin: 0 }}>{msg.text}</div>}

      <Card title={t('marketplace.title')} sub={data.index_fetched_at ? t('pg.marketplace.index_fetched', { when: fmtAgo(data.index_fetched_at) }) : t('pg.marketplace.no_index')}
        right={<><button className="btn sm" disabled={busy || !data.source_url} onClick={() => void run(() => invoke('marketplace.refresh'), t('pg.marketplace.refreshed'))}>{t('pg.marketplace.refresh')}</button>
          <button className="btn sm" disabled={busy || noKeys} onClick={() => void run(() => mutate('marketplace.install_file', {}), t('pg.marketplace.installed_dry'))}>{t('pg.marketplace.install_file')}</button></>}>
        <div className="toolbar">
          <Segmented label={t('pg.marketplace.category')} value={type} options={TYPE_IDS.map((x) => ({ id: x, label: typeLabel(x) }))} onChange={setType} />
          <div className="grow" /><SearchInput value={search} onChange={setSearch} placeholder={t('pg.marketplace.search')} />
        </div>
        <label className="dim" htmlFor="mp-src">{t('pg.marketplace.source_label')}</label>
        <div className="toolbar">
          <input id="mp-src" className="input grow" value={src ?? data.source_url} placeholder="https://example.org/community-content/index.json" onChange={(e) => setSrc(e.target.value)} />
          <button className="btn sm" disabled={busy || src === null || src === data.source_url} onClick={() => void run(() => mutate('config.update', { patch: { marketplace: { source_url: src!.trim() } } }).then((r) => { setSrc(null); return r; }), t('pg.marketplace.source_saved'))}>{t('pg.marketplace.save_source')}</button>
        </div>
        {!data.packs.length ? (
          <Empty title={data.source_url ? t('pg.marketplace.no_packs') : t('marketplace.empty.title')}>
            <p>{data.source_url ? t('pg.marketplace.no_packs_hint') : t('marketplace.empty.cta')}</p>
            {data.source_url
              ? <button className="btn primary" disabled={busy} onClick={() => void run(() => invoke('marketplace.refresh'), t('pg.marketplace.refreshed'))}>{t('pg.marketplace.refresh')}</button>
              : <button className="btn primary" disabled={busy || noKeys} onClick={() => void run(() => mutate('marketplace.install_file', {}), t('pg.marketplace.installed_dry'))}>{t('pg.marketplace.install_file')}</button>}
          </Empty>
        ) : (
          <div className="mp-grid">
            {data.packs.map((p: any) => (
              <section key={p.pack_id} className="card mp-card" data-testid={`pack-${p.pack_id}`}>
                <div><strong>{p.name}</strong> <span className="dim">v{p.version}</span></div>
                <div className="dim" style={{ fontSize: 12 }}>{p.publisher} · {p.license}{p.downloads != null ? ` · ${t('pg.marketplace.downloads', { n: p.downloads })}` : ''}{p.rating != null ? ` · ${t('pg.marketplace.rated', { n: p.rating })}` : ''}</div>
                <div>{p.description}</div>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  {p.types.map((x: string) => <span key={x} className="badge">{typeLabel(x)}</span>)}
                  {p.url && <span className="badge cstat-met"><span aria-hidden="true">✓</span> {t('marketplace.listed_trusted')}</span>}
                  {p.installed && <span className="badge">{t('marketplace.installed')} v{p.installed_version}</span>}
                  {p.update_available && <span className="badge cstat-partial"><span aria-hidden="true">◐</span> {t('pg.marketplace.update_to', { version: p.version })}</span>}
                  {p.revoked && <span className="badge cstat-gap"><span aria-hidden="true">✕</span> {t('marketplace.revoked')}</span>}
                </div>
                <div className="toolbar" style={{ marginBottom: 0 }}>
                  {(!p.installed || p.update_available) && !p.revoked && p.url && <button className="btn sm primary" disabled={busy || noKeys} onClick={async () => {
                    // an update can narrow an enforced policy, which is a weakening change: it needs a reason
                    let reason: string | undefined;
                    if (p.installed) {
                      const r = await confirm.ask({ title: t('pg.marketplace.update_title', { name: p.name }), impact: [t('pg.marketplace.update_impact')], reasonRequired: true, destructive: false, confirmLabel: t('marketplace.update') });
                      if (r == null) return;
                      reason = r;
                    }
                    void run(() => mutate('marketplace.install', { pack_id: p.pack_id, reason }), t(p.installed ? 'pg.marketplace.updated_msg' : 'pg.marketplace.installed_pack', { name: p.name }));
                  }}>{p.installed ? t('marketplace.update') : t('marketplace.install_dry')}</button>}
                  {p.installed && <button className="btn sm danger" disabled={busy} onClick={async () => {
                    const reason = await confirm.ask({ title: t('pg.marketplace.remove_title', { name: p.name }), impact: [t('pg.marketplace.remove_impact')], typedConfirmation: 'REMOVE', reasonRequired: true, destructive: true, confirmLabel: t('confirm.remove') });
                    if (reason != null) void run(() => mutate('marketplace.uninstall', { pack_id: p.pack_id, reason }), t('pg.marketplace.removed', { name: p.name }));
                  }}>{t('marketplace.remove')}</button>}
                </div>
              </section>
            ))}
          </div>
        )}
      </Card>

      <Card title={t('pg.marketplace.installed_items')} flush>
        {!data.installed.length ? (
          <Empty title={t('pg.marketplace.nothing_installed')}>
            <p>{t('pg.marketplace.nothing_installed_hint')}</p>
            <button className="btn primary" disabled={busy || noKeys} onClick={() => void run(() => mutate('marketplace.install_file', {}), t('pg.marketplace.installed_dry'))}>{t('pg.marketplace.install_file')}</button>
          </Empty>
        ) : (
          <table className="table">
            <thead><tr><th>{t('pg.marketplace.item')}</th><th>{t('pg.marketplace.type')}</th><th>{t('pg.marketplace.pack')}</th><th>{t('pg.marketplace.mode')}</th><th>{t('pg.marketplace.updated')}</th><th><span className="sr-only">{t('table.actions')}</span></th></tr></thead>
            <tbody>{data.installed.map((i: any) => (
              <tr key={i.item_id}>
                <td><strong>{i.name}</strong> <span className="mono dim">{i.item_id}</span></td><td>{typeLabel(i.type)}</td><td>{i.pack_id} v{i.version}</td>
                <td>{i.status === 'revoked' ? <span className="badge cstat-gap">✕ {t('marketplace.revoked')}</span> : <span className={`badge mode-${i.mode}`}>{i.mode}</span>}</td>
                <td className="dim">{fmtAgo(i.updated_at)}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  <button className="btn sm" onClick={() => setDetail(i.item_id)}>{t('pg.marketplace.details')}</button>
                  {i.status === 'active' && (i.mode === 'dry_run' || i.mode === 'observe') && i.type !== 'compliance_mapping' && <button className="btn sm primary" disabled={busy} onClick={async () => {
                    const reason = await confirm.ask({ title: t('pg.marketplace.promote_title', { name: i.name }), impact: [t('pg.marketplace.promote_impact')], typedConfirmation: 'PROMOTE', reasonRequired: true, destructive: true, confirmLabel: t('marketplace.promote') });
                    if (reason != null) void run(() => mutate('marketplace.promote', { item_id: i.item_id, reason }), t('pg.marketplace.now_live', { name: i.name }));
                  }}>{t('marketplace.promote')}</button>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>

      <Card title={t('marketplace.keys')} sub={t('pg.marketplace.keys_sub')} flush>
        <table className="table"><thead><tr><th>{t('pg.marketplace.key_id')}</th><th>{t('pg.marketplace.label')}</th><th>{t('pg.marketplace.source')}</th></tr></thead>
          <tbody>{data.trusted_keys.map((k: any) => <tr key={k.key_id}><td className="mono">{k.key_id}</td><td>{k.label || '—'}</td><td>{k.pinned ? t('pg.marketplace.pinned_app') : t('pg.marketplace.pinned_admin')}</td></tr>)}
            {!data.trusted_keys.length && <tr><td colSpan={3} className="dim">{t('pg.marketplace.none')}</td></tr>}</tbody></table>
        <div className="toolbar" style={{ padding: 12 }}>
          <input className="input grow" aria-label={t('pg.marketplace.key_aria')} placeholder={t('pg.marketplace.key_placeholder')} value={key.public_key} onChange={(e) => setKey({ ...key, public_key: e.target.value.trim() })} />
          <input className="input" aria-label={t('pg.marketplace.label')} placeholder={t('pg.marketplace.label')} maxLength={100} value={key.label} onChange={(e) => setKey({ ...key, label: e.target.value })} />
          <button className="btn sm" disabled={busy || key.public_key.length !== 44} onClick={async () => {
            const reason = await confirm.ask({ title: t('pg.marketplace.trust_title'), impact: [t('pg.marketplace.trust_impact')], typedConfirmation: 'TRUST', reasonRequired: true, destructive: true, confirmLabel: t('marketplace.keys.add') });
            if (reason != null) void run(() => mutate('marketplace.trust_key', { ...key, reason }).then((r) => { setKey({ public_key: '', label: '' }); return r; }), t('pg.marketplace.key_pinned'));
          }}>{t('marketplace.keys.add')}</button>
        </div>
        <div className="dim" style={{ padding: '0 12px 12px' }}>{t('pg.marketplace.trust_note')}</div>
      </Card>
      {detail && <ItemDrawer id={detail} onClose={() => setDetail(null)} />}
      {confirm.dialog}
    </div>
  );
}
