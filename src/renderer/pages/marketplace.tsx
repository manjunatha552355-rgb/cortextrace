// Marketplace screen (item 36): browse and install signed community packs. Packs are data only, verified against
// trusted publisher keys, installed to dry-run first and then promoted by a person.
import { useState } from 'react';
import type { PageProps } from '../App.tsx';
import { invoke, useQuery, fmtAgo } from '../lib.ts';
import { Card, Empty, Drawer, SearchInput, Segmented, mutate, ipcMessage } from '../ui.tsx';
import { t } from '../ui/strings.ts';

const TYPES = [{ id: 'all', label: 'All' }, { id: 'gate_policy', label: 'Gate policies' }, { id: 'detection_rule', label: 'Detection rules' }, { id: 'compliance_mapping', label: 'Compliance mappings' }, { id: 'mcp_reputation', label: 'MCP reputation' }, { id: 'egress_template', label: 'Egress templates' }] as const;
const TYPE_LABEL: Record<string, string> = { gate_policy: 'Gate policy', detection_rule: 'Detection rule', compliance_mapping: 'Compliance mapping', mcp_reputation: 'MCP reputation', egress_template: 'Egress template' };

function ItemDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error } = useQuery<any>('marketplace.item', { item_id: id });
  return (
    <Drawer title={data?.name ?? id} onClose={onClose}>
      {error && <div className="banner warn" role="alert" style={{ margin: 0 }}>{error}</div>}
      {!data && !error && <div className="muted" aria-busy="true">{t('state.loading')}</div>}
      {data && (
        <div className="grid" style={{ gap: 10 }}>
          <div className="kv-list"><span className="dim">Id</span><span className="mono">{data.item_id}</span><span className="dim">Type</span><span>{TYPE_LABEL[data.type]}</span><span className="dim">Version</span><span>{data.version} by {data.author}</span>
            <span className="dim">Mode</span><span>{data.mode}</span><span className="dim">Signed by</span><span className="mono">{data.key_id}</span></div>
          {data.type !== 'compliance_mapping' && <div>Local hits: <strong>{data.hits.detections}</strong> detections, <strong>{data.hits.gate_matches}</strong> gate matches{data.hits.last_detection ? `, last ${fmtAgo(data.hits.last_detection)}` : ''}. No statistics leave this device.</div>}
          <h3 style={{ margin: 0, fontSize: 13 }}>Rule logic</h3>
          <pre className="json">{data.content ?? '(not available)'}</pre>
          {data.tests && (
            <>
              <h3 style={{ margin: 0, fontSize: 13 }}>Examples checked before install</h3>
              <div className="dim">Must match</div><pre className="json">{JSON.stringify(data.tests.positive, null, 2)}</pre>
              <div className="dim">Must not match</div><pre className="json">{JSON.stringify(data.tests.negative, null, 2)}</pre>
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}

export function MarketplacePage(_: PageProps) {
  const [type, setType] = useState<(typeof TYPES)[number]['id']>('all');
  const [search, setSearch] = useState('');
  const { data, error, loading, refetch } = useQuery<any>('marketplace.catalog', { search: search || undefined, type: type === 'all' ? undefined : type }, { interval: 15_000 });
  const [msg, setMsg] = useState<{ text: string; bad?: boolean } | null>(null);
  const [detail, setDetail] = useState<string | null>(null);
  const [src, setSrc] = useState<string | null>(null);
  const [key, setKey] = useState({ public_key: '', label: '' });
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try { const r = await fn(); if (r !== null) setMsg({ text: ok }); } catch (e) { setMsg({ text: ipcMessage(e), bad: true }); } finally { setBusy(false); await refetch(); }
  };
  if (error && !data) return <div className="banner warn" role="alert" style={{ margin: 0 }}>{t('state.error.title')}: {error} <button className="btn sm" onClick={() => void refetch()}>{t('state.error.retry')}</button></div>;
  if (loading && !data) return <div className="muted" aria-busy="true">{t('state.loading')}</div>;
  const noKeys = !data.trusted_keys.length;
  const revoked = data.installed.filter((i: any) => i.status === 'revoked');
  const revokedPacks = [...new Set(revoked.map((i: any) => i.pack_id))];
  return (
    <div className="grid" style={{ gap: 14 }}>
      <div className="banner" role="note" style={{ margin: 0 }}>{t('marketplace.safety')}</div>
      {revokedPacks.map((p) => <div key={String(p)} className="banner warn" role="alert" style={{ margin: 0 }}><strong>{t('marketplace.revoked')}.</strong> {t('marketplace.revoked.banner', { pack: String(p) })}</div>)}
      {noKeys && <div className="banner warn" role="status" style={{ margin: 0 }}>{t('marketplace.no_keys')}</div>}
      {msg && <div className={`banner ${msg.bad ? 'warn' : ''}`} role={msg.bad ? 'alert' : 'status'} style={{ margin: 0 }}>{msg.text}</div>}

      <Card title={t('marketplace.title')} sub={data.index_fetched_at ? `index fetched ${fmtAgo(data.index_fetched_at)}` : 'no index fetched yet'}
        right={<><button className="btn sm" disabled={busy || !data.source_url} onClick={() => void run(() => invoke('marketplace.refresh'), 'Index refreshed and verified.')}>Refresh index</button>
          <button className="btn sm" disabled={busy || noKeys} onClick={() => void run(() => mutate('marketplace.install_file', {}), 'Pack installed to dry-run.')}>Install from file…</button></>}>
        <div className="toolbar">
          <Segmented label="Category" value={type} options={TYPES.map((x) => ({ id: x.id, label: x.label }))} onChange={setType} />
          <div className="grow" /><SearchInput value={search} onChange={setSearch} placeholder="Search packs" />
        </div>
        <label className="dim" htmlFor="mp-src">Source (https URL or local path of a signed index)</label>
        <div className="toolbar">
          <input id="mp-src" className="input grow" value={src ?? data.source_url} placeholder="https://example.org/community-content/index.json" onChange={(e) => setSrc(e.target.value)} />
          <button className="btn sm" disabled={busy || src === null || src === data.source_url} onClick={() => void run(() => mutate('config.update', { patch: { marketplace: { source_url: src!.trim() } } }).then((r) => { setSrc(null); return r; }), 'Source saved.')}>Save source</button>
        </div>
        {!data.packs.length ? <Empty title={data.source_url ? 'No packs in the index' : t('marketplace.empty.title')}>{data.source_url ? 'The index has no packs that match.' : t('marketplace.empty.cta')}.</Empty> : (
          <div className="mp-grid">
            {data.packs.map((p: any) => (
              <section key={p.pack_id} className="card mp-card" data-testid={`pack-${p.pack_id}`}>
                <div><strong>{p.name}</strong> <span className="dim">v{p.version}</span></div>
                <div className="dim" style={{ fontSize: 12 }}>{p.publisher} · {p.license}{p.downloads != null ? ` · ${p.downloads} downloads` : ''}{p.rating != null ? ` · rated ${p.rating}/5` : ''}</div>
                <div>{p.description}</div>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  {p.types.map((x: string) => <span key={x} className="badge">{TYPE_LABEL[x] ?? x}</span>)}
                  {p.url && <span className="badge cstat-met"><span aria-hidden="true">✓</span> {t('marketplace.listed_trusted')}</span>}
                  {p.installed && <span className="badge">{t('marketplace.installed')} v{p.installed_version}</span>}
                  {p.update_available && <span className="badge cstat-partial"><span aria-hidden="true">◐</span> Update to v{p.version}</span>}
                  {p.revoked && <span className="badge cstat-gap"><span aria-hidden="true">✕</span> {t('marketplace.revoked')}</span>}
                </div>
                <div className="toolbar" style={{ marginBottom: 0 }}>
                  {(!p.installed || p.update_available) && !p.revoked && p.url && <button className="btn sm primary" disabled={busy || noKeys} onClick={() => void run(() => mutate('marketplace.install', { pack_id: p.pack_id }), `${p.name} ${p.installed ? 'updated' : 'installed to dry-run'}.`)}>{p.installed ? t('marketplace.update') : t('marketplace.install_dry')}</button>}
                  {p.installed && <button className="btn sm danger" disabled={busy} onClick={() => void run(() => mutate('marketplace.uninstall', { pack_id: p.pack_id }), `${p.name} removed.`)}>{t('marketplace.remove')}</button>}
                </div>
              </section>
            ))}
          </div>
        )}
      </Card>

      <Card title={`${t('marketplace.installed')} items`} flush>
        {!data.installed.length ? <Empty title="Nothing installed">Installed rules appear here with their mode and local hit statistics.</Empty> : (
          <table className="table">
            <thead><tr><th>Item</th><th>Type</th><th>Pack</th><th>Mode</th><th>Updated</th><th /></tr></thead>
            <tbody>{data.installed.map((i: any) => (
              <tr key={i.item_id}>
                <td><strong>{i.name}</strong> <span className="mono dim">{i.item_id}</span></td><td>{TYPE_LABEL[i.type]}</td><td>{i.pack_id} v{i.version}</td>
                <td>{i.status === 'revoked' ? <span className="badge cstat-gap">✕ {t('marketplace.revoked')}</span> : <span className={`badge mode-${i.mode}`}>{i.mode}</span>}</td>
                <td className="dim">{fmtAgo(i.updated_at)}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  <button className="btn sm" onClick={() => setDetail(i.item_id)}>Details</button>
                  {i.status === 'active' && (i.mode === 'dry_run' || i.mode === 'observe') && i.type !== 'compliance_mapping' && <button className="btn sm primary" disabled={busy} onClick={() => void run(() => mutate('marketplace.promote', { item_id: i.item_id }), `${i.name} is now live.`)}>{t('marketplace.promote')}</button>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>

      <Card title={t('marketplace.keys')} sub="a pack is loaded only if signed by one of these keys" flush>
        <table className="table"><thead><tr><th>Key id</th><th>Label</th><th>Source</th></tr></thead>
          <tbody>{data.trusted_keys.map((k: any) => <tr key={k.key_id}><td className="mono">{k.key_id}</td><td>{k.label || '—'}</td><td>{k.pinned ? 'pinned in the app' : 'pinned by an admin'}</td></tr>)}
            {!data.trusted_keys.length && <tr><td colSpan={3} className="dim">None</td></tr>}</tbody></table>
        <div className="toolbar" style={{ padding: 12 }}>
          <input className="input grow" aria-label="Publisher public key (base64)" placeholder="Publisher public key (base64, 44 characters)" value={key.public_key} onChange={(e) => setKey({ ...key, public_key: e.target.value.trim() })} />
          <input className="input" aria-label="Label" placeholder="Label" maxLength={100} value={key.label} onChange={(e) => setKey({ ...key, label: e.target.value })} />
          <button className="btn sm" disabled={busy || key.public_key.length !== 44} onClick={() => void run(() => mutate('marketplace.trust_key', key).then((r) => { setKey({ public_key: '', label: '' }); return r; }), 'Key pinned.')}>{t('marketplace.keys.add')}</button>
        </div>
        <div className="dim" style={{ padding: '0 12px 12px' }}>Confirm the key fingerprint with the publisher over another channel before you trust it. Pinning a key needs the admin role and a reason, and is audited.</div>
      </Card>
      {detail && <ItemDrawer id={detail} onClose={() => setDetail(null)} />}
    </div>
  );
}
