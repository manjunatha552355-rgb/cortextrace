// Rule pack marketplace (item 36): fetch a signed index, verify packs against PINNED keys, install as data only.
// Fail closed: an unsigned, tampered, untrusted-key, revoked or downgraded pack is never loaded. A pack can only add
// detection and policy content; anything that would weaken existing protection goes through checkChange (admin + reason).
import { readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stringify as yamlStringify } from 'yaml';
import type { Engine } from '../core/engine.ts';
import { HttpError } from '../core/engine.ts';
import { checkChange, SYSTEM_CHANGE, type ChangeContext } from '../core/config.ts';
import { validateMappingText, type Mapping } from '../compliance/frameworks.ts';
import { pinnedPublisherKeys } from './release-key.ts';
import { keyIdOf, type PublicKeyRef } from '../core/signed-docs.ts';
import { parseEgressTemplate, installedId, parseSignedFile, semverCmp, verifyIndexFile, verifyPackFile, MAX_PACK_BYTES, type CompiledItem, type EgressTemplate, type PackIndex, type RulePack } from './pack.ts';

type Row = Record<string, any>;
/**
 * Keys pinned in the app itself. The project's release key is pinned in src/marketplace/release-key.ts at release time (docs/V2_MANUAL_CHECKS.md);
 * until then only keys an admin pins in `marketplace.trusted_keys` (a weakening change) are trusted.
 */
const GATE_TYPES = ['gate_policy', 'mcp_reputation'];
const isGate = (t: string) => GATE_TYPES.includes(t);

const FETCH_TIMEOUT_MS = 15_000;
const POLICY_ROLES = new Set(['owner', 'admin', 'policy_admin']);

/** Same person, applied after this service made the admin + reason decision itself (config would otherwise re-ask for removals of dry-run rules). */
const applyAs = (ctx: ChangeContext): ChangeContext => ({ actor: { type: 'system', id: ctx.actor.id, role: ctx.actor.role, via: 'marketplace' }, reason: ctx.reason ?? null });
const ruleShape = (p: { event_types: unknown; agent_types: unknown; conditions: unknown; severity: unknown }) => JSON.stringify([p.event_types, p.agent_types, p.conditions, p.severity]);

export interface InstalledItem { item_id: string; pack_id: string; item_ref: string; type: string; name: string; version: string; author: string; key_id: string; sha256: string; mode: string; status: string; installed_at: number; updated_at: number }

export class MarketplaceService {
  private engine: Engine;
  constructor(engine: Engine) { this.engine = engine; }
  private get db() { return this.engine.store.db; }

  trustedKeys(): (PublicKeyRef & { label: string; pinned: boolean })[] {
    return [
      ...pinnedPublisherKeys().map((k) => ({ ...k, label: 'CorteXtrace project', pinned: true })),
      ...this.engine.cfg().marketplace.trusted_keys.map((k) => ({ key_id: k.key_id, public_key: k.public_key, label: k.label, pinned: false })),
    ].filter((k) => keyIdOf(k.public_key) === k.key_id);
  }
  /** The pinned key equal to the one a file names, or null. A file's own claim is never trusted by itself. */
  private trusted(k: PublicKeyRef) { return this.trustedKeys().find((t) => t.key_id === k.key_id && t.public_key === k.public_key) ?? null; }

  // ---------- fetching ----------
  private async fetchText(source: string, max: number, base?: string): Promise<{ text: string; location: string }> {
    let loc = source;
    if (base && !/^[a-z][a-z0-9+.-]*:/i.test(source) && !/^[A-Za-z]:[\\/]/.test(source) && !source.startsWith('/')) {
      loc = /^https?:\/\//i.test(base) ? new URL(source, base).toString() : resolve(dirname(base), source);
    } else if (base && /^https?:\/\//i.test(source) && (!/^https?:\/\//i.test(base) || new URL(source).origin !== new URL(base).origin)) {
      throw new HttpError(422, 'pack URLs must be on the same origin as the index');
    }
    if (/^https?:\/\//i.test(loc)) {
      const u = new URL(loc);
      const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
      if (u.protocol !== 'https:' && !loopback) throw new HttpError(422, 'the marketplace source must use https');
      const r = await fetch(loc, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), redirect: 'error', headers: { accept: 'application/json' } });
      if (!r.ok) throw new HttpError(502, `source answered ${r.status}`);
      const buf = Buffer.from(await r.arrayBuffer());
      if (buf.length > max) throw new HttpError(413, 'source file too large');
      return { text: buf.toString('utf8'), location: loc };
    }
    const path = loc.startsWith('file:') ? fileURLToPath(loc) : loc;
    const st = statSync(path);
    if (!st.isFile() || st.size > max) throw new HttpError(422, 'source is not a regular file within the size limit');
    return { text: readFileSync(path, 'utf8'), location: path };
  }

  /** Fetches and verifies the index, applies revocations, optionally auto-updates. Never runs unless a source is set. */
  async refresh(): Promise<{ packs: number; revoked_now: string[]; updated: string[]; skipped: string[] }> {
    const src = this.engine.cfg().marketplace.source_url.trim();
    if (!src) throw new HttpError(409, 'no marketplace source is configured (marketplace.source_url)');
    const { text, location } = await this.fetchText(src, MAX_PACK_BYTES * 4);
    if (this.engine.stopped) throw new HttpError(503, 'shutting down');
    const parsed = parseSignedFile(text);
    if (!parsed.ok) throw new HttpError(422, `index refused: ${parsed.reason}`);
    const key = this.trusted(parsed.file.publisher_key);
    if (!key) throw new HttpError(403, `index refused: signing key ${parsed.file.publisher_key.key_id} is not trusted`);
    const v = verifyIndexFile(parsed.file, key);
    if (!v.ok) throw new HttpError(422, `index refused: ${v.reason}`);
    const prev = this.db.prepare('SELECT * FROM ws_i_pack_index WHERE id = 1').get() as Row | undefined;
    if (prev && prev.key_id === key.key_id && JSON.parse(prev.body).generated_at > v.index.generated_at) throw new HttpError(409, 'index refused: older than the one already seen (rollback)');
    this.db.prepare('INSERT OR REPLACE INTO ws_i_pack_index (id, fetched_at, source, key_id, sha256, body) VALUES (1,?,?,?,?,?)').run(Date.now(), location, key.key_id, parsed.file.envelope.sha256, JSON.stringify(v.index));
    const revoked_now = this.applyRevocations(v.index, key.key_id);
    const updated: string[] = [], skipped: string[] = [];
    if (this.engine.cfg().marketplace.auto_update) {
      for (const inst of this.installedPacks()) {
        const entry = v.index.packs.find((p) => p.pack_id === inst.pack_id);
        if (!entry || semverCmp(entry.version, inst.version) <= 0 || this.isRevoked(entry.pack_id, entry.version)) continue;
        try { await this.installFromIndex(inst.pack_id, { ...SYSTEM_CHANGE, actor: { ...SYSTEM_CHANGE.actor, id: 'marketplace-auto-update' } }, true); updated.push(inst.pack_id); } catch (e) { skipped.push(`${inst.pack_id}: ${(e as Error).message}`); }
      }
    }
    return { packs: v.index.packs.length, revoked_now, updated, skipped };
  }

  index(): PackIndex | null {
    const r = this.db.prepare('SELECT body FROM ws_i_pack_index WHERE id = 1').get() as Row | undefined;
    return r ? JSON.parse(r.body) : null;
  }

  /** Browse: index entries merged with install state, local hit statistics and update notices. */
  catalog(q: { search?: string; type?: string } = {}) {
    const idx = this.index();
    const inst = new Map(this.installedPacks().map((p) => [p.pack_id, p]));
    const s = q.search?.toLowerCase();
    const entries = (idx?.packs ?? []).filter((p) => (!q.type || p.types.includes(q.type as never)) && (!s || `${p.name} ${p.description} ${p.publisher} ${p.pack_id}`.toLowerCase().includes(s)));
    const known = new Set(entries.map((e) => e.pack_id));
    const rows = entries.map((e) => {
      const i = inst.get(e.pack_id);
      return { ...e, installed_version: i?.version ?? null, update_available: !!i && semverCmp(e.version, i.version) > 0, revoked: this.isRevoked(e.pack_id, e.version), verified: this.trustedKeys().length > 0, installed: !!i };
    });
    // installed packs that the current index does not list (sideloaded files, removed upstream) stay visible
    for (const i of inst.values()) if (!known.has(i.pack_id) && !q.search && !q.type) rows.push({ pack_id: i.pack_id, version: i.version, name: i.name, description: '', publisher: i.author, license: 'Apache-2.0', types: [...i.types], url: '', sha256: i.sha256, installed_version: i.version, update_available: false, revoked: i.status === 'revoked', verified: true, installed: true } as never);
    return { source: this.engine.cfg().marketplace.source_url, index_fetched_at: (this.db.prepare('SELECT fetched_at f FROM ws_i_pack_index').get() as Row | undefined)?.f ?? null, packs: rows };
  }

  installedPacks() {
    const items = this.items();
    const m = new Map<string, { pack_id: string; version: string; name: string; author: string; key_id: string; sha256: string; status: string; types: Set<string>; items: InstalledItem[] }>();
    for (const i of items) {
      const e = m.get(i.pack_id) ?? { pack_id: i.pack_id, version: i.version, name: i.pack_id, author: i.author, key_id: i.key_id, sha256: i.sha256, status: i.status, types: new Set<string>(), items: [] };
      e.types.add(i.type); e.items.push(i); m.set(i.pack_id, e);
    }
    return [...m.values()];
  }

  items(): InstalledItem[] { return this.db.prepare('SELECT item_id, pack_id, item_ref, type, name, version, author, key_id, sha256, mode, status, installed_at, updated_at FROM ws_i_marketplace_items ORDER BY pack_id, item_ref').all() as unknown as InstalledItem[]; }

  /** Item detail with rule logic and examples (read from the installed content). */
  item(id: string) {
    const r = this.db.prepare('SELECT * FROM ws_i_marketplace_items WHERE item_id = ?').get(id) as Row | undefined;
    if (!r) throw new HttpError(404, 'item not found');
    let content: string | null = r.type === 'compliance_mapping' ? r.content : null;
    let tests: unknown = null;
    if (isGate(r.type)) content = this.engine.policies.version(id)?.yaml ?? null;
    if (r.type === 'detection_rule') content = JSON.stringify(this.engine.cfg().policies.find((p) => p.id === id) ?? null, null, 2);
    try { tests = r.type === 'compliance_mapping' ? null : JSON.parse(String(r.content ?? 'null'))?.tests ?? null; } catch { tests = null; }
    return { ...r, content, tests, hits: this.hits(id) };
  }

  private hits(id: string) {
    const rule = `policy.${id}`;
    const g = this.db.prepare('SELECT COUNT(*) n FROM gate_decisions WHERE policy_ids LIKE ?').get(`%"${id}"%`) as Row;
    const d = this.db.prepare('SELECT COUNT(*) n, MAX(ts) last FROM detections WHERE rule_id = ?').get(rule) as Row;
    return { detections: d.n as number, gate_matches: g.n as number, last_detection: (d.last as number | null) ?? null };
  }

  activeMappings(): { mapping: Mapping; item_id: string }[] {
    const out: { mapping: Mapping; item_id: string }[] = [];
    for (const r of this.db.prepare("SELECT item_id, content FROM ws_i_marketplace_items WHERE type = 'compliance_mapping' AND status = 'active'").all() as Row[]) {
      const m = validateMappingText(String(r.content));
      if (m.mapping) out.push({ mapping: m.mapping, item_id: r.item_id });
    }
    return out;
  }

  isRevoked(packId: string, version: string) { return !!this.db.prepare('SELECT 1 FROM ws_i_pack_revocations WHERE pack_id = ? AND version = ?').get(packId, version); }

  // ---------- install ----------
  async installFromIndex(packId: string, ctx: ChangeContext, auto = false) {
    const idx = this.index();
    const entry = idx?.packs.find((p) => p.pack_id === packId);
    if (!entry) throw new HttpError(404, 'pack is not in the current index (refresh the index first)');
    const { text } = await this.fetchText(entry.url, MAX_PACK_BYTES * 2, (this.db.prepare('SELECT source FROM ws_i_pack_index').get() as Row | undefined)?.source);
    if (this.engine.stopped) throw new HttpError(503, 'shutting down');
    return this.install(text, ctx, { expect_sha256: entry.sha256, expect_version: entry.version, auto });
  }

  /** Install (or update) from the text of a signed pack file. Every check runs before any state changes. */
  install(fileText: string, ctx: ChangeContext, opts: { expect_sha256?: string; expect_version?: string; auto?: boolean } = {}) {
    if (!opts.auto && !(ctx.actor.type !== 'system' && ctx.actor.role && POLICY_ROLES.has(ctx.actor.role))) throw new HttpError(403, 'installing rule packs needs the policy_admin or admin role');
    const parsed = parseSignedFile(fileText);
    if (!parsed.ok) throw new HttpError(422, `pack refused: ${parsed.reason}`);
    const key = this.trusted(parsed.file.publisher_key);
    if (!key) throw new HttpError(403, `pack refused: it is signed by ${parsed.file.publisher_key.key_id}, which is not a trusted publisher key (pin it in marketplace.trusted_keys first)`);
    const chk = verifyPackFile(parsed.file, key);
    if (!chk.ok || !chk.pack) throw new HttpError(422, `pack refused: ${chk.errors.slice(0, 5).join('; ')}`);
    const pack = chk.pack;
    const sha = chk.sha256!;
    if (opts.expect_sha256 && opts.expect_sha256 !== sha) throw new HttpError(422, 'pack refused: it does not match the SHA-256 pinned by the index');
    if (opts.expect_version && opts.expect_version !== pack.version) throw new HttpError(422, 'pack refused: version differs from the index entry');
    if (this.isRevoked(pack.pack_id, pack.version)) throw new HttpError(409, `pack refused: ${pack.pack_id} ${pack.version} was revoked`);
    const seen = this.db.prepare('SELECT * FROM ws_i_pack_seen WHERE pack_id = ?').get(pack.pack_id) as Row | undefined;
    if (seen) {
      if (seen.key_id !== key.key_id) throw new HttpError(409, `pack refused: ${pack.pack_id} was first installed from key ${seen.key_id}; a different key cannot take it over`);
      if (semverCmp(pack.version, seen.max_version) < 0) throw new HttpError(409, `downgrade refused: ${pack.version} is older than ${seen.max_version} already seen`);
    }
    const current = this.items().filter((i) => i.pack_id === pack.pack_id && i.status !== 'removed');
    if (current.length && current[0]!.version === pack.version && current[0]!.sha256 !== sha) throw new HttpError(409, 'pack refused: same version but different content');
    const mapping = chk.items.filter((c) => c.item.type === 'compliance_mapping');
    for (const c of mapping) {
      const fw = validateMappingText(c.item.content).mapping?.framework;
      if (!fw || this.engine.compliance.mappings().some((m) => m.mapping.framework === fw && m.source === 'builtin')) throw new HttpError(422, `pack refused: item ${c.item.id} would replace a built-in framework mapping`);
    }
    // what would weaken existing protection when this pack replaces the installed version
    const weak: string[] = [];
    const newIds = new Set(chk.items.map((c) => c.installed_id));
    for (const old of current) {
      if (newIds.has(old.item_id)) continue;
      if (isGate(old.type) && old.mode === 'enforce') weak.push(`remove enforced policy ${old.item_id}`);
      if (old.type === 'detection_rule' && old.mode !== 'observe') weak.push(`remove active detection rule ${old.item_id}`);
      if (old.type === 'egress_template' && old.mode === 'live') weak.push(`remove live egress template ${old.item_id}`);
    }
    for (const c of chk.items) if (c.gate) weak.push(...this.engine.policies.weakenings(this.gateFor(c, pack, current)));
    // an active (alert) detection rule whose logic changes is replaced by the new version in dry-run: protection drops until promoted
    const changedActive = new Set<string>();
    for (const c of chk.items) {
      const old = this.engine.cfg().policies.find((p) => p.id === c.installed_id);
      if (c.detection && old && old.mode !== 'observe' && ruleShape(old) !== ruleShape(c.detection)) { changedActive.add(c.installed_id); weak.push(`replace active detection rule ${c.installed_id} with a changed version (it restarts in dry-run)`); }
    }
    if (opts.auto && weak.length) throw new HttpError(409, `update needs a person: ${weak.join('; ')}`);
    checkChange(ctx, weak);

    // apply
    this.engine.audit.append({
      actor: ctx.actor, action: current.length ? 'marketplace.pack_updated' : 'marketplace.pack_installed', category: weak.length ? 'protection' : 'policy', target: pack.pack_id, subject: pack.pack_id,
      before: current.length ? { version: current[0]!.version, sha256: current[0]!.sha256 } : null, after: { version: pack.version, sha256: sha, key_id: key.key_id, items: chk.items.map((c) => c.installed_id), weakens: weak }, reason: ctx.reason ?? 'rule pack install',
    });
    const now = Date.now();
    const author = `pack:${pack.pack_id}@${pack.version}`;
    const byId = new Map(current.map((i) => [i.item_id, i]));
    // gate policies: one version per policy, new items start in dry-run, existing ones keep their mode
    const gate = chk.items.filter((c) => c.gate);
    if (gate.length) {
      for (const c of gate) {
        const gp = this.gateFor(c, pack, current);
        this.engine.policies.save([gp], (p) => yamlStringify(p), `${author}`, author);
      }
    }
    for (const old of current) if (!newIds.has(old.item_id)) this.removeItem(old, ctx);
    // detection rules: observe first
    const det = chk.items.filter((c) => c.detection);
    if (det.length || current.some((i) => i.type === 'detection_rule')) {
      const keep = this.engine.cfg().policies.filter((p) => !p.id.startsWith(`mp.${pack.pack_id}.`));
      const next = det.map((c) => {
        const old = this.engine.cfg().policies.find((p) => p.id === c.installed_id);
        return { ...c.detection!, mode: old && old.mode !== 'observe' && !changedActive.has(c.installed_id) ? old.mode : ('observe' as const), enabled: true };
      });
      // the weakening check for this change was made above with the caller's role and reason; the config write is the same decision
      this.engine.config.update({ policies: [...keep, ...next] }, applyAs(ctx));
    }
    // egress templates: inert until promoted. A live template stays live only if the new version allows nothing new.
    const egressMode = new Map<string, string>();
    for (const c of chk.items) {
      if (!c.egress) continue;
      const old = byId.get(c.installed_id);
      const oldT = old && old.mode === 'live' ? this.egressTemplateOf(old.item_id) : null;
      const narrower = !!oldT && oldT.scope === c.egress.scope && c.egress.rules.every((n) => oldT.rules.some((o) => o.host_pattern === n.host_pattern && o.port === n.port));
      this.removeEgressRules(c.installed_id);
      if (narrower) this.addEgressRules(c.installed_id, c.egress);
      egressMode.set(c.installed_id, narrower ? 'live' : 'dry_run');
    }
    this.engine.store.tx(() => {
      const up = this.db.prepare('INSERT INTO ws_i_marketplace_items (item_id,pack_id,item_ref,type,name,version,author,key_id,sha256,mode,status,installed_at,updated_at,content) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(item_id) DO UPDATE SET type=excluded.type,name=excluded.name,version=excluded.version,author=excluded.author,key_id=excluded.key_id,sha256=excluded.sha256,mode=excluded.mode,status=excluded.status,updated_at=excluded.updated_at,content=excluded.content');
      for (const c of chk.items) {
        const mode = c.item.type === 'compliance_mapping' ? 'active' : c.egress ? egressMode.get(c.installed_id)! : c.detection ? (this.engine.cfg().policies.find((p) => p.id === c.installed_id)?.mode ?? 'observe') : (this.engine.policies.current(c.installed_id)?.spec.mode ?? 'dry_run');
        up.run(c.installed_id, pack.pack_id, c.item.id, c.item.type, c.item.name, pack.version, pack.publisher, key.key_id, sha, mode, 'active', byId.get(c.installed_id)?.installed_at ?? now, now,
          c.item.type === 'compliance_mapping' ? c.item.content : JSON.stringify({ tests: c.item.tests, description: c.item.description, ...(c.egress ? { source: c.item.content } : {}) }));
      }
      this.db.prepare('INSERT INTO ws_i_pack_seen (pack_id,max_version,key_id,updated_at) VALUES (?,?,?,?) ON CONFLICT(pack_id) DO UPDATE SET max_version = CASE WHEN ? > 0 THEN excluded.max_version ELSE max_version END, updated_at = excluded.updated_at')
        .run(pack.pack_id, pack.version, key.key_id, now, seen ? semverCmp(pack.version, seen.max_version) : 1);
    });
    return { pack_id: pack.pack_id, version: pack.version, key_id: key.key_id, items: chk.items.map((c) => ({ id: c.installed_id, type: c.item.type, mode: c.gate ? 'dry_run' : c.detection ? 'observe' : c.egress ? (egressMode.get(c.installed_id) ?? 'dry_run') : 'active' })), updated: current.length > 0 };
  }

  private gateFor(c: CompiledItem, pack: RulePack, current: InstalledItem[]) {
    const gp = c.gate!;
    const old = current.find((i) => i.item_id === c.installed_id);
    const keepMode = old && old.mode === 'enforce' ? 'enforce' : 'dry_run';
    return { ...gp, metadata: { ...gp.metadata, id: c.installed_id, owner: `pack:${pack.pack_id}@${pack.version}` }, spec: { ...gp.spec, mode: keepMode as 'enforce' | 'dry_run' } };
  }

  /** Moves an installed rule from dry-run to live (enforce for gate policies, alert for detection rules). */
  promote(itemId: string, ctx: ChangeContext) {
    if (!(ctx.actor.role && POLICY_ROLES.has(ctx.actor.role)) || ctx.actor.type === 'system') throw new HttpError(403, 'promoting rules needs the policy_admin or admin role');
    const r = this.db.prepare("SELECT * FROM ws_i_marketplace_items WHERE item_id = ? AND status = 'active'").get(itemId) as Row | undefined;
    if (!r) throw new HttpError(404, 'item not found or not active');
    if (r.type === 'egress_template') {
      if (r.mode === 'live') throw new HttpError(409, 'already live');
      const t = this.egressTemplateOf(itemId);
      if (!t) throw new HttpError(422, 'the installed template no longer validates');
      checkChange(ctx, [`allow ${t.rules.length} egress destination(s) for ${t.scope} (${t.rules.map((x) => x.host_pattern).slice(0, 5).join(', ')})`]);
      this.engine.audit.append({ actor: ctx.actor, action: 'marketplace.egress_template_promoted', category: 'protection', target: itemId, subject: r.pack_id, after: { scope: t.scope, rules: t.rules }, reason: ctx.reason ?? null });
      this.addEgressRules(itemId, t);
      this.db.prepare("UPDATE ws_i_marketplace_items SET mode = 'live', updated_at = ? WHERE item_id = ?").run(Date.now(), itemId);
      return { item_id: itemId, mode: 'live' };
    }
    if (isGate(r.type)) { this.engine.promotePolicy(itemId, ctx); }
    else if (r.type === 'detection_rule') this.engine.config.update({ policies: this.engine.cfg().policies.map((p) => (p.id === itemId ? { ...p, mode: 'alert' as const } : p)) }, applyAs(ctx));
    else throw new HttpError(422, 'only gate policies, MCP reputation entries, egress templates and detection rules have a dry-run mode');
    this.db.prepare('UPDATE ws_i_marketplace_items SET mode = ?, updated_at = ? WHERE item_id = ?').run(isGate(r.type) ? 'enforce' : 'alert', Date.now(), itemId);
    return { item_id: itemId, mode: isGate(r.type) ? 'enforce' : 'alert' };
  }

  /** Removes a whole pack. Taking away enforced rules is a weakening change (admin + reason). */
  uninstall(packId: string, ctx: ChangeContext) {
    const items = this.items().filter((i) => i.pack_id === packId && i.status !== 'removed');
    if (!items.length) throw new HttpError(404, 'pack is not installed');
    const w = items.filter((i) => i.mode === 'enforce' || i.mode === 'alert' || i.mode === 'live').map((i) => `remove active rule ${i.item_id}`);
    checkChange(ctx, w);
    this.engine.audit.append({ actor: ctx.actor, action: 'marketplace.pack_removed', category: w.length ? 'protection' : 'policy', target: packId, subject: packId, before: { items: items.map((i) => i.item_id), version: items[0]!.version }, reason: ctx.reason ?? null });
    for (const i of items) this.removeItem(i, ctx);
    return { removed: items.length };
  }

  private egressTemplateOf(itemId: string): EgressTemplate | null {
    const r = this.db.prepare('SELECT content FROM ws_i_marketplace_items WHERE item_id = ?').get(itemId) as Row | undefined;
    try { return parseEgressTemplate(String(JSON.parse(String(r?.content)).source ?? '')).template; } catch { return null; }
  }
  private addEgressRules(itemId: string, t: EgressTemplate) {
    for (const r of t.rules) this.engine.egress.addRule({ scope: t.scope, host_pattern: r.host_pattern, cidr: null, port: r.port, action: 'allow', expires_at: null, source: 'template', created_by: itemId });
  }
  private removeEgressRules(itemId: string) { this.db.prepare("DELETE FROM egress_rules WHERE created_by = ? AND source = 'template'").run(itemId); }

  private removeItem(i: InstalledItem, ctx: ChangeContext) {
    if (i.type === 'egress_template') this.removeEgressRules(i.item_id);
    if (isGate(i.type)) { if (this.engine.policies.current(i.item_id)) this.engine.policies.remove(i.item_id, ctx.actor.id); }
    else if (i.type === 'detection_rule') this.engine.config.update({ policies: this.engine.cfg().policies.filter((p) => p.id !== i.item_id) }, applyAs(ctx));
    this.db.prepare('DELETE FROM ws_i_marketplace_items WHERE item_id = ?').run(i.item_id);
  }

  // ---------- revocation ----------
  private applyRevocations(idx: PackIndex, indexKeyId: string): string[] {
    const hit: string[] = [];
    const ins = this.db.prepare('INSERT OR IGNORE INTO ws_i_pack_revocations (pack_id, version, reason, key_id, seen_at) VALUES (?,?,?,?,?)');
    for (const r of idx.revoked) {
      // only for packs signed by the same key as the index
      const seen = this.db.prepare('SELECT key_id FROM ws_i_pack_seen WHERE pack_id = ?').get(r.pack_id) as Row | undefined;
      if (seen && seen.key_id !== indexKeyId) continue;
      for (const v of r.versions) {
        ins.run(r.pack_id, v, r.reason, indexKeyId, Date.now());
        const active = this.items().filter((i) => i.pack_id === r.pack_id && i.version === v && i.status === 'active');
        if (!active.length) continue;
        this.disablePack(r.pack_id, v, active, r.reason);
        hit.push(`${r.pack_id}@${v}`);
      }
    }
    return hit;
  }

  /** Disables everything a revoked pack installed (a system action: revocation protects, it is never refused) and alerts. */
  private disablePack(packId: string, version: string, items: InstalledItem[], reason: string) {
    this.engine.audit.append({ actor: SYSTEM_CHANGE.actor, action: 'marketplace.pack_revoked', category: 'protection', target: packId, subject: packId, before: { version, items: items.map((i) => i.item_id) }, reason });
    for (const i of items) {
      if (i.type === 'egress_template') this.removeEgressRules(i.item_id);
      else if (isGate(i.type)) {
        const cur = this.engine.policies.current(i.item_id);
        if (cur && cur.spec.mode !== 'disabled') this.engine.policies.save([{ ...cur, spec: { ...cur.spec, mode: 'disabled' as const } }], (p) => yamlStringify(p), `revoked: ${reason}`.slice(0, 500), 'marketplace');
      } else if (i.type === 'detection_rule') {
        this.engine.config.update({ policies: this.engine.cfg().policies.map((p) => (p.id === i.item_id ? { ...p, enabled: false } : p)) }, SYSTEM_CHANGE);
      }
    }
    this.db.prepare("UPDATE ws_i_marketplace_items SET status = 'revoked', updated_at = ? WHERE pack_id = ? AND version = ?").run(Date.now(), packId, version);
    this.engine.systemAlert('marketplace.revoked', `Rule pack ${packId} ${version} was revoked`, `The publisher withdrew this pack: ${reason}. Its rules were disabled.`, 'HIGH');
  }
}
