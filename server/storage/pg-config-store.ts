// ConfigStore over Postgres (contract 4, item 21). Bound to one tenant by construction: `q` runs inside Db.tx() for
// the principal's tenant, RLS scopes every statement, and tenant_id defaults from app.tenant_id on insert.
import { randomUUID } from 'node:crypto';
import { configSchema, defaultConfig, deepMerge, weakenings, checkChange, configProblems, type Config } from '../../src/core/config.ts';
import { configAuditEntry } from '../../src/core/governance.ts';
import { auditInputSchema, GENESIS_HASH, type AuditEntry } from '../../src/core/schema.ts';
import { auditValue, entryHash } from '../../src/storage/audit.ts';
import { redactValue } from '../../src/core/redact.ts';
import { parsePolicies, yamlSha256 } from '../../src/gate/policy.ts';
import { MAX_PAGE, type ConfigStore, type PolicyVersion } from '../../src/contracts/storage.ts';
import type { Q } from '../db.ts';

export function pgConfigStore(q: Q, tenantId: string): ConfigStore {
  const head = async () => {
    const r = await q<{ seq: number; hash: string }>('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1');
    return r[0] ? { seq: Number(r[0].seq), hash: r[0].hash } : { seq: 0, hash: GENESIS_HASH };
  };
  const self: ConfigStore = {
    async getSettings() {
      const r = await q<{ config: unknown }>('SELECT config FROM settings');
      return r[0] ? configSchema.parse(r[0].config) : defaultConfig();
    },
    async updateSettings(patch, ctx) {
      const before = await self.getSettings();
      const next = configSchema.parse(deepMerge(before, patch));
      const w = weakenings(before, next);
      checkChange(ctx, w);
      const p = configProblems(next);
      if (p.length) throw new Error(p.join('; '));
      if (JSON.stringify(before) !== JSON.stringify(next)) await self.appendAudit({ ...configAuditEntry(before, next, ctx, w), tenant_id: tenantId });
      await q(`INSERT INTO settings (config, updated_at) VALUES ($1, $2) ON CONFLICT (tenant_id) DO UPDATE SET config = EXCLUDED.config, updated_at = EXCLUDED.updated_at`, [next, Date.now()]);
      return next as Config;
    },

    async listPolicies() {
      const rows = await q(`SELECT h.policy_id, h.name, h.current_version, h.deleted, h.updated_at, h.updated_by, v.yaml, v.sha256, v.mode
        FROM policies h JOIN policy_versions v ON v.policy_id = h.policy_id AND v.version = h.current_version ORDER BY h.policy_id`);
      return rows.map((r) => {
        const p = parsePolicies(r.yaml).policies[0];
        return { policy_id: r.policy_id, name: r.name, version: r.current_version, mode: r.mode, decision: p?.spec.decision ?? '?', priority: p?.spec.priority ?? 0,
          updated_at: Number(r.updated_at), updated_by: r.updated_by, deleted: r.deleted, integrity_ok: yamlSha256(r.yaml) === r.sha256 };
      });
    },
    async getPolicyVersion(id, version) {
      const rows = version == null
        ? await q(`SELECT v.* FROM policy_versions v JOIN policies h ON h.policy_id = v.policy_id AND h.current_version = v.version WHERE v.policy_id = $1`, [id])
        : await q('SELECT * FROM policy_versions WHERE policy_id = $1 AND version = $2', [id, version]);
      return rows[0] ? toVersion(rows[0]) : null;
    },
    async listPolicyVersions(id) {
      return (await q('SELECT * FROM policy_versions WHERE policy_id = $1 ORDER BY version DESC', [id])).map(toVersion);
    },
    async savePolicyVersions(docs, comment, author) {
      const out: { policy_id: string; version: number }[] = [];
      const now = Date.now();
      for (const { policy, yaml } of docs) {
        const id = policy.metadata.id;
        const cur = await q<{ current_version: number }>('SELECT current_version FROM policies WHERE policy_id = $1 FOR UPDATE', [id]);
        const version = (cur[0]?.current_version ?? 0) + 1;
        await q(`INSERT INTO policy_versions (policy_id, version, yaml, sha256, mode, change_comment, author, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [id, version, yaml, yamlSha256(yaml), policy.spec.mode, comment, author, now]);
        await q(`INSERT INTO policies (policy_id, name, current_version, updated_at, updated_by) VALUES ($1,$2,$3,$4,$5)
          ON CONFLICT (tenant_id, policy_id) DO UPDATE SET name = EXCLUDED.name, current_version = EXCLUDED.current_version, deleted = false, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`,
          [id, policy.metadata.name, version, now, author]);
        out.push({ policy_id: id, version });
      }
      return out;
    },
    async removePolicy(id, author) {
      await q('UPDATE policies SET deleted = true, updated_at = $2, updated_by = $3 WHERE policy_id = $1', [id, Date.now(), author]);
    },

    async appendAudit(input) {
      const i = auditInputSchema.parse(input);
      // one writer per tenant chain at a time
      await q(`SELECT pg_advisory_xact_lock(hashtext('audit:' || current_setting('app.tenant_id', true)))`);
      const h = await head();
      const body: Omit<AuditEntry, 'hash'> = {
        seq: h.seq + 1, ts: Date.now(), tenant_id: tenantId, actor: i.actor, action: i.action, category: i.category, target: i.target, subject: i.subject,
        before: auditValue(i.before), after: auditValue(i.after), reason: i.reason == null ? null : String(redactValue(i.reason, new Set())),
        request_id: i.request_id ?? randomUUID(), links: i.links, prev_hash: h.hash,
      };
      const entry: AuditEntry = { ...body, hash: entryHash(body) };
      await q('INSERT INTO audit_log (seq, ts, entry, hash) VALUES ($1, $2, $3, $4)', [entry.seq, entry.ts, entry, entry.hash]);
      return entry;
    },
    async listAudit(qq) {
      const w: string[] = [];
      const p: unknown[] = [];
      const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replace('?', `$${p.length}`)); };
      if (qq.category) add(`entry->>'category' = ?`, qq.category);
      if (qq.subject) add(`entry->>'subject' = ?`, qq.subject);
      if (qq.action) add(`entry->>'action' = ?`, qq.action);
      if (qq.actor) add(`entry->'actor'->>'id' = ?`, qq.actor);
      if (qq.cursor) add('seq < ?', qq.cursor);
      const limit = Math.min(Math.max(qq.limit ?? 100, 1), MAX_PAGE);
      p.push(limit + 1);
      const rows = await q(`SELECT entry FROM audit_log ${w.length ? `WHERE ${w.join(' AND ')}` : ''} ORDER BY seq DESC LIMIT $${p.length}`, p);
      const entries = rows.slice(0, limit).map((r) => r.entry as AuditEntry);
      return { entries, next_cursor: rows.length > limit ? entries.at(-1)!.seq : null };
    },
    auditHead: head,
    async kvGet(k) { return (await q<{ value: string }>('SELECT value FROM kv WHERE key = $1', [k]))[0]?.value ?? null; },
    async kvSet(k, v) { await q('INSERT INTO kv (key, value) VALUES ($1, $2) ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value', [k, v]); },
  };
  return self;
}

const toVersion = (r: Record<string, any>): PolicyVersion => ({
  policy_id: r.policy_id, version: r.version, yaml: r.yaml, sha256: r.sha256, mode: r.mode, change_comment: r.change_comment, author: r.author, created_at: Number(r.created_at),
});
