// Thin adapters: the existing local classes behind the storage contracts (src/contracts/storage.ts). No behaviour of
// the wrapped classes changes; the engine keeps using them directly.
import type { Store } from './db.ts';
import type { AuditLog } from './audit.ts';
import type { ConfigStore as SettingsFile } from '../core/config.ts';
import type { PolicyStore } from '../gate/policy-store.ts';
import { MAX_PAGE, type ConfigStore, type EventStore } from '../contracts/storage.ts';

const clamp = (n: number | undefined, d: number) => Math.min(Math.max(Math.trunc(n ?? d), 1), MAX_PAGE);

/**
 * EventStore over the SQLite Store.
 * ponytail: the cursor is an offset, so a page boundary can repeat or skip rows while new events arrive; switch to a
 * (ts, id) keyset cursor in Store.queryEvents if a local consumer pages through live data.
 */
export function localEventStore(store: Store): EventStore {
  return {
    appendEvents: (events) => store.insertEvents(events),
    getEvent: (id) => store.getEvent(id),
    queryEvents: (q) => {
      const limit = clamp(q.limit, 100);
      const offset = q.cursor ? Number.parseInt(q.cursor, 36) || 0 : 0;
      const rows = store.queryEvents({ ...q, limit: limit + 1, offset });
      const items = rows.slice(0, limit);
      return { items, next_cursor: rows.length > limit ? (offset + limit).toString(36) : null };
    },
    countEvents: (q) => store.countEvents(q),
  };
}

/** ConfigStore over config.json (settings), the gate PolicyStore and the AuditLog. */
export function localConfigStore(d: { settings: SettingsFile; policies: PolicyStore; audit: AuditLog }): ConfigStore {
  return {
    getSettings: () => d.settings.current,
    updateSettings: (patch, ctx) => d.settings.update(patch, ctx),
    listPolicies: () => d.policies.list(),
    getPolicyVersion: (id, version) => d.policies.version(id, version),
    listPolicyVersions: (id) => d.policies.versions(id),
    savePolicyVersions: (docs, comment, author) => {
      const yaml = new Map(docs.map((x) => [x.policy, x.yaml]));
      return d.policies.save(docs.map((x) => x.policy), (p) => yaml.get(p)!, comment, author);
    },
    removePolicy: (id, author) => d.policies.remove(id, author),
    appendAudit: (input) => d.audit.append(input),
    listAudit: (q) => d.audit.list(q),
    auditHead: () => d.audit.head(),
    kvGet: (k) => d.audit.kvGet(k),
    kvSet: (k, v) => d.audit.kvSet(k, v),
  };
}
