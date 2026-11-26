// WS-E integrations hub: owns the connector workers of the local engine (SIEM export, identity, notifications,
// posture, mail correlation, labels, inventory, account binding) and their timers. Created by the Engine; every timer
// checks engine.stopped and stop() waits for in-flight work before the store closes.
import type { Engine } from '../core/engine.ts';
import { rowToEvent } from '../storage/db.ts';
import { envCredentials, type CredentialResolver, type Fetch } from './net.ts';
import { ExportPipeline } from './siem.ts';

export interface IntegrationDeps { fetch: Fetch; credentials: CredentialResolver }

export class Integrations {
  readonly engine: Engine;
  /** injectable for tests and for the secrets broker (keychain/kms credential refs) */
  readonly deps: IntegrationDeps = { fetch: (u, i) => globalThis.fetch(u, i), credentials: envCredentials };
  readonly exports: ExportPipeline;
  private timers: NodeJS.Timeout[] = [];
  private inflight = new Set<Promise<unknown>>();

  constructor(engine: Engine) {
    this.engine = engine;
    const db = () => engine.store.db;
    // deps are read through getters so tests (and the broker) can replace them after construction
    const deps = { get fetch() { return self.deps.fetch; }, get credentials() { return self.deps.credentials; } };
    const self = this;
    this.exports = new ExportPipeline({
      db,
      readEvents: (afterId, limit) => (db().prepare('SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?').all(afterId, limit) as any[]).map((r) => ({ id: Number(r.id), event: rowToEvent(r) })),
      firstTsAfter: (afterId) => (db().prepare('SELECT ts FROM events WHERE id > ? ORDER BY id LIMIT 1').get(afterId) as { ts: number } | undefined)?.ts ?? null,
      idAtOrAfter: (ts) => Number((db().prepare('SELECT COALESCE(MIN(id), (SELECT COALESCE(MAX(id), 0) + 1 FROM events)) id FROM events WHERE ts >= ?').get(ts) as { id: number }).id),
      batchSize: () => engine.cfg().export.batch_size,
      maxLagAlertS: () => engine.cfg().export.max_lag_alert_s,
      alert: (name, lag) => engine.systemAlert('export.lag', 'SIEM export is lagging', `Destination ${name} is ${lag} s behind (limit ${engine.cfg().export.max_lag_alert_s} s). Events are kept and delivered when it recovers.`, 'MEDIUM'),
      stopped: () => engine.stopped,
    }, deps);
  }

  /** Runs fn in the background, tracked so stop() can wait for it; errors are logged, never thrown into timers. */
  track(name: string, fn: () => Promise<unknown>) {
    if (this.engine.stopped) return;
    const p = fn().catch((e) => { if (!this.engine.stopped) this.engine.log.warn('integrations', `${name} failed`, { error: (e as Error).message }); }).finally(() => this.inflight.delete(p));
    this.inflight.add(p);
  }

  private every(ms: number, name: string, fn: () => Promise<unknown>) {
    const t = setInterval(() => this.track(name, fn), ms);
    t.unref();
    this.timers.push(t);
  }

  start() {
    this.every(5_000, 'export', () => this.exports.pump());
  }

  async stop() {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    await Promise.allSettled([...this.inflight]);
  }
}
