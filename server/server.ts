// Assembly of the fleet server: CA, tenancy, handlers, workers, and the mTLS listener (items 17 to 21).
import { createServer, type Server } from 'node:https';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { TLSSocket } from 'node:tls';
import { createIssuingCa, createRootCa, caFromPem, exportPrivatePem, issueServerCert, certFingerprint, type Ca } from '../src/fleet/pki.ts';
import { INGEST_LIMITS } from '../src/contracts/fleet.ts';
import { FleetApp, type Req } from './app.ts';
import type { ServerConfig } from './config.ts';
import { argon2idHash, randomId, seal, unseal } from './crypto.ts';
import { Db } from './db.ts';
import { Tenancy } from './tenancy.ts';
import { deviceHandlers, type Pki } from './routes/devices.ts';
import { identityHandlers } from './routes/identity.ts';
import { policyHandlers, registerBundleLongPoll } from './routes/policy.ts';
import { samlHandlers } from './routes/saml.ts';
import { roleHandlers } from './custom-roles.ts';
import { commandHandlers } from './routes/commands.ts';
import { sensorHandlers } from './routes/sensor.ts';
import { syncKev, syncAdvisoryFeeds } from './feeds.ts';
import { ingest } from './routes/ingest.ts';
import { incidentHandlers } from './routes/incidents.ts';
import { auditHandlers, approvalHandlers, escalateDue } from './routes/audit-approvals.ts';
import { dashboardHandlers } from './routes/dashboard.ts';
import { governanceHandlers, escalationTick, activeHolds, notHeld } from './routes/governance.ts';
import { consentHandlers } from './routes/consent.ts';
import { backupTenant, restoreDrill, SERVER_BACKUP_DEVICE } from './backup.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';
import { registerStream } from './stream.ts';
import { tickAll } from './rollout.ts';
import { reseal } from './break-glass.ts';
import { archiveExpiredEvents, sweepArchive } from './archive.ts';
import { FileBlobStore } from '../src/storage/blobs.ts';
import type { BlobStore } from '../src/contracts/storage.ts';
import { createHmac, randomBytes } from 'node:crypto';
import { clickhouseEventStore, type ClickHouseEvents } from './storage/clickhouse-event-store.ts';

/**
 * Root + issuing CA, keys sealed with the KEK on disk (ponytail: KMS/HSM-held keys replace the sealed files where available).
 * Devices get their certificates from it even when the server itself presents the organisation's own certificate (tls.cert_file).
 */
export async function loadOrCreatePki(dir: string, kek: Buffer): Promise<{ root: Ca; issuing: Ca }> {
  const f = (n: string) => join(dir, n);
  if (existsSync(f('issuing.crt'))) {
    return {
      root: await caFromPem(readFileSync(f('root.crt'), 'utf8'), unseal(kek, readFileSync(f('root.key.sealed'), 'utf8'), 'ca:root').toString()),
      issuing: await caFromPem(readFileSync(f('issuing.crt'), 'utf8'), unseal(kek, readFileSync(f('issuing.key.sealed'), 'utf8'), 'ca:issuing').toString()),
    };
  }
  const root = await createRootCa('CorteXtrace Fleet');
  const issuing = await createIssuingCa(root, 'CorteXtrace Fleet');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(f('root.crt'), root.pem);
  writeFileSync(f('issuing.crt'), issuing.pem);
  writeFileSync(f('root.key.sealed'), seal(kek, await exportPrivatePem(root.keys.privateKey), 'ca:root'), { mode: 0o600 });
  writeFileSync(f('issuing.key.sealed'), seal(kek, await exportPrivatePem(issuing.keys.privateKey), 'ca:issuing'), { mode: 0o600 });
  return { root, issuing };
}

export interface FleetServer {
  app: FleetApp; db: Db; tenancy: Tenancy; pki: { root: Ca; issuing: Ca };
  /** the bootstrap tenant and a 24-hour admin API key, printed once */
  bootstrap(): Promise<{ tenant_id: string; api_key: string | null }>;
  listen(): Promise<{ server: Server; port: number; close(): Promise<void> }>;
  tick(now?: number): Promise<void>;
  stop(): Promise<void>;
}

export async function createFleetServer(o: { config: ServerConfig; db: Db; kek: Buffer; now?: () => number; log?: ConstructorParameters<typeof FleetApp>[0]['log']; pki?: { root: Ca; issuing: Ca }; blobs?: BlobStore; /** test seam for the ClickHouse HTTP calls */ fetch?: typeof fetch; /** test seam: how often the TLS certificate is replaced */ tlsRenewMs?: number }): Promise<FleetServer> {
  // created lazily: a server that never archives does not need the directory
  let blobStore: BlobStore | undefined = o.blobs;
  const blobs = () => (blobStore ??= new FileBlobStore(o.config.storage.object_store.path));
  // item 21: events in ClickHouse when configured (services.clickhouse(tenant) is null otherwise)
  const chCfg = o.config.storage.events === 'clickhouse' ? o.config.storage : null;
  const env = (name: string) => process.env[name] ?? (process.env[`${name}_FILE`] ? readFileSync(process.env[`${name}_FILE`]!, 'utf8').trim() : undefined);
  const chFor = (tenantId: string): ClickHouseEvents | null => chCfg && clickhouseEventStore({
    url: chCfg.clickhouse_url!, tenantId, database: chCfg.clickhouse_database, user: env(chCfg.clickhouse_user_env), password: env(chCfg.clickhouse_password_env), ttlDays: o.config.retention.events_days, fetch: o.fetch,
  });
  if (chCfg) await chFor('_schema')!.ensureSchema(); // fail at start, not on the first batch
  const pki = o.pki ?? await loadOrCreatePki(join(o.config.data_dir, 'ca'), o.kek);
  const tenancy = new Tenancy(o.kek, { signing: o.config.signing, fetch: o.fetch, now: o.now });
  const app = new FleetApp({ db: o.db, config: o.config, now: o.now, log: o.log });
  app.services.tenancy = tenancy;
  app.services.blobs = blobs;
  app.services.ciSecret = createHmac('sha256', o.kek).update('cortextrace/ci_ingest_token/v1').digest();
  app.services.callbackSecret = createHmac('sha256', o.kek).update('cortextrace/callback_url/v1').digest();
  app.services.clickhouse = chFor;
  const pkiInfo: Pki = { ca: pki.issuing, chain_pem: `${pki.issuing.pem}${pki.root.pem}`, server_root_sha256: o.config.tls.cert_file ? null : certFingerprint(pki.root.pem) };
  app.register({
    ...deviceHandlers({ tenancy, pki: () => pkiInfo }),
    ...identityHandlers({ tenancy, ready: async () => {
      const out: Record<string, boolean> = {};
      try { await o.db.tx('', (q) => q('SELECT 1')); out.database = true; } catch { out.database = false; }
      if (chCfg) out.clickhouse = await chFor('_schema')!.ping();
      return out;
    } }),
    ...policyHandlers({ tenancy }),
    ...roleHandlers(),
    ...samlHandlers(),
    ...commandHandlers(),
    ...sensorHandlers(),
    ...ingest,
    ...dashboardHandlers,
    ...consentHandlers,
    ...governanceHandlers,
    ...auditHandlers({ tenancy }),
    ...approvalHandlers({ tenancy }),
    ...incidentHandlers,
  });

  registerBundleLongPoll(app);
  registerStream(app);

  const maintain = async (now: number) => {
    await tickAll(o.db, tenancy, now, (t) => app.services.notifyBundles?.(t), chFor);
    const tenants = (await o.db.tx('', (q) => q<{ ct_active_tenants: string }>('SELECT ct_active_tenants()'))).map((r) => r.ct_active_tenants);
    for (const t of tenants) {
      await o.db.tx(t, async (q) => {
        const store = (await import('./storage/pg-config-store.ts')).pgConfigStore(q, t);
        const sys = { type: 'system' as const, id: 'maintenance', role: null, via: 'fleet' };
        for (const a of await q(`UPDATE approvals SET status = 'expired', decided_at = $1 WHERE status = 'pending' AND expires_at <= $1 RETURNING approval_id, device_id`, [now])) {
          await store.appendAudit({ actor: sys, action: 'approval.expired', category: 'protection', target: a.approval_id, subject: a.device_id, tenant_id: t });
        }
        for (const c of await q(`UPDATE commands SET status = 'expired' WHERE status IN ('queued','delivering','pending_approval') AND expires_at <= $1 RETURNING command_id, type`, [now])) {
          await store.appendAudit({ actor: sys, action: 'command.expired', category: 'protection', target: c.command_id, subject: c.type, tenant_id: t });
        }
        // item 3: an unanswered approval moves up one tier every approvals.escalate_after_s (tiers and timing from the tenant's config)
        await escalateDue(q, store, (await store.getSettings()).approvals, now, t, app.services.publish);
        // item 31: a device silent for more than 15 minutes is flagged once (heartbeat every 60 s); it clears when the device is seen again
        for (const d of await q(`UPDATE devices SET protection = 'degraded', protection_reason = 'silent for more than 15 minutes' WHERE status = 'active' AND protection = 'protected' AND last_seen < $1 RETURNING device_id`, [now - 15 * 60_000])) {
          await store.appendAudit({ actor: sys, action: 'device.silent', category: 'protection', target: d.device_id, subject: d.device_id, tenant_id: t, reason: 'no heartbeat for 15 minutes', after: { severity: 'HIGH' } });
        }
        await q(`UPDATE devices SET protection = 'protected', protection_reason = NULL WHERE protection = 'degraded' AND protection_reason LIKE 'silent%' AND last_seen >= $1`, [now - 15 * 60_000]);
        await reseal(o.db, t, now); // break-glass account back to sealed once its session is over
        // item 72: daily CISA KEV sync when the admin turned it on (off by default; air-gapped installs import a bundle instead)
        const vf = o.config.vulnerability_feeds;
        if (vf.nvd.enabled || vf.osv.enabled || vf.epss.enabled) {
          const key = vf.nvd.api_key_env ? env(vf.nvd.api_key_env) ?? null : null;
          await syncAdvisoryFeeds(q, { fetch: o.fetch ?? fetch, now, ...(vf.osv.enabled ? { osv: { url: vf.osv.url } } : {}), ...(vf.nvd.enabled ? { nvd: { url: vf.nvd.url, api_key: key } } : {}), ...(vf.epss.enabled ? { epss: { url: vf.epss.url } } : {}) })
            .catch((e) => app.log('warn', 'advisory feed sync failed', { tenant_id: t, error: String(e.message).slice(0, 200) }));
        }
        if (o.config.vulnerability_feeds.kev.enabled) await syncKev(q, { fetch: o.fetch ?? fetch, url: o.config.vulnerability_feeds.kev.url, now }).catch((e) => app.log('warn', 'KEV sync failed', { tenant_id: t, error: String(e.message).slice(0, 200) }));
        await q('DELETE FROM device_messages WHERE expires_at <= $1', [now]);
        await q('DELETE FROM idempotency WHERE created_at < $1', [now - o.config.retention.idempotency_hours * 3600_000]);
        // with ClickHouse retention runs below (deleteExpired, no export step); the Postgres events table is not used
        // legal holds (item 81) pause deletion for the held users and devices; a hold on an incident pauses all of it
        const hold = await activeHolds(q);
        if (!chCfg && !o.config.retention.archive_events && !hold.all) await q(`DELETE FROM events WHERE ts < $1 AND ${notHeld(2, 3)}`, [now - o.config.retention.events_days * 86_400_000, hold.users, hold.devices]);
        // item 57: closed incidents go with the events they are about; an open one stays until a person closes it
        if (!hold.any) {
          const old = (await q<{ incident_id: string }>(`DELETE FROM incidents WHERE last_ts < $1 AND (merged_into IS NOT NULL OR status IN ('resolved','false_positive')) RETURNING incident_id`, [now - o.config.retention.events_days * 86_400_000])).map((r) => r.incident_id);
          if (old.length) for (const table of ['incident_alerts', 'incident_log']) await q(`DELETE FROM ${table} WHERE incident_id = ANY($1)`, [old]);
        }
        // escalation clock (item 79): SLA breach adds the IT manager once; an expired exception reopens
        await escalationTick(q, now, async (a) => { await store.appendAudit({ actor: sys, action: a.action, category: 'protection', target: a.target, subject: a.subject, tenant_id: t, after: a.after as never, links: { escalation_id: a.target } }); }, (title, detail) => app.alert({ severity: 'MEDIUM', title, detail, tenant_id: t }));
      });
      // item 81: a daily backup of the audit chain and governance records (a failed one is tried again after an hour), and a monthly restore drill
      const last = (await o.db.tx(t, (q) => q<{ ok: number | null; any: number | null }>(`SELECT max(started_at) FILTER (WHERE status = 'ok') AS ok, max(started_at) AS any FROM backup_runs WHERE device_id = $1 AND type = 'audit_anchors'`, [SERVER_BACKUP_DEVICE])))[0];
      let made = false;
      if ((last?.ok == null || now - Number(last.ok) >= 86_400_000) && (last?.any == null || now - Number(last.any) >= 3_600_000 || last.any === last.ok)) {
        made = await backupTenant({ db: o.db, tenancy, blobs: blobs(), tenantId: t, now }).then(() => true, (e) => { app.metrics.errors++; app.alert({ severity: 'HIGH', title: 'Server backup failed', detail: String(e.message).slice(0, 200), tenant_id: t }); return false; });
      }
      const drillAt = await o.db.tx(t, async (q) => pgConfigStore(q, t).kvGet('restore_drill_at'));
      if ((last?.ok != null || made) && (drillAt == null || now - Number(drillAt) >= 30 * 86_400_000)) {
        const r = await restoreDrill({ db: o.db, tenancy, blobs: blobs(), tenantId: t, now, alert: (title, detail) => app.alert({ severity: 'HIGH', title, detail, tenant_id: t }) }).catch(() => null);
        // a failed drill is tried again tomorrow, a good one next month
        await o.db.tx(t, async (q) => { await pgConfigStore(q, t).kvSet('restore_drill_at', String(r?.ok ? now : now - 29 * 86_400_000)); });
      }
      const held = await o.db.tx(t, (q) => activeHolds(q));
      // ClickHouse has no table TTL (it would delete behind a hold): retention is this call, skipping what the holds protect
      if (chCfg && !held.all) await chFor(t)!.deleteExpired(now - o.config.retention.events_days * 86_400_000, held).catch((e) => { app.metrics.errors++; app.log('error', 'ClickHouse retention failed', { tenant_id: t, error: String(e.message).slice(0, 200) }); });
      if (o.config.retention.archive_events && !chCfg && !held.all) {
        // item 21: export, verify, then delete (never delete first)
        const r = await archiveExpiredEvents({ db: o.db, tenancy, blobs: blobs(), tenantId: t, held, cutoff: now - o.config.retention.events_days * 86_400_000, now, archiveDays: o.config.retention.archive_days });
        if (r.failed) { app.metrics.errors++; app.log('error', 'event archive failed; rows kept', { tenant_id: t }); }
      }
      // archives made while events were in Postgres still expire on their own schedule
      if (o.config.retention.archive_events && !held.any) await sweepArchive(blobs(), t, now); // archives may hold a held person's events: nothing expires during a hold
    }
    await o.db.tx('', async (q) => { await q('DELETE FROM auth_states WHERE created_at < $1', [now - 600_000]); await q('DELETE FROM saml_replay WHERE expires_at < $1', [now]); });
  };
  let timer: NodeJS.Timeout | null = null;
  let busy = false;
  const startTimer = () => {
    timer = setInterval(() => { if (busy) return; busy = true; maintain(app.now()).catch((e) => app.log('error', 'maintenance failed', { error: String(e.message).slice(0, 200) })).finally(() => { busy = false; }); }, 5000);
    timer.unref();
  };

  const self: FleetServer = {
    app, db: o.db, tenancy, pki,
    // one transaction: a first start that is interrupted leaves nothing behind, so the next one creates the tenant and shows its key
    bootstrap: () => o.db.tx('', async () => {
      const existing = await o.db.tx('', (q) => q('SELECT ct_active_tenants()'));
      if (existing.length) return { tenant_id: existing[0]!.ct_active_tenants as string, api_key: null };
      const b = o.config.bootstrap;
      const id = await tenancy.create(o.db, { name: b.tenant_name, region: b.region, parent_tenant_id: null, quotas: {} }, 'bootstrap');
      const now = app.now();
      const secretId = randomBytes(6).toString('hex').slice(0, 8);
      const secret = `ctk_${secretId}_${randomBytes(32).toString('base64url')}`;
      await o.db.tx(id, async (q) => {
        if (b.owner_email) {
          await q('INSERT INTO users (user_id, email, created_at, updated_at, created_by) VALUES ($1,$2,$3,$3,$4)', ['u_owner', b.owner_email, now, 'bootstrap']);
          await q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, created_by, created_at) VALUES ($1,'user:u_owner','owner','tenant','bootstrap',$2)`, [randomId('rb_'), now]);
        }
        await q('INSERT INTO api_keys (key_id, name, prefix, secret_hash, scopes, created_by, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
          [randomId('ak_'), 'bootstrap (24 h)', `ctk_${secretId}`, await argon2idHash(secret), JSON.stringify(['admin']), 'bootstrap', now, now + 86_400_000]);
      });
      return { tenant_id: id, api_key: secret };
    }),
    async listen() {
      const tls = async () => ({
        ...(o.config.tls.cert_file && o.config.tls.key_file
          ? { cert: readFileSync(o.config.tls.cert_file), key: readFileSync(o.config.tls.key_file) }
          // the root is sent too: a device that only knows its fingerprint can then pin it (--ca-sha256)
          : await issueServerCert(pki.issuing, o.config.hostnames).then((s) => ({ cert: s.cert + pki.issuing.pem + pki.root.pem, key: s.key }))),
        ca: pkiInfo.chain_pem, minVersion: 'TLSv1.3' as const,
      });
      // TLS 1.3 only, no plaintext listener. Client certificates are requested, not required: enrolment and sign-in have no certificate yet;
      // every other route refuses an unauthenticated caller in FleetApp.authenticate.
      const server = createServer({ ...(await tls()), requestCert: true, rejectUnauthorized: false }, (req, res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        let dead = false;
        req.on('data', (c: Buffer) => {
          size += c.length;
          if (size > INGEST_LIMITS.max_wire_bytes + 1024 && !dead) { dead = true; res.writeHead(413, { 'content-type': 'application/json' }).end('{"error":{"code":"payload_too_large","message":"body too large","request_id":"-"}}'); req.destroy(); return; }
          chunks.push(c);
        });
        req.on('end', async () => {
          if (dead) return;
          const sock = req.socket as TLSSocket;
          const peer = sock.getPeerCertificate();
          const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : v]));
          const r: Req = { method: req.method ?? 'GET', url: req.url ?? '/', headers, body: Buffer.concat(chunks), client_cert_fingerprint: peer?.raw ? certFingerprint(peer.raw) : null, client_cert_authorized: sock.authorized, remote: req.socket.remoteAddress ?? '' };
          const out = await app.handle(r);
          if (out.stream) {
            // live response: headers now, chunks as they are published, until the feed ends or the client leaves
            res.writeHead(out.status, { 'strict-transport-security': 'max-age=63072000; includeSubDomains', 'x-content-type-options': 'nosniff', ...out.headers });
            const stop = out.stream((c) => { res.write(c); }, () => { res.end(); });
            res.on('close', stop);
            return;
          }
          res.writeHead(out.status, { 'strict-transport-security': 'max-age=63072000; includeSubDomains', 'x-content-type-options': 'nosniff', ...out.headers }).end(out.body);
        });
      });
      server.requestTimeout = 30_000;
      await new Promise<void>((r) => server.listen(o.config.listen.port, o.config.listen.host, r));
      startTimer();
      // a certificate issued here lasts 90 days and a file may have been renewed: a server that runs for months takes the new one every day
      const renew = setInterval(() => void tls().then((c) => server.setSecureContext(c)).catch((e) => app.log('error', 'TLS certificate not renewed, the old one stays in use', { error: String(e.message).slice(0, 200) })), o.tlsRenewMs ?? 86_400_000);
      renew.unref();
      server.once('close', () => clearInterval(renew));
      return { server, port: (server.address() as { port: number }).port, close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }) };
    },
    tick: (now) => maintain(now ?? app.now()),
    async stop() { if (timer) clearInterval(timer); await o.db.close(); },
  };
  return self;
}

