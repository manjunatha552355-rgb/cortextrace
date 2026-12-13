// Enrolment, certificates and the device inventory (item 17; device page of item 63 reads these fields).
import { randomUUID } from 'node:crypto';
import { issueDeviceCert, type Ca } from '../../src/fleet/pki.ts';
import { ApiError, notFound, deviceVisibility, type Ctx, type Handler } from '../app.ts';
import { randomId, randomToken, sha256 } from '../crypto.ts';
import type { Tenancy } from '../tenancy.ts';
import type { Q } from '../db.ts';

const DAY = 86_400_000;
export const STALE_MS = 15 * 60_000;

export interface Pki { ca: Ca; chain_pem: string; /** fingerprint of the root behind the server's own certificate; null when the organisation brought its certificate */ server_root_sha256: string | null }

export function deviceView(r: Record<string, any>, now: number) {
  const lastSeen = r.last_seen == null ? null : Number(r.last_seen);
  // the frozen device status enum has no 'quarantined': shown as stale (contract change request); the audit log carries the reason
  const status = r.status === 'quarantined' ? 'stale' : r.status === 'active' && lastSeen != null && now - lastSeen > STALE_MS ? 'stale' : r.status;
  return {
    device_id: r.device_id, hostname: r.hostname, os: r.os, os_version: r.os_version, mode: r.mode, owner_user_id: r.owner_user_id, tags: r.tags,
    status, isolation_state: r.isolation_state, cert_fingerprint: r.cert_fingerprint ?? null, cert_not_after: r.cert_not_after == null ? null : Number(r.cert_not_after),
    last_seen: lastSeen, engine_version: r.engine_version, sensor_version: r.sensor_version, sensor_capabilities: r.sensor_capabilities,
    bundle_sha256: r.bundle_sha256, health_score: r.health_score, mdm_id: null, mdm_compliant: null, created_at: Number(r.created_at), updated_at: Number(r.updated_at),
  };
}

const DEVICE_SELECT = `SELECT d.*, c.fingerprint AS cert_fingerprint, c.not_after AS cert_not_after FROM devices d
  LEFT JOIN LATERAL (SELECT fingerprint, not_after FROM certificates c WHERE c.device_id = d.device_id AND c.revoked_at IS NULL ORDER BY not_after DESC LIMIT 1) c ON true`;

export async function loadDevice(ctx: Ctx, id: string) {
  const p: unknown[] = [id];
  const vis = deviceVisibility(ctx.principal, p);
  const r = (await ctx.q(`${DEVICE_SELECT} WHERE d.device_id = $1 AND ${vis}`, p))[0];
  if (!r) throw notFound('device not found');
  return r;
}

/**
 * One command per system, for an installed app. Values are written --key=value: Electron reorders separate words when the app is
 * already running, and on Windows refuses to start when a plain URL is followed by another option. The Windows one is PowerShell
 * and finds the app whether it was installed for one person (setup) or for the computer (MSI).
 */
const installCommands = (url: string, token: string, rootSha256: string | null) => {
  const args = `--enrol --server=${url} --token=${token}${rootSha256 ? ` --ca-sha256=${rootSha256}` : ''}`;
  return {
    windows: `& (Get-Item "$env:LOCALAPPDATA\\Programs\\Cortextrace\\Cortextrace.exe","$env:ProgramFiles\\Cortextrace\\Cortextrace.exe" -ErrorAction SilentlyContinue | Select-Object -First 1).FullName ${args}`,
    macos: `/Applications/Cortextrace.app/Contents/MacOS/Cortextrace ${args}`,
    linux: `cortextrace ${args}`,
  };
};

const tokenView = (r: Record<string, any>) => ({
  token_id: r.token_id, tags: r.tags, mode: r.mode, max_uses: r.max_uses, used: r.used, expires_at: Number(r.expires_at), created_by: r.created_by, created_at: Number(r.created_at),
});

export function deviceHandlers(d: { tenancy: Tenancy; pki: () => Pki }): Record<string, Handler> {
  return {
    async createEnrolmentToken(ctx) {
      const b = ctx.body;
      if (b.expires_at <= ctx.app.now()) throw new ApiError(422, 'validation_failed', 'expires_at must be in the future');
      const token = randomToken('cte_');
      const row = { token_id: randomId('et_'), tags: b.tags, mode: b.mode, max_uses: b.max_uses, used: 0, expires_at: b.expires_at, created_by: ctx.principal.id, created_at: ctx.app.now() };
      await ctx.q('INSERT INTO enrolment_tokens (token_id, token_hash, tags, mode, max_uses, expires_at, note, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
        [row.token_id, sha256(token), row.tags, row.mode, row.max_uses, row.expires_at, b.note ?? null, row.created_by, row.created_at]);
      await ctx.audit({ action: 'enrolment_token.created', category: 'identity', target: row.token_id, after: { tags: row.tags, mode: row.mode, max_uses: row.max_uses, expires_at: row.expires_at } });
      return { ...row, token, install_commands: installCommands(ctx.app.config.public_url, token, d.pki().server_root_sha256) };
    },
    async listEnrolmentTokens(ctx) {
      const after = ctx.query.cursor ?? '';
      const limit = ctx.query.limit ?? 100;
      const rows = await ctx.q('SELECT * FROM enrolment_tokens WHERE token_id > $1 ORDER BY token_id LIMIT $2', [after, limit + 1]);
      return { items: rows.slice(0, limit).map(tokenView), next_cursor: rows.length > limit ? rows[limit - 1]!.token_id : null };
    },

    async enrol(ctx) {
      ctx.app.rateLimit(`enrol:${ctx.req.remote}`, ctx.app.config.limits.enrol_per_minute);
      const b = ctx.body;
      const hash = sha256(b.token);
      const tenant = (await ctx.q<{ t: string | null }>('SELECT ct_enrolment_tenant($1) AS t', [hash]))[0]?.t;
      if (!tenant) throw new ApiError(401, 'enrolment_token_invalid', 'enrolment token unknown, expired or used up');
      const now = ctx.app.now();
      return ctx.tx(tenant, async (q, store) => {
        const tok = (await q('SELECT * FROM enrolment_tokens WHERE token_hash = $1 FOR UPDATE', [hash]))[0];
        if (!tok || Number(tok.expires_at) <= now || tok.used >= tok.max_uses) throw new ApiError(401, 'enrolment_token_invalid', 'enrolment token unknown, expired or used up');
        const deviceId = randomUUID();
        const pki = d.pki();
        let cert;
        try { cert = await issueDeviceCert(pki.ca, b.csr_pem, { tenant_id: tenant, device_id: deviceId }); }
        catch (e) { throw new ApiError(422, 'validation_failed', `csr_pem: ${(e as Error).message}`); }
        await q('UPDATE enrolment_tokens SET used = used + 1 WHERE token_id = $1', [tok.token_id]);
        await q(`INSERT INTO devices (device_id, hostname, os, os_version, arch, mode, tags, engine_version, sensor_version, hardware_serial_sha256, last_seen, created_at, updated_at, created_by)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,$11,$12)`,
          [deviceId, b.device.hostname, b.device.os, b.device.os_version, b.device.arch, tok.mode, tok.tags, b.device.engine_version, b.device.sensor_version, b.device.hardware_serial_sha256, now, `enrolment_token:${tok.token_id}`]);
        await q('INSERT INTO certificates (serial, device_id, fingerprint, not_after, created_at) VALUES ($1,$2,$3,$4,$5)', [cert.serial, deviceId, cert.fingerprint, cert.not_after, now]);
        await store.appendAudit({ actor: { type: 'device', id: deviceId, role: null, via: 'enrol' }, action: 'device.enrolled', category: 'identity', target: deviceId, subject: deviceId,
          after: { hostname: b.device.hostname, os: b.device.os, tags: tok.tags, cert_fingerprint: cert.fingerprint }, links: {}, request_id: ctx.request_id, tenant_id: tenant });
        const base = ctx.app.config.public_url;
        return {
          certificate_pem: cert.pem, chain_pem: pki.chain_pem, serial: cert.serial, not_after: cert.not_after, renew_after: now + 20 * DAY,
          device_id: deviceId, tenant_id: tenant, server_keys: await d.tenancy.publicKeys(q), grpc_endpoint: base, https_endpoint: base,
        };
      });
    },

    async renewCertificate(ctx) {
      const p = ctx.principal as Extract<typeof ctx.principal, { kind: 'device' }>;
      const now = ctx.app.now();
      const cur = (await ctx.q('SELECT not_after FROM certificates WHERE fingerprint = $1', [p.fingerprint]))[0];
      if (cur && Number(cur.not_after) - now > 10 * DAY + 60_000) throw new ApiError(409, 'conflict', 'too early: renew from 20 days into the 30-day certificate');
      let cert;
      try { cert = await issueDeviceCert(d.pki().ca, ctx.body.csr_pem, { tenant_id: p.tenant_id, device_id: p.device_id }); }
      catch (e) { throw new ApiError(422, 'validation_failed', `csr_pem: ${(e as Error).message}`); }
      await ctx.q('INSERT INTO certificates (serial, device_id, fingerprint, not_after, created_at) VALUES ($1,$2,$3,$4,$5)', [cert.serial, p.device_id, cert.fingerprint, cert.not_after, now]);
      await ctx.audit({ action: 'device.certificate_renewed', category: 'identity', target: p.device_id, subject: p.device_id, after: { cert_fingerprint: cert.fingerprint } });
      return { certificate_pem: cert.pem, chain_pem: d.pki().chain_pem, serial: cert.serial, not_after: cert.not_after, renew_after: now + 20 * DAY };
    },

    async listDevices(ctx) {
      const qq = ctx.query;
      const p: unknown[] = [];
      const w = [deviceVisibility(ctx.principal, p)];
      const add = (sql: string, v: unknown) => { p.push(v); w.push(sql.replaceAll('?', `$${p.length}`)); };
      const now = ctx.app.now();
      if (qq.os) add('d.os = ?', qq.os);
      if (qq.tag) add('jsonb_exists(d.tags, ?)', qq.tag);
      if (qq.group) add('jsonb_exists(d.groups, ?)', qq.group);
      if (qq.status === 'stale') add(`d.status = 'active' AND d.last_seen < ?`, now - STALE_MS);
      else if (qq.status === 'active') add(`d.status = 'active' AND d.last_seen >= ?`, now - STALE_MS);
      else if (qq.status) add('d.status = ?', qq.status);
      if (qq.health === 'healthy') w.push('d.health_score >= 80');
      if (qq.health === 'needs_attention') w.push('d.health_score >= 50 AND d.health_score < 80');
      if (qq.health === 'at_risk') w.push('d.health_score < 50');
      if (qq.cursor) add('d.device_id > ?', qq.cursor);
      const limit = qq.limit ?? 100;
      p.push(limit + 1);
      const sql = `${DEVICE_SELECT} WHERE ${w.join(' AND ')} ORDER BY d.device_id LIMIT $${p.length}`;
      const rows = await ctx.q(sql, p);
      return { items: rows.slice(0, limit).map((r) => deviceView(r, now)), next_cursor: rows.length > limit ? rows[limit - 1]!.device_id : null };
    },
    async getDevice(ctx) { return deviceView(await loadDevice(ctx, ctx.params.id!), ctx.app.now()); },
    async issueUninstallToken(ctx) {
      await loadDevice(ctx, ctx.params.id!); // 404 for another tenant's or an invisible device
      return issueUninstallToken(ctx, ctx.params.id!, ctx.body.reason);
    },
    async consumeUninstallToken(ctx) {
      const p = ctx.principal as Extract<typeof ctx.principal, { kind: 'device' }>;
      ctx.app.rateLimit(`uninstall:${p.device_id}`, 10);
      if (!(await consumeUninstallToken(ctx.q, p.device_id, ctx.body.token, ctx.app.now()))) throw new ApiError(403, 'forbidden', 'uninstall token unknown, used, expired or issued for another device');
      await ctx.audit({ action: 'device.uninstall_token_used', category: 'protection', target: p.device_id, subject: p.device_id });
      return { valid: true as const };
    },
    async revokeDevice(ctx) {
      const dev = await loadDevice(ctx, ctx.params.id!);
      const now = ctx.app.now();
      const certs = await ctx.q<{ fingerprint: string }>('UPDATE certificates SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL RETURNING fingerprint', [dev.device_id, now]);
      await ctx.q(`UPDATE devices SET status = 'revoked', updated_at = $2 WHERE device_id = $1`, [dev.device_id, now]);
      for (const c of certs) ctx.app.invalidateDevice(c.fingerprint);
      await ctx.audit({ action: 'device.revoked', category: 'identity', target: dev.device_id, subject: dev.device_id, reason: ctx.body.reason, after: { certificates: certs.length } });
      return deviceView({ ...(await loadDevice(ctx, dev.device_id)) }, now);
    },
  };
}

/** Liveness from any device-channel call; written at most once a minute per device. */
export async function touchDevice(q: Q, deviceId: string, now: number) {
  await q('UPDATE devices SET last_seen = $2 WHERE device_id = $1 AND (last_seen IS NULL OR last_seen < $3)', [deviceId, now, now - 60_000]);
}

// ---------- item 31: uninstall tokens (routes added by decision WSC-17) ----------
export const UNINSTALL_TOKEN_TTL_MS = 30 * 60_000;

/** Issues a one-time, time-limited uninstall token for one device; stored hashed, shown once, audited. */
export async function issueUninstallToken(ctx: Pick<Ctx, 'q' | 'audit' | 'app' | 'principal'>, deviceId: string, reason: string) {
  const dev = (await ctx.q('SELECT device_id FROM devices WHERE device_id = $1', [deviceId]))[0];
  if (!dev) throw notFound('device not found');
  const now = ctx.app.now();
  const token = randomToken('ctu_');
  await ctx.q('INSERT INTO uninstall_tokens (token_hash, device_id, issued_by, reason, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)', [sha256(token), deviceId, ctx.principal.id, reason, now, now + UNINSTALL_TOKEN_TTL_MS]);
  await ctx.audit({ action: 'device.uninstall_token_issued', category: 'protection', target: deviceId, subject: deviceId, reason, after: { expires_at: now + UNINSTALL_TOKEN_TTL_MS } });
  return { token, expires_at: now + UNINSTALL_TOKEN_TTL_MS };
}

/** Called with the device's own certificate identity: valid for that device only, once, before it expires. */
export async function consumeUninstallToken(q: Q, deviceId: string, token: string, now: number): Promise<boolean> {
  const r = await q('UPDATE uninstall_tokens SET used_at = $3 WHERE token_hash = $1 AND device_id = $2 AND used_at IS NULL AND expires_at > $3 RETURNING 1', [sha256(token), deviceId, now]);
  return r.length === 1;
}
