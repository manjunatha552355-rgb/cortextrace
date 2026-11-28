// Device connection health (item 17 edge cases): a certificate used from two hosts (cloned VM) and a wrong device clock.
// Both run on the authenticated device path of FleetApp; neither needs a new route (quarantine release is a service
// function, its route is a contract change request).
import type { Db } from './db.ts';
import { pgConfigStore } from './storage/pg-config-store.ts';

const SYSTEM = { type: 'system' as const, id: 'fleet-health', role: null, via: 'fleet' };

/**
 * Two hosts using one certificate alternate: A, B, A. A device that moved (new network, restart, new process) only goes
 * A then B and never back, so it is not flagged. A "host" is the endpoint's per-process instance id when it sends one
 * (robust against NAT), else the source address.
 * ponytail: per node, in memory. Behind a load balancer the nodes see different halves of the traffic; a shared
 * counter (Redis or a Postgres row) is the upgrade if single-node sightings prove too sparse.
 */
export class DuplicateCertDetector {
  private hist = new Map<string, { host: string; at: number }[]>();
  /** true when this sighting proves the certificate is in use on two hosts at once */
  observe(fingerprint: string, host: string, now: number, windowMs: number): boolean {
    const h = (this.hist.get(fingerprint) ?? []).filter((e) => now - e.at <= windowMs);
    const last = h.at(-1);
    let dup = false;
    if (last && last.host !== host) dup = h.some((e) => e.host === host); // the new host was here before the other one appeared
    if (!last || last.host !== host) h.push({ host, at: now }); else last.at = now;
    this.hist.set(fingerprint, h.slice(-16));
    if (this.hist.size > 100_000) this.hist.clear();
    return dup;
  }
  forget(fingerprint: string) { this.hist.delete(fingerprint); }
}

export const hostOf = (headers: Record<string, string | undefined>, remote: string) => {
  const inst = headers['x-ct-instance'];
  return inst && /^[A-Za-z0-9]{8,64}$/.test(inst) ? `i:${inst}` : `ip:${remote}`;
};

/** Marks the device quarantined (the server refuses its certificate), audits it and alerts. Returns true when it changed. */
export async function quarantineDevice(db: Db, tenantId: string, deviceId: string, reason: string, now: number, alert: (a: { severity: string; title: string; detail: string }) => void): Promise<boolean> {
  const changed = await db.tx(tenantId, async (q) => {
    const r = await q(`UPDATE devices SET status = 'quarantined', protection = 'degraded', protection_reason = $2, updated_at = $3 WHERE device_id = $1 AND status IN ('active','stale') RETURNING device_id`, [deviceId, reason, now]);
    if (!r[0]) return false;
    await pgConfigStore(q, tenantId).appendAudit({ actor: SYSTEM, action: 'device.quarantined', category: 'protection', target: deviceId, subject: deviceId, tenant_id: tenantId, reason, after: { severity: 'HIGH', cause: 'duplicate_certificate' } });
    return true;
  });
  if (changed) alert({ severity: 'HIGH', title: 'Device certificate in use on two hosts', detail: `${deviceId}: ${reason}. The device is quarantined; revoke and re-enrol it, or release it if this was a false alarm.` });
  return changed;
}

/** Admin decision that the duplicate sighting was a false alarm. Audited with the reason. (Route: contract change request.) */
export async function releaseQuarantine(db: Db, tenantId: string, deviceId: string, by: string, reason: string, now: number, invalidate: () => void): Promise<boolean> {
  const done = await db.tx(tenantId, async (q) => {
    const r = await q(`UPDATE devices SET status = 'active', protection = 'protected', protection_reason = NULL, updated_at = $2 WHERE device_id = $1 AND status = 'quarantined' RETURNING device_id`, [deviceId, now]);
    if (!r[0]) return false;
    await pgConfigStore(q, tenantId).appendAudit({ actor: { type: 'user', id: by, role: 'admin', via: 'fleet' }, action: 'device.quarantine_released', category: 'protection', target: deviceId, subject: deviceId, tenant_id: tenantId, reason });
    return true;
  });
  if (done) invalidate(); // nodes cache the refusal for up to 15 s
  return done;
}

/**
 * Records the device-vs-server clock difference (device time comes from the `x-ct-time` header the endpoint sends on
 * every call). Alerts once when it goes above the threshold and once when it is back; writes the column only when it
 * moved by more than 30 s, so a healthy fleet does not turn every heartbeat into a write.
 */
export class ClockSkewTracker {
  private last = new Map<string, { skew: number; alerting: boolean }>();
  async note(db: Db, tenantId: string, deviceId: string, deviceMs: number, now: number, thresholdMs: number, alert: (a: { severity: string; title: string; detail: string }) => void) {
    const skew = deviceMs - now;
    let prev = this.last.get(deviceId);
    if (!prev) {
      const row = (await db.tx(tenantId, (q) => q('SELECT clock_skew_ms FROM devices WHERE device_id = $1', [deviceId])))[0];
      prev = { skew: row?.clock_skew_ms == null ? Number.NaN : Number(row.clock_skew_ms), alerting: row?.clock_skew_ms != null && Math.abs(Number(row.clock_skew_ms)) > thresholdMs };
    }
    const alerting = Math.abs(skew) > thresholdMs;
    const moved = Number.isNaN(prev.skew) || Math.abs(skew - prev.skew) > 30_000 || alerting !== prev.alerting;
    this.last.set(deviceId, { skew: moved ? skew : prev.skew, alerting });
    if (this.last.size > 200_000) this.last.clear();
    if (!moved) return;
    await db.tx(tenantId, async (q) => {
      await q('UPDATE devices SET clock_skew_ms = $2, clock_skew_at = $3 WHERE device_id = $1', [deviceId, skew, now]);
      if (alerting !== prev!.alerting) {
        await pgConfigStore(q, tenantId).appendAudit({ actor: SYSTEM, action: alerting ? 'device.clock_skew' : 'device.clock_skew_cleared', category: 'protection', target: deviceId, subject: deviceId, tenant_id: tenantId,
          reason: alerting ? `device clock is ${Math.round(skew / 1000)} s off the server (limit ${Math.round(thresholdMs / 1000)} s)` : 'device clock is back within the limit', after: { severity: alerting ? 'MEDIUM' : 'INFO', skew_ms: skew, threshold_ms: thresholdMs } });
      }
    });
    if (alerting && !prev.alerting) alert({ severity: 'MEDIUM', title: 'Device clock is wrong', detail: `${deviceId}: ${Math.round(skew / 1000)} s from the server. Certificates and event times on this device are unreliable.` });
  }
}

/** Devices whose clock is off by more than the threshold, worst first (feeds the console's device health). */
export async function clockSkewReport(db: Db, tenantId: string, thresholdMs: number) {
  const rows = await db.tx(tenantId, (q) => q('SELECT device_id, hostname, clock_skew_ms, clock_skew_at FROM devices WHERE abs(clock_skew_ms) > $1 ORDER BY abs(clock_skew_ms) DESC LIMIT 1000', [thresholdMs]));
  return rows.map((r) => ({ device_id: r.device_id as string, hostname: r.hostname as string, skew_ms: Number(r.clock_skew_ms), measured_at: Number(r.clock_skew_at) }));
}
