// What a managed device tells the fleet about itself (items 63, 71, 73, 75, decision WSH-24): hardware and OS facts the
// engine can read at user level, the software it already inventories (item 50), the sensor's status in plain terms, and the
// rows the sensor left in the local sensor_* tables. Nothing is invented: a device without a verified sensor reports
// status `inactive` and empty finding lists, and the console says so.
import { arch, cpus, networkInterfaces, platform, release, totalmem, uptime, userInfo, version } from 'node:os';
import type { DatabaseSync } from 'node:sqlite';
import { sensorStateReport } from '../contracts/fleet-sensor.ts';
import type { z } from 'zod';
import type { SensorManager } from './manager.ts';

export type SensorStateReport = z.infer<typeof sensorStateReport>;
type Status = ReturnType<SensorManager['status']>;
type Row = Record<string, unknown>;

const KIND: Record<string, 'app' | 'agent_extension' | 'mcp_package' | 'model_runtime' | 'package'> = { app: 'app', ide_extension: 'agent_extension', mcp_server: 'mcp_package', model_runtime: 'model_runtime', package: 'package', cli: 'app', portable: 'app', browser_extension: 'app', model: 'model_runtime' };
const CAP = (c: string) => c.replace(/^CAPABILITY_/, '').toLowerCase();

/** The sensor state in the console's words. A sensor that is not connected, not verified or not allowed to run is `inactive`; one waiting for an OS approval says so. */
export function sensorStatus(s: Status): NonNullable<SensorStateReport['sensor']> {
  const missing = s.missing_approvals.map((m) => ({ approval: String(m.approval).slice(0, 64), detail: String(m.detail).slice(0, 500) }));
  const status = s.state === 'active' ? 'active' : s.state === 'degraded' || s.state === 'heartbeat_lost' ? 'degraded' : s.state === 'awaiting_consent' ? 'awaiting_consent' : missing.length ? 'awaiting_os_approval' : s.state === 'disabled' ? 'disabled' : 'inactive';
  const active = status === 'active' || status === 'degraded' ? ((s.activation?.active ?? []) as string[]).map(CAP).filter((c): c is 'edr' | 'device_control' | 'dlp_content_inspection' | 'isolation' | 'ransomware_protection' => ['edr', 'device_control', 'dlp_content_inspection', 'isolation', 'ransomware_protection'].includes(c)) : [];
  return { status, version: s.sensor_version ? String(s.sensor_version).slice(0, 32) : null, active, missing_approvals: missing.slice(0, 16), other_edr: s.other_edr ? String(s.other_edr).slice(0, 100) : null, compat_mode: s.compat_mode };
}

/** Inventory from what the engine can read without elevated rights. `serial` is the hash of the hardware serial the fleet already holds from enrolment (never the serial itself). */
export function inventory(db: DatabaseSync, deviceId: string): NonNullable<SensorStateReport['inventory']> {
  const cpu = cpus();
  const ifaces = Object.values(networkInterfaces()).flat().filter((i): i is NonNullable<typeof i> => !!i && !i.internal);
  let software: NonNullable<SensorStateReport['inventory']>['software'] = [];
  try {
    const rows = db.prepare('SELECT kind, name, vendor, version FROM wse_inventory_items WHERE device_id = ? ORDER BY name LIMIT 2000').all(deviceId) as Row[];
    // packages are named `py:name` or `npm:name` by the inventory: that is the ecosystem OSV needs
    software = rows.map((r) => { const n = String(r.name); const eco = n.startsWith('py:') ? 'PyPI' : n.startsWith('npm:') ? 'npm' : undefined; return { name: n.slice(0, 200), ...(r.vendor ? { vendor: String(r.vendor).slice(0, 100) } : {}), version: r.version == null ? null : String(r.version).slice(0, 64), kind: KIND[String(r.kind)] ?? 'app', ...(eco ? { ecosystem: eco } : {}) }; });
  } catch { /* the inventory table is created by WS-E migrations; an older database has none */ }
  let user = '';
  try { user = userInfo().username; } catch { /* no passwd entry (containers) */ }
  return {
    hardware: { model: null, cpu: cpu[0]?.model.slice(0, 200) ?? null, cpu_cores: cpu.length || null, ram_mb: Math.round(totalmem() / 1_048_576), disk_gb: null, serial_sha256: null },
    os: { name: platform().slice(0, 100), version: release().slice(0, 64), build: version().slice(0, 64) || arch(), last_boot: Math.round(Date.now() - uptime() * 1000) },
    users: user ? [user.slice(0, 200)] : [], ips: [...new Set(ifaces.map((i) => i.address))].slice(0, 32), macs: [...new Set(ifaces.map((i) => i.mac).filter((m) => m && m !== '00:00:00:00:00:00'))].slice(0, 32), security_products: [], software,
  };
}

const all = (db: DatabaseSync, sql: string): Row[] => { try { return db.prepare(sql).all() as Row[]; } catch { return []; } };
const arr = (v: unknown): string[] => { try { const x = JSON.parse(String(v)); return Array.isArray(x) ? x.map(String) : []; } catch { return []; } };

/** The report for this device. `withInventory` is false until the device is managed and consent allows it (item 63 security: inventory only after consent). */
export function buildSensorReport(d: { db: DatabaseSync; deviceId: string; status: Status; withInventory: boolean }): SensorStateReport {
  const q = all(d.db, 'SELECT * FROM sensor_quarantine ORDER BY quarantined_at DESC LIMIT 500');
  const inc = all(d.db, 'SELECT * FROM sensor_ransomware_events ORDER BY ts DESC LIMIT 100');
  const mail = all(d.db, 'SELECT * FROM sensor_mail_verdicts ORDER BY ts DESC LIMIT 500');
  const ext = all(d.db, 'SELECT * FROM sensor_browser_extensions ORDER BY seen_at DESC LIMIT 500');
  const report: SensorStateReport = {
    sensor: sensorStatus(d.status),
    ...(d.withInventory ? { inventory: inventory(d.db, d.deviceId) } : {}),
    quarantine: q.map((r) => ({ quarantine_id: String(r.quarantine_id), sha256: String(r.sha256), original_path: String(r.original_path).slice(0, 4096), reason: String(r.reason).slice(0, 500), quarantined_at: Number(r.quarantined_at), restored_at: r.restored_at == null ? null : Number(r.restored_at), restored_by: r.restored_by == null ? null : String(r.restored_by).slice(0, 200) })),
    incidents: inc.map((r) => ({ pid: Number(r.pid), ts: Number(r.ts), signal: String(r.signal).slice(0, 64), files_affected: Number(r.files_affected), cached_files: Number(r.cached_files), process_chain: arr(r.process_chain).slice(0, 16), status: (['open', 'restoring', 'restored', 'closed'].includes(String(r.status)) ? String(r.status) : 'open') as 'open' })),
    mail_verdicts: mail.map((r) => ({ message_id_hash: String(r.message_id_hash), sender_domain: String(r.sender_domain).slice(0, 253), verdict: String(r.verdict) as 'clean', signals: arr(r.signals).slice(0, 30).map((x) => x.slice(0, 300)), action: String(r.action) as 'none', ts: Number(r.ts), target_user: r.target_user == null ? null : String(r.target_user).slice(0, 200), banner: r.banner == null ? null : String(r.banner).slice(0, 500) })),
    extensions: ext.map((r) => ({ browser: String(r.browser) as 'chrome', ext_id: String(r.ext_id), name: String(r.name ?? r.ext_id).slice(0, 200), version: String(r.version).slice(0, 64), permissions: arr(r.permissions).slice(0, 100), install_source: String(r.install_source ?? 'unknown') as 'unknown', publisher_verified: !!r.publisher_verified, recent_owner_change: !!r.recent_owner_change, threat_intel_hit: !!r.threat_intel_hit, sends_page_content_to_ai: !!r.sends_page_content_to_ai, seen_at: Number(r.seen_at) })),
  };
  return sensorStateReport.parse(report);
}
