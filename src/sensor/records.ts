// Detail rows the sensor reports (WSH-28): quarantine, mail verdicts and browser extensions go into the local sensor_*
// tables (and from there into the device report to the fleet); a ransomware signal also opens or extends a local incident
// row with the process chain. Content is never part of any of these: paths, hashes, domains and permission names only.
import type { DatabaseSync } from 'node:sqlite';
import { scoreExtension, type Extension } from './posture.ts';

export const RECORD_KINDS = ['quarantine_record', 'mail_verdict', 'extension_record'] as const;
type Body = Record<string, any>;
const j = (v: unknown) => JSON.stringify(v ?? []);

export function recordSensorRows(db: DatabaseSync, deviceId: string, kind: string, b: Body, ts: number) {
  if (kind === 'quarantine_record') {
    db.prepare(`INSERT INTO sensor_quarantine (quarantine_id, sha256, original_path, device_id, reason, quarantined_at, restored_at, restored_by) VALUES (?,?,?,?,?,?,?,?)
      ON CONFLICT(quarantine_id) DO UPDATE SET restored_at = excluded.restored_at, restored_by = excluded.restored_by`)
      .run(b.quarantine_id, b.sha256, b.original_path, deviceId, b.reason, b.quarantined_at_ms, b.restored_at_ms ?? null, b.restored_by ?? null);
  } else if (kind === 'mail_verdict') {
    db.prepare(`INSERT INTO sensor_mail_verdicts (message_id_hash, sender_domain, verdict, signals, action, ts, target_user, banner) VALUES (?,?,?,?,?,?,?,?)
      ON CONFLICT(message_id_hash) DO UPDATE SET verdict = excluded.verdict, signals = excluded.signals, action = excluded.action, ts = excluded.ts, target_user = excluded.target_user, banner = excluded.banner`)
      .run(b.message_id_hash, b.sender_domain, b.verdict, j(b.signals), b.action, ts, b.target_user ?? null, b.banner ?? null);
  } else if (kind === 'extension_record') {
    const risk = scoreExtension(b as unknown as Extension).score;
    db.prepare(`INSERT INTO sensor_browser_extensions (browser, ext_id, version, permissions, risk_score, status, seen_at, name, install_source, publisher_verified, recent_owner_change, threat_intel_hit, sends_page_content_to_ai) VALUES (?,?,?,?,?,'audit',?,?,?,?,?,?,?)
      ON CONFLICT(browser, ext_id) DO UPDATE SET version = excluded.version, permissions = excluded.permissions, risk_score = excluded.risk_score, seen_at = excluded.seen_at, name = excluded.name, install_source = excluded.install_source,
        publisher_verified = excluded.publisher_verified, recent_owner_change = excluded.recent_owner_change, threat_intel_hit = excluded.threat_intel_hit, sends_page_content_to_ai = excluded.sends_page_content_to_ai`)
      .run(b.browser, b.ext_id, b.version, j(b.permissions), risk, ts, b.name, b.install_source, b.publisher_verified ? 1 : 0, b.recent_owner_change ? 1 : 0, b.threat_intel_hit ? 1 : 0, b.sends_page_content_to_ai ? 1 : 0);
  } else if (kind === 'ransomware_signal') {
    // one incident per process: signals within 10 minutes of the first belong to it
    const ex = db.prepare(`SELECT id, files_affected, cached_files, process_chain FROM sensor_ransomware_events WHERE pid = ? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 1`).get(b.pid, ts - 600_000, ts + 600_000) as Body | undefined;
    const chain = Array.isArray(b.process_chain) && b.process_chain.length ? b.process_chain : null;
    if (ex) db.prepare('UPDATE sensor_ransomware_events SET files_affected = ?, cached_files = ?, process_chain = COALESCE(?, process_chain) WHERE id = ?')
      .run(Math.max(Number(ex.files_affected), b.files_affected), Math.max(Number(ex.cached_files), b.cached_files), chain ? j(chain) : null, ex.id);
    else db.prepare(`INSERT INTO sensor_ransomware_events (ts, pid, signal, files_affected, cached_files, process_chain, status) VALUES (?,?,?,?,?,?,'open')`).run(ts, b.pid, b.signal, b.files_affected, b.cached_files, chain ? j(chain) : null);
  }
}
