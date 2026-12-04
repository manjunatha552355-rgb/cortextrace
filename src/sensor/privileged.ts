// Privileged-mode settings (item 75): what an admin may change, what it means in plain words, and the audit record.
// The fleet server (WS-C) signs the result into the policy bundle; this module is the shared validation both the
// console and the engine use, so "off by default, deliberate, visible, audited" is one definition.
import type { AuditInput } from '../core/schema.ts';
import { PRIVILEGED_CAPABILITIES, type PrivilegedCapability } from '../contracts/policy.ts';
import type { SensorState } from './manager.ts';

export const CAPABILITY_IMPACT: Record<PrivilegedCapability, { label: string; impact: string }> = {
  edr: { label: 'Endpoint detection and response', impact: 'Sees every process start, file change in sensitive places, network connection and DNS lookup on the device, and can stop malicious programs.' },
  device_control: { label: 'USB and removable media control', impact: 'Can make USB drives read-only or block them, and logs file names, sizes and hashes copied to them (never content).' },
  dlp_content_inspection: { label: 'Data loss prevention with content inspection', impact: "Reads the content of files being copied, uploaded, pasted or printed on the device. Only rule hits and hashes leave the device. Needs the employee's explicit consent." },
  isolation: { label: 'Network isolation', impact: 'Can cut the device off from everything except the CorteXtrace server when it is compromised.' },
  ransomware_protection: { label: 'Ransomware protection', impact: 'Watches for mass file encryption, keeps a short-lived protected copy of files that change fast, and can stop the process and restore files.' },
};

export interface PrivilegedModeRequest {
  actor: { id: string; role: string | null; type: 'user' | 'device' | 'system' };
  step_up: boolean;
  reason: string;
  group_id: string;
  enabled: boolean;
  capabilities: readonly PrivilegedCapability[];
  /** the notice version the employees will be shown before activation (item 76) */
  notice_version: string;
  /** true when that notice text says file content is read (required for dlp_content_inspection) */
  notice_covers_content_inspection: boolean;
  device_count: number;
}
export type PrivilegedPlan = { ok: true; section: { enabled: boolean; capabilities: PrivilegedCapability[]; notice_version: string }; impact: string[]; audit: AuditInput } | { ok: false; reason: string };

/** Enabling or changing privileged mode needs owner or admin, step-up authentication and a reason; it is per group, never per user. */
export function planPrivilegedMode(r: PrivilegedModeRequest): PrivilegedPlan {
  const no = (reason: string) => ({ ok: false as const, reason });
  if (r.actor.type !== 'user' || (r.actor.role !== 'owner' && r.actor.role !== 'admin')) return no('only an owner or admin can change privileged mode');
  if (!r.step_up) return no('step-up authentication is required');
  if (!r.reason.trim()) return no('a reason is required');
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/i.test(r.group_id)) return no('privileged mode is set per device group, never per user');
  const caps = [...new Set(r.capabilities)].filter((c) => PRIVILEGED_CAPABILITIES.includes(c));
  if (r.enabled) {
    if (!caps.length) return no('choose at least one capability');
    if (!r.notice_version.trim()) return no('a consent notice version is required before activation');
    if (caps.includes('dlp_content_inspection') && !r.notice_covers_content_inspection) return no('the notice must say that file content is read before DLP content inspection can be enabled');
  }
  return {
    ok: true,
    section: { enabled: r.enabled, capabilities: r.enabled ? caps : [], notice_version: r.notice_version },
    impact: r.enabled ? caps.map((c) => `${CAPABILITY_IMPACT[c].label}: ${CAPABILITY_IMPACT[c].impact}`) : ['The sensor and its rules are removed from the devices in this group. Employees are told.'],
    audit: { actor: { type: 'user', id: r.actor.id, role: r.actor.role, via: 'console' }, action: r.enabled ? 'privileged_mode.enabled' : 'privileged_mode.disabled', category: 'protection', target: r.group_id, subject: r.group_id, reason: r.reason, after: { capabilities: r.enabled ? caps : [], notice_version: r.notice_version, device_count: r.device_count } },
  };
}

/** Plain-words status for the device page and the tray ("Advanced protection on"). */
export function sensorStatusText(state: SensorState, missing: readonly string[] = []): { label: string; tone: 'ok' | 'warn' | 'bad' | 'off'; tray: string | null } {
  switch (state) {
    case 'active': return { label: 'Advanced protection on', tone: 'ok', tray: 'Advanced protection on' };
    case 'degraded': return { label: `Degraded: missing approval ${missing.join(', ') || 'unknown'}`, tone: 'warn', tray: 'Advanced protection partly on' };
    case 'awaiting_consent': return { label: 'Waiting for the employee to read and accept the notice', tone: 'warn', tray: null };
    case 'heartbeat_lost': return { label: 'The sensor stopped reporting', tone: 'bad', tray: 'Advanced protection not responding' };
    case 'refused': return { label: 'The sensor could not be verified and is ignored', tone: 'bad', tray: null };
    case 'connecting': case 'ready': return { label: 'Connecting to the sensor', tone: 'warn', tray: null };
    case 'disabled': return { label: 'Privileged mode was turned off', tone: 'off', tray: null };
    default: return { label: 'Privileged mode is off', tone: 'off', tray: null };
  }
}
