// Audit categories for the filter (the contract's list, re-exported so the screens import one pure module), and the
// rule that decides which audit entries belong to one device.
import type { AuditEntry } from '../types.ts';
export { AUDIT_CATEGORIES as AUDIT_CATEGORY_IDS } from '../../../src/core/schema/audit.ts';

const asRec = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
/**
 * Whether an audit entry is about one device. Device entries carry the device as subject or target; a command entry has
 * the command type as subject and names its devices in after.selector.device_ids.
 */
export function touchesDevice(e: Pick<AuditEntry, 'subject' | 'target' | 'after'>, deviceId: string): boolean {
  if (e.subject === deviceId || e.target === deviceId) return true;
  const ids = asRec(asRec(e.after)?.selector)?.device_ids;
  return Array.isArray(ids) && ids.includes(deviceId);
}
/** History tab: commands and lifecycle changes only. */
export const isDeviceHistory = (e: Pick<AuditEntry, 'action' | 'subject' | 'target' | 'after'>, deviceId: string) => /^(command|device)\./.test(e.action) && touchesDevice(e, deviceId);
