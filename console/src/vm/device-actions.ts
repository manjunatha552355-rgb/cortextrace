// Device actions (items 69, 70, 31) as the console offers them: which route, what the impact dialog says, and
// whether the action is critical (typed confirmation of the device name, per the server's CRITICAL_COMMANDS rule).
import type { Device } from '../types.ts';
import type { ConsoleKey } from '../strings.ts';

export type ActionId = 'lock' | 'wipe' | 'isolate' | 'release' | 'uninstall' | 'revoke';
export interface ActionPlan {
  id: ActionId;
  label: ConsoleKey; title: ConsoleKey; impact: ConsoleKey;
  /** true: the dialog asks for the device name before Confirm enables */
  critical: boolean;
  destructive: boolean;
  route: { method: 'POST'; path: string; body: (reason: string, o: { lockMessage?: string; typed?: string }) => Record<string, unknown> };
  /** the server may hold the command for a second approver (wipe) */
  twoPerson: boolean;
  /** the action is only offered in these states */
  when: (d: Device) => boolean;
}

const action = (type: string) => (reason: string, o: { lockMessage?: string; typed?: string }) => ({
  type, reason, params: type === 'lock' && o.lockMessage ? { lock_message: o.lockMessage } : {}, ...(o.typed ? { typed_confirmation: o.typed } : {}),
});
const live = (d: Device) => d.status !== 'revoked' && d.status !== 'retired';

export const ACTIONS: ActionPlan[] = [
  { id: 'lock', label: 'device.action.lock', title: 'device.confirm.lock', impact: 'device.impact.lock', critical: false, destructive: false, twoPerson: false, when: live,
    route: { method: 'POST', path: '/v2/devices/{id}/actions', body: action('lock') } },
  { id: 'isolate', label: 'device.action.isolate', title: 'device.confirm.isolate', impact: 'device.impact.isolate', critical: true, destructive: true, twoPerson: false, when: (d) => live(d) && d.isolation_state === 'none',
    route: { method: 'POST', path: '/v2/devices/{id}/actions', body: action('isolate') } },
  { id: 'release', label: 'device.action.release', title: 'device.confirm.release', impact: 'device.impact.release', critical: false, destructive: false, twoPerson: false, when: (d) => live(d) && d.isolation_state !== 'none',
    route: { method: 'POST', path: '/v2/devices/{id}/actions', body: action('release') } },
  { id: 'wipe', label: 'device.action.wipe', title: 'device.confirm.wipe', impact: 'device.impact.wipe', critical: true, destructive: true, twoPerson: true, when: live,
    route: { method: 'POST', path: '/v2/devices/{id}/actions', body: action('wipe_selective') } },
  { id: 'uninstall', label: 'device.action.uninstall', title: 'device.confirm.uninstall', impact: 'device.impact.uninstall', critical: false, destructive: true, twoPerson: false, when: live,
    route: { method: 'POST', path: '/v2/devices/{id}/uninstall-token', body: (reason) => ({ reason }) } },
  { id: 'revoke', label: 'device.action.revoke', title: 'device.confirm.revoke', impact: 'device.impact.revoke', critical: true, destructive: true, twoPerson: false, when: (d) => d.status !== 'revoked',
    route: { method: 'POST', path: '/v2/devices/{id}/revoke', body: (reason) => ({ reason }) } },
];
export const pathFor = (p: ActionPlan, deviceId: string) => p.route.path.replace('{id}', encodeURIComponent(deviceId));
/** Critical actions need the device name typed exactly (the server compares it with the hostname). */
export const typedPhrase = (p: ActionPlan, d: Pick<Device, 'hostname'>): string | undefined => (p.critical ? d.hostname : undefined);
