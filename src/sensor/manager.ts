// Engine-side owner of the privileged sensor (items 62, 69, 70, 75; C-29 to C-32). Responsibilities:
//  - runs the SensorClient and trusts the sensor only after the signed hello verifies against a pinned install key;
//  - activates privileged mode only through gateActivation (fleet-signed bundle + the user's consent record);
//  - maps telemetry to engine events (endpoint rules, ATT&CK), raising alerts for HIGH and CRITICAL hits;
//  - executes fleet-signed device actions (isolate, release, process kill, lock, selective wipe) ONLY while a verified,
//    active sensor is connected, after the same authority checks the sensor makes, with an audit entry before and
//    after every action;
//  - never accepts a control command from the sensor (the channel has no such frame) and fails closed when the sensor
//    is absent, unverified, silent or the signature is wrong.
// Fail closed also means: personal mode and work-profile devices never start it.
import type { KeyObject } from 'node:crypto';
import { EventEmitter } from 'node:events';
import type { DatabaseSync } from 'node:sqlite';
import { SENSOR_ENDPOINTS } from '../contracts/sensor.ts';
import type { SignedEnvelope } from '../contracts/policy.ts';
import { fleetCommandSchema, type FleetCommand, TWO_PERSON_COMMANDS } from '../contracts/fleet.ts';
import type { AuditInput } from '../core/schema.ts';
import type { Config } from '../core/config.ts';
import { severityRank, type EventInput, type Severity } from '../core/schema.ts';
import { SensorClient, type SensorClientOptions } from './client.ts';
import { gateActivation, verifyEnvelope, type PinnedKeys } from './authority.ts';
import { cacheRangeId } from './ransomware.ts';
import { toEngineEvent, telemetryKind } from './link.ts';
import { RECORD_KINDS, recordSensorRows } from './records.ts';
import type { ActivationState, CapabilityReport, CommandResult, EnforcementCommand, SensorEventFrame } from './types.ts';

export type DeviceMode = 'managed' | 'work_profile' | 'personal';
export interface SensorTrust {
  sensorKeys: ReadonlyMap<string, KeyObject>;
  fleetKeys: PinnedKeys;
  deviceKey: KeyObject;
  deviceTags?: string[];
  tenantId: string;
  osUser: string;
  engineVersion: string;
  /** the applied signed policy bundle and the user's consent record (item 76); null until they exist */
  bundle: SignedEnvelope | null;
  consent: Uint8Array | null;
  mode: DeviceMode;
}
export interface SensorDeps {
  deviceId: string;
  cfg(): Config;
  enqueue(e: EventInput): void;
  audit(a: AuditInput): { seq: number };
  alert(ruleId: string, title: string, reason: string, severity: Severity): void;
  stopped(): boolean;
  db: DatabaseSync;
  /** item 38 (WS-G): called for every DNS lookup the sensor reports, so a lookup of a canary hostname can trigger */
  dnsObserver?: (name: string, pid: number | null, at: number) => void;
  /** every file_activity the sensor reports (hook integrity watches agent config paths) */
  fileObserver?: (path: string, pid: number | null, op: string) => void;
  /** item 69: user-level actions the sensor does not perform itself */
  handlers?: { lock?(message: string | null): Promise<void>; wipeSelective?(): Promise<{ removed: number }> };
  /** items 75, 76 (WS-D): false while the privacy notice is unacknowledged or consent is withdrawn; the privileged channel then stays closed */
  consentAllows?: () => boolean;
  clientOptions?: Partial<SensorClientOptions>;
  now?: () => number;
}
export type SensorState = 'off' | 'connecting' | 'refused' | 'ready' | 'awaiting_consent' | 'active' | 'degraded' | 'heartbeat_lost' | 'disabled';
export type ActionStatus = 'applied' | 'rejected' | 'failed' | 'unsupported' | 'deferred';
export interface ActionResult { command_id: string; status: ActionStatus; detail: string; retry_at?: number }

/** wipe commands wait this long after issue so the console's cancel window (item 69) can work */
export const WIPE_CANCEL_WINDOW_MS = 10 * 60_000;
const HEAVY: Severity[] = ['HIGH', 'CRITICAL'];

export class SensorManager extends EventEmitter {
  private d: SensorDeps;
  private client: SensorClient | null = null;
  private trust: SensorTrust | null = null;
  private seen = new Set<string>();
  private refusedReason: string | null = null;
  private activationReason = '';
  private flaggedAttachments = new Set<string>();
  /** state transitions the engine has already reported, so a flapping sensor does not flood alerts */
  private lostRaised = false;

  constructor(d: SensorDeps) { super(); this.d = d; }
  private now() { return (this.d.now ?? Date.now)(); }

  /** Starts the channel. Does nothing (and returns false) unless sensor.enabled, the device is managed, and trust material exists. */
  start(trust: SensorTrust): boolean {
    if (this.d.stopped()) return false;
    const c = this.d.cfg();
    this.stop();
    this.trust = trust;
    if (!c.sensor.enabled) { this.refusedReason = 'sensor.enabled is false'; return false; }
    if (trust.mode !== 'managed') {
      // item 74: work-profile and personal devices never run the privileged sensor
      this.refusedReason = `the privileged sensor is not used in ${trust.mode.replace('_', '-')} mode`;
      return false;
    }
    if (this.d.consentAllows && !this.d.consentAllows()) { this.refusedReason = 'the consent notice has not been acknowledged on this device (or consent was withdrawn)'; return false; }
    this.refusedReason = null;
    const endpoint = c.sensor.endpoint ?? SENSOR_ENDPOINTS[process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux'];
    const cl = new SensorClient({ endpoint, sensorKeys: trust.sensorKeys, deviceId: this.d.deviceId, osUser: trust.osUser, engineVersion: trust.engineVersion, ...this.d.clientOptions });
    this.client = cl;
    cl.on('ready', () => { this.lostRaised = false; void this.activate(); });
    cl.on('capabilities', (r: CapabilityReport) => this.emit('capabilities', r));
    cl.on('activation', (a: ActivationState) => this.onActivation(a));
    cl.on('event', (e: SensorEventFrame) => this.onEvent(e));
    cl.on('refused', (why: string) => this.onRefused(why));
    cl.on('disconnected', () => this.onDisconnected());
    cl.on('protection_disabled', () => this.raiseLost('heartbeat_lost'));
    cl.on('protection_restored', () => { this.lostRaised = false; this.emit('state'); });
    cl.start();
    return true;
  }

  stop() { this.client?.stop(); this.client = null; }
  /** true while a channel to the sensor is open or being opened */
  get running() { return !!this.client; }

  /** Re-offers activation (new bundle or a fresh consent record arrived). */
  update(patch: Partial<Pick<SensorTrust, 'bundle' | 'consent'>>) {
    if (!this.trust) return;
    Object.assign(this.trust, patch);
    if (this.client?.state === 'ready') void this.activate();
  }

  get state(): SensorState {
    const c = this.client;
    if (!this.d.cfg().sensor.enabled) return 'off';
    if (!c) return this.refusedReason && this.trust ? 'refused' : 'off';
    if (c.heartbeatLost) return 'heartbeat_lost';
    if (c.state === 'connecting' || c.state === 'authenticating' || c.state === 'idle') return this.refusedReason ? 'refused' : 'connecting';
    if (c.state !== 'ready') return 'off';
    const s = c.activation?.status;
    return s === 'ACTIVATION_STATUS_ACTIVE' ? 'active' : s === 'ACTIVATION_STATUS_DEGRADED' ? 'degraded' : s === 'ACTIVATION_STATUS_DISABLED' ? 'disabled'
      : s === 'ACTIVATION_STATUS_AWAITING_CONSENT' || s === 'ACTIVATION_STATUS_AWAITING_OS_APPROVAL' ? 'awaiting_consent' : 'ready';
  }

  /** a verified sensor with privileged mode on (degraded still enforces what it can) */
  get verified(): boolean { return this.state === 'active' || this.state === 'degraded'; }

  status() {
    const c = this.client;
    return {
      enabled: this.d.cfg().sensor.enabled, state: this.state, sensor_version: c?.sensorVersion || null, protocol_version: c?.protocolVersion || null,
      activation: c?.activation ?? null, capabilities: c?.capabilities ?? null, compat_mode: !!c?.capabilities?.compat_mode, other_edr: c?.capabilities?.other_edr || null,
      refused_reason: this.refusedReason, activation_reason: this.activationReason || null, last_heartbeat: c?.lastHeartbeatAt || null,
      missing_approvals: c?.capabilities?.missing_approvals ?? [],
    };
  }

  // ---------- activation (items 75, 76) ----------
  private async activate() {
    const t = this.trust, c = this.client;
    if (!t || !c || c.state !== 'ready') return;
    if (!t.bundle) { this.activationReason = 'waiting for a signed policy bundle'; this.emit('state'); return; }
    const g = gateActivation(t.bundle, t.consent, t.osUser, t.fleetKeys, t.deviceKey, this.now());
    if (!g.ok) {
      this.activationReason = g.reason;
      this.d.audit({ actor: sysActor(), action: 'sensor.activation_refused', category: 'protection', target: 'privileged_mode', subject: this.d.deviceId, reason: g.reason });
      this.emit('state');
      return;
    }
    try {
      const r = await c.activate(g.value);
      this.activationReason = r.reason;
      this.d.audit({ actor: sysActor(), action: 'sensor.activation', category: 'protection', target: 'privileged_mode', subject: this.d.deviceId, after: { status: r.status, active: r.active }, reason: r.reason || null });
    } catch (e) { this.activationReason = (e as Error).message; }
    this.emit('state');
  }

  private onActivation(a: ActivationState) {
    this.activationReason = a.reason;
    if (a.status === 'ACTIVATION_STATUS_DISABLED') this.d.audit({ actor: sysActor(), action: 'sensor.disabled', category: 'protection', target: 'privileged_mode', subject: this.d.deviceId, reason: a.reason || null });
    if (a.status === 'ACTIVATION_STATUS_DEGRADED') this.d.alert('sensor.degraded', 'Advanced protection is degraded', a.reason || 'a required approval is missing', 'MEDIUM');
    this.emit('state');
  }

  private onRefused(why: string) {
    this.refusedReason = why;
    // a failed signature, unpinned key or protocol violation is a security event, not a glitch
    if (!/unavailable|ENOENT|ECONN/.test(why)) {
      this.d.audit({ actor: sysActor(), action: 'sensor.refused', category: 'protection', target: 'sensor', subject: this.d.deviceId, reason: why });
      this.d.alert('sensor.untrusted', 'The endpoint sensor was refused', `${why}. The engine ignores everything it sends and rejects device actions that need it.`, 'HIGH');
    }
    this.emit('state');
  }

  private onDisconnected() {
    // an active sensor that disappears without a goodbye is tamper-grade; the watchdog covers the silent-but-connected case
    if (this.trust && this.d.cfg().sensor.enabled && !this.d.stopped() && this.client?.activation?.status === 'ACTIVATION_STATUS_ACTIVE') this.raiseLost('process_stopped');
    this.emit('state');
  }

  private raiseLost(route: 'heartbeat_lost' | 'process_stopped') {
    if (this.d.stopped() || this.lostRaised) return;
    this.lostRaised = true;
    const e = this.d.audit({ actor: sysActor(), action: 'sensor.protection_disabled', category: 'protection', target: 'sensor', subject: this.d.deviceId, reason: route });
    this.d.enqueue({ event_type: 'protection_disabled', source: 'engine', agent_type: 'device', agent_id: 'device', severity: 'HIGH', payload: { component: 'sensor', route, by: 'system', audit_seq: e.seq } });
    this.d.alert('sensor.protection_disabled', 'Advanced protection stopped reporting', route === 'heartbeat_lost' ? 'The endpoint sensor missed three heartbeats.' : 'The endpoint sensor disconnected without announcing it.', 'HIGH');
    this.emit('state');
  }

  // ---------- telemetry (item 62) ----------
  private onEvent(ev: SensorEventFrame) {
    if (this.d.stopped()) return;
    const kind = telemetryKind(ev);
    const body = ev[kind] as unknown as Record<string, unknown>;
    // detail rows (quarantine, mail verdicts, extensions) stay in the local tables and travel in the device report, not as events
    if ((RECORD_KINDS as readonly string[]).includes(kind)) { recordSensorRows(this.d.db, this.d.deviceId, kind, body, ev.observed_at_ms); return; }
    if (kind === 'ransomware_signal') recordSensorRows(this.d.db, this.d.deviceId, kind, body, ev.observed_at_ms);
    if (kind === 'file_activity') this.d.fileObserver?.(String(body.path ?? ''), typeof body.pid === 'number' ? body.pid : null, String(body.op ?? ''));
    if (kind === 'dns_query') this.d.dnsObserver?.(String(body.name ?? ''), typeof body.pid === 'number' ? body.pid : null, ev.observed_at_ms);
    const out = toEngineEvent(ev);
    // item 67: a child of a flagged mail attachment is watched closely
    if (kind === 'process_start' && this.flaggedAttachments.size) {
      const text = `${body.cmdline ?? ''}\n${(body.parent_chain as string[] | undefined)?.join('\n') ?? ''}`.toLowerCase();
      for (const a of this.flaggedAttachments) if (text.includes(a)) { out.severity = severityRank(out.severity ?? 'INFO') < severityRank('HIGH') ? 'HIGH' : out.severity; out.security_labels = [...(out.security_labels ?? []), 'mail.flagged_attachment_child']; }
    }
    const { hits, ...input } = out;
    this.d.enqueue(input);
    if (kind === 'ransomware_signal') {
      this.emit('ransomware', body);
      // isolation is fleet-signed only (contract 8): the engine cannot isolate itself, it asks the console to
      if (this.d.cfg().sensor.ransomware.auto_isolate) {
        this.d.audit({ actor: sysActor(), action: 'sensor.isolation_requested', category: 'protection', target: 'device', subject: this.d.deviceId, reason: `ransomware signal ${String(body.signal)}` });
        this.emit('isolation_requested', { reason: `ransomware signal ${String(body.signal)}`, pid: body.pid });
      }
    }
    for (const h of hits) if (HEAVY.includes(h.severity)) this.d.alert(h.id, `${h.name} (${h.attack.join(', ')})`, `${h.name} was seen on this device (${h.attack.join(', ')}).`, h.severity);
    if (!hits.length && out.severity && HEAVY.includes(out.severity) && kind === 'ransomware_signal') this.d.alert('endpoint.ransomware', 'Ransomware behaviour detected', `Signal ${(body as { signal?: string }).signal}.`, 'CRITICAL');
  }

  /** Item 67: remember a flagged attachment path so its child processes are escalated. */
  watchAttachment(pathFragment: string) { this.flaggedAttachments.add(pathFragment.toLowerCase()); }

  // ---------- device actions (items 62, 69, 70) ----------
  /**
   * Accepts one fleet-signed device command. It is executed only while a verified, active sensor is connected: the
   * endpoint has no other trusted enforcement path, so without the sensor every action is rejected (fail closed) and
   * the rejection is audited. Authority is checked here exactly as the sensor re-checks it: pinned fleet key allowed to
   * sign commands, tenant, device addressing, expiry, replay, reason, and the second approver for wipes.
   */
  async handleFleetCommand(env: SignedEnvelope): Promise<ActionResult> {
    const t = this.trust, now = this.now();
    const reject = (command_id: string, detail: string, cmd?: FleetCommand): ActionResult => {
      this.record(cmd, command_id, 'rejected', detail);
      return { command_id, status: 'rejected', detail };
    };
    if (!t) return reject('unknown', 'no sensor trust material: the device is not enrolled');
    const v = verifyEnvelope(env, 'command', t.fleetKeys);
    if (!v.ok) return reject('unknown', v.reason);
    const p = fleetCommandSchema.safeParse(v.value);
    if (!p.success) return reject('unknown', 'command payload malformed');
    const cmd = p.data;
    const id = cmd.command_id;
    if (cmd.tenant_id !== t.tenantId) return reject(id, 'command for another tenant', cmd);
    const targeted = cmd.device_ids.includes(this.d.deviceId) || (cmd.device_ids.length === 0 && cmd.device_tags.some((x) => t.deviceTags?.includes(x)));
    if (!targeted) return reject(id, 'command not addressed to this device', cmd);
    if (cmd.expires_at <= now) return reject(id, 'command expired', cmd);
    if (!cmd.reason.trim()) return reject(id, 'a reason is required', cmd);
    if (this.seen.has(id) || this.d.db.prepare('SELECT 1 FROM sensor_commands WHERE command_id = ?').get(id)) return reject(id, 'command replayed', cmd);
    if (TWO_PERSON_COMMANDS.includes(cmd.type) && this.d.cfg().sensor.actions.wipe_requires_two_person && (!cmd.approved_by || cmd.approved_by === cmd.issued_by)) return reject(id, 'a wipe needs a second approver different from the issuer', cmd);
    if (!this.verified) return reject(id, `no verified sensor is connected (${this.state}): device actions are refused`, cmd);
    if (cmd.type === 'wipe_selective' && now < cmd.issued_at + WIPE_CANCEL_WINDOW_MS) {
      return { command_id: id, status: 'deferred', detail: 'inside the 10-minute cancel window', retry_at: cmd.issued_at + WIPE_CANCEL_WINDOW_MS };
    }
    this.seen.add(id);
    this.d.audit({ actor: { type: 'user', id: cmd.issued_by, role: null, via: 'fleet' }, action: `device.${cmd.type}.received`, category: 'protection', target: id, subject: this.d.deviceId, reason: cmd.reason, after: { approved_by: cmd.approved_by } });
    this.d.db.prepare(`INSERT INTO sensor_commands (command_id, type, issued_by, approved_by, reason, received_at, status, detail) VALUES (?,?,?,?,?,?,?,?)`).run(id, cmd.type, cmd.issued_by, cmd.approved_by, cmd.reason, now, 'received', '');
    const r = await this.execute(cmd, env);
    this.record(cmd, id, r.status, r.detail, true);
    return r;
  }

  private async execute(cmd: FleetCommand, env: SignedEnvelope): Promise<ActionResult> {
    const id = cmd.command_id;
    const viaSensor = async (c: Omit<EnforcementCommand, 'command_id' | 'fleet_command' | 'bundle_sha256' | 'rule_id'>): Promise<ActionResult> => {
      const r: CommandResult = await this.client!.command({ command_id: id, fleet_command: env, bundle_sha256: '', rule_id: '', ...c });
      return { command_id: id, status: r.status === 'RESULT_STATUS_APPLIED' ? 'applied' : r.status === 'RESULT_STATUS_UNSUPPORTED' ? 'unsupported' : r.status === 'RESULT_STATUS_FAILED' ? 'failed' : 'rejected', detail: r.detail };
    };
    try {
      switch (cmd.type) {
        case 'isolate': {
          // the console's allow list is signed in the command; the local config adds only hosts the admin already trusts
          const hosts = [...new Set([...(cmd.params.allow_hosts ?? []), ...this.d.cfg().sensor.isolation.allow_hosts])].slice(0, 50);
          return await viaSensor({ kind: 'COMMAND_KIND_ISOLATE_NETWORK', isolate: { allow_hosts: hosts } });
        }
        case 'release': return await viaSensor({ kind: 'COMMAND_KIND_RELEASE_ISOLATION' });
        case 'process_kill':
        case 'kill':
          if (cmd.params.pid === undefined) return { command_id: id, status: 'failed', detail: 'a process kill needs a pid' };
          return await viaSensor({ kind: 'COMMAND_KIND_KILL_PROCESS', process: { pid: cmd.params.pid, sha256: null, tree: true } });
        case 'restore_files': {
          // the sensor holds the quarantine and the ransomware cache (WSH-23): a quarantined file is restored by id with the path and hash the server signed; a range restores the cached originals of that period ('*' with a cache: id)
          const q = cmd.params;
          if (q.quarantine_id && q.path) return await viaSensor({ kind: 'COMMAND_KIND_RESTORE_FILE', file: { path: q.path, sha256: q.sha256 ?? null, quarantine_id: q.quarantine_id } });
          if (q.from !== undefined && q.to !== undefined) return await viaSensor({ kind: 'COMMAND_KIND_RESTORE_FILE', file: { path: '*', sha256: null, quarantine_id: cacheRangeId(q.from, q.to) } });
          return { command_id: id, status: 'failed', detail: 'a restore needs a quarantine id and path, or a time range' };
        }
        case 'lock':
          if (!this.d.handlers?.lock) return { command_id: id, status: 'unsupported', detail: 'no screen lock handler on this device' };
          await this.d.handlers.lock(cmd.params.lock_message ?? null);
          return { command_id: id, status: 'applied', detail: '' };
        case 'wipe_selective': {
          if (!this.d.handlers?.wipeSelective) return { command_id: id, status: 'unsupported', detail: 'no selective wipe handler on this device' };
          const r = await this.d.handlers.wipeSelective();
          return { command_id: id, status: 'applied', detail: `removed ${r.removed} items of CorteXtrace-managed and work-profile data` };
        }
        case 'wipe_full_mdm': return { command_id: id, status: 'unsupported', detail: 'a full wipe is performed by the MDM, never by the endpoint' };
      }
    } catch (e) { return { command_id: id, status: 'failed', detail: (e as Error).message.slice(0, 500) }; }
  }

  private record(cmd: FleetCommand | undefined, id: string, status: ActionStatus, detail: string, update = false) {
    if (update) this.d.db.prepare(`UPDATE sensor_commands SET status = ?, detail = ?, finished_at = ? WHERE command_id = ?`).run(status, detail.slice(0, 2000), this.now(), id);
    this.d.audit({ actor: { type: 'user', id: cmd?.issued_by ?? 'unknown', role: null, via: 'fleet' }, action: `device.${cmd?.type ?? 'command'}.${status}`, category: 'protection', target: id, subject: this.d.deviceId, reason: detail.slice(0, 500) });
    this.d.enqueue({ event_type: 'device_action', source: 'engine', agent_type: 'device', agent_id: 'device', severity: status === 'applied' ? 'MEDIUM' : 'LOW', payload: { command_id: id, action: cmd?.type ?? 'kill', status: status === 'deferred' ? 'received' : status === 'unsupported' ? 'failed' : status, issued_by: cmd?.issued_by ?? 'unknown', detail: detail.slice(0, 200) } });
  }

  /**
   * Bundle-authorised prevention (item 62): on a CRITICAL endpoint detection whose rule the signed bundle lists with a
   * response, ask the sensor to kill the process tree. Only in `prevent` mode and never in compatibility mode.
   */
  async respond(ruleId: string, pid: number, bundleSha256: string): Promise<CommandResult | null> {
    const c = this.client;
    if (!c || !this.verified || this.d.cfg().sensor.edr.prevention !== 'prevent' || c.capabilities?.compat_mode) return null;
    return c.command({ command_id: `auto-${ruleId}-${pid}-${this.now()}`, kind: 'COMMAND_KIND_KILL_PROCESS', fleet_command: null, bundle_sha256: bundleSha256, rule_id: ruleId, process: { pid, sha256: null, tree: true } });
  }
}

const sysActor = () => ({ type: 'system' as const, id: 'cortextrace', role: null, via: 'engine' });
