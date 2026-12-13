// Sensor simulator: speaks the sensor side of contract 8 exactly as sensor/core does (handshake, gap-free seq,
// signed hello, consent-gated activation, command authority), so the engine-side path is integration-tested without
// a privileged process. It never touches the OS: enforcement is recorded in `state`. Test and lab use only.
import { createServer, type Server, type Socket } from 'node:net';
import { randomBytes, sign, type KeyObject } from 'node:crypto';
import { rmSync } from 'node:fs';
import {
  frame, splitFrames, helloSigningMessage, SENSOR_PROTOCOL_VERSION, HEARTBEAT_INTERVAL_MS,
} from '../contracts/sensor.ts';
import { encodeFrame, decodeFrame } from './codec.ts';
import { authorizeCommand, verifyActivation, type ActivationGrant, type PinnedKeys } from './authority.ts';
import type { Approval, Body, CapabilityName, EventBodies, Frame, SensorEventFrame, TelemetryKind } from './types.ts';

export interface SimulatorOptions {
  endpoint: string;
  installKey: KeyObject;
  installKeyId: string;
  fleetKeys: PinnedKeys;
  deviceKey: KeyObject;
  deviceId: string;
  deviceTags?: string[];
  available?: CapabilityName[];
  /** item 62: another EDR present: prevention reduced to detection only */
  otherEdr?: string | null;
  missingApprovals?: { approval: Approval; detail: string }[];
  heartbeatMs?: number;
  protocolVersions?: [number, number];
  /** tests: sign the hello with the wrong nonce / send frames out of order */
  misbehave?: { badSignature?: boolean; skipSeq?: boolean; eventBeforeActivation?: boolean };
}

export class SensorSimulator {
  readonly opts: SimulatorOptions;
  private server: Server | null = null;
  private conns = new Set<Conn>();
  grant: ActivationGrant | null = null;
  heartbeats = true;
  readonly seenCommands = new Set<string>();
  /** simulated enforcement results */
  readonly state = { isolated: false, allowHosts: [] as string[], blockedApps: new Map<string, string>(), usb: new Map<string, string>(), killed: [] as number[], quarantined: [] as string[], suspended: [] as number[], restored: [] as string[] };
  /** every frame body the sensor received, by kind, for assertions */
  readonly received: string[] = [];
  eventsSent = 0;

  constructor(opts: SimulatorOptions) { this.opts = opts; }

  listen(): Promise<void> {
    if (process.platform !== 'win32') rmSync(this.opts.endpoint, { force: true });
    this.server = createServer((s) => { const c = new Conn(this, s); this.conns.add(c); s.on('close', () => { c.close(); this.conns.delete(c); }); });
    return new Promise((res, rej) => { this.server!.once('error', rej); this.server!.listen(this.opts.endpoint, () => res()); });
  }

  async close() {
    for (const c of this.conns) c.destroy();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
  }

  get active() { return this.grant !== null; }
  get compat() { return !!this.opts.otherEdr; }

  /**
   * Emits telemetry to every authenticated engine. Returns false (and sends nothing) while privileged mode is
   * inactive: the sensor collects nothing before activation (C-32).
   */
  emitEvent<K extends TelemetryKind>(kind: K, body: EventBodies[K]): boolean {
    if (!this.grant && !this.opts.misbehave?.eventBeforeActivation) return false;
    const ev = { event_id: randomBytes(8).toString('hex'), observed_at_ms: Date.now(), [kind]: body } as SensorEventFrame;
    for (const c of this.conns) if (c.authed) c.send({ event: ev });
    this.eventsSent++;
    return true;
  }

  /** Admin disables privileged mode (or the bundle drops it): the sensor stops collecting and reports DISABLED. */
  deactivate(reason: string) {
    this.grant = null;
    for (const c of this.conns) if (c.authed) c.send({ activation_state: { status: 'ACTIVATION_STATUS_DISABLED', active: [], reason } });
  }

  capabilityReport() {
    const available: CapabilityName[] = this.opts.available ?? ['CAPABILITY_EDR', 'CAPABILITY_DEVICE_CONTROL', 'CAPABILITY_DLP_CONTENT_INSPECTION', 'CAPABILITY_ISOLATION', 'CAPABILITY_RANSOMWARE_PROTECTION'];
    return { available, active: this.grant?.capabilities ?? [], missing_approvals: this.opts.missingApprovals ?? [], compat_mode: this.compat, other_edr: this.opts.otherEdr ?? '' };
  }
}

class Conn {
  authed = false;
  private sim: SensorSimulator;
  private sock: Socket;
  private rx: Buffer = Buffer.alloc(0);
  private seqIn = 0;
  private seqOut = 0;
  private version = SENSOR_PROTOCOL_VERSION;
  private hb: NodeJS.Timeout;

  constructor(sim: SensorSimulator, sock: Socket) {
    this.sim = sim;
    this.sock = sock;
    // The real sensor checks the peer with the OS here, before reading a frame (sensor/core/src/peer.rs).
    sock.on('data', (d) => this.onData(d));
    sock.on('error', () => {});
    this.hb = setInterval(() => { if (this.authed && sim.heartbeats) this.send({ heartbeat: { events_sent: sim.eventsSent, events_dropped: 0, queue_depth: 0, cpu_percent: 0.4, rss_bytes: 30_000_000, degraded: sim.compat ? ['compat_mode'] : [] } }); }, sim.opts.heartbeatMs ?? HEARTBEAT_INTERVAL_MS);
    this.hb.unref();
  }

  close() { clearInterval(this.hb); }
  destroy() { this.close(); this.sock.destroy(); }

  send(body: Body) {
    if (this.sock.destroyed) return;
    this.seqOut += this.sim.opts.misbehave?.skipSeq && this.seqOut > 0 ? 2 : 1;
    this.sock.write(frame(encodeFrame({ protocol_version: this.version, seq: this.seqOut, sent_at_ms: Date.now(), ...body } as Frame)));
  }

  private onData(d: Buffer) {
    this.rx = Buffer.concat([this.rx, d]);
    let frames: Buffer[];
    try { ({ frames, rest: this.rx } = splitFrames(this.rx)); } catch { this.destroy(); return; }
    for (const raw of frames) {
      let f: Frame;
      try { f = decodeFrame(raw); } catch { this.destroy(); return; }
      if (f.seq !== this.seqIn + 1) { this.destroy(); return; }
      this.seqIn = f.seq;
      this.sim.received.push(Object.keys(f).find((k) => !['protocol_version', 'seq', 'sent_at_ms'].includes(k))!);
      this.handle(f);
    }
  }

  private handle(f: Frame) {
    const sim = this.sim;
    if (!this.authed) {
      if (!f.hello) { this.destroy(); return; }
      const [lo, hi] = sim.opts.protocolVersions ?? [1, SENSOR_PROTOCOL_VERSION];
      const v = Math.min(hi, f.hello.max_protocol_version);
      if (v < Math.max(lo, f.hello.min_protocol_version)) { this.send({ goodbye: { reason: 'no common protocol version' } }); this.sock.end(); return; }
      this.version = v;
      const nonce = randomBytes(32);
      const signed = helloSigningMessage(sim.opts.misbehave?.badSignature ? randomBytes(32) : f.hello.nonce, nonce, f.hello.engine_pid);
      this.send({ hello_ack: { protocol_version: v, sensor_version: '2.0.0-sim', nonce, sensor_key_id: sim.opts.installKeyId, signature: sign(null, signed, sim.opts.installKey), activation: sim.grant ? 'ACTIVATION_STATUS_ACTIVE' : 'ACTIVATION_STATUS_INACTIVE' } });
      this.authed = true;
      this.send({ capability_report: sim.capabilityReport() });
      if (sim.opts.misbehave?.eventBeforeActivation) sim.emitEvent('process_exit', { pid: 1, exit_code: 0 });
      return;
    }
    if (f.protocol_version !== this.version) { this.destroy(); return; }
    if (f.heartbeat || f.goodbye) { if (f.goodbye) this.sock.end(); return; }
    if (f.privileged_activation) {
      const r = verifyActivation(f.privileged_activation, sim.opts.fleetKeys, sim.opts.deviceKey);
      if (!r.ok) { this.send({ activation_state: { status: r.reason.startsWith('awaiting consent') ? 'ACTIVATION_STATUS_AWAITING_CONSENT' : 'ACTIVATION_STATUS_INACTIVE', active: [], reason: r.reason } }); return; }
      const available = new Set(sim.capabilityReport().available);
      const caps = r.value.capabilities.filter((c) => available.has(c));
      sim.grant = { ...r.value, capabilities: caps };
      const missing = sim.opts.missingApprovals ?? [];
      const status = missing.length ? 'ACTIVATION_STATUS_DEGRADED' : 'ACTIVATION_STATUS_ACTIVE';
      this.send({ activation_state: { status, active: caps, reason: missing.length ? `missing approval: ${missing.map((m) => m.approval).join(', ')}` : '' } });
      this.send({ capability_report: sim.capabilityReport() });
      return;
    }
    if (f.command) {
      const c = f.command;
      const v = authorizeCommand(c, { deviceId: sim.opts.deviceId, deviceTags: sim.opts.deviceTags ?? [], fleetKeys: sim.opts.fleetKeys, grant: sim.grant, seenCommands: sim.seenCommands });
      if (v.status !== 'RESULT_STATUS_APPLIED') { this.send({ command_result: { command_id: c.command_id, status: v.status, detail: v.detail } }); return; }
      // item 62 compatibility mode: with another EDR present, prevention is reduced to detection only
      if (sim.compat && ['COMMAND_KIND_BLOCK_APP', 'COMMAND_KIND_KILL_PROCESS', 'COMMAND_KIND_SUSPEND_WRITES'].includes(c.kind)) {
        this.send({ command_result: { command_id: c.command_id, status: 'RESULT_STATUS_UNSUPPORTED', detail: `compatibility mode with ${sim.opts.otherEdr}: detection only` } });
        return;
      }
      const need = { COMMAND_KIND_BLOCK_APP: c.app, COMMAND_KIND_UNBLOCK_APP: c.app, COMMAND_KIND_SET_USB_POLICY: c.usb, COMMAND_KIND_KILL_PROCESS: c.process, COMMAND_KIND_SUSPEND_WRITES: c.process, COMMAND_KIND_QUARANTINE_FILE: c.file, COMMAND_KIND_RESTORE_FILE: c.file } as Record<string, unknown>;
      if (c.kind in need && !need[c.kind]) { this.send({ command_result: { command_id: c.command_id, status: 'RESULT_STATUS_FAILED', detail: 'missing parameters' } }); return; }
      const s = sim.state;
      switch (c.kind) {
        case 'COMMAND_KIND_ISOLATE_NETWORK': s.isolated = true; s.allowHosts = c.isolate?.allow_hosts ?? []; break;
        case 'COMMAND_KIND_RELEASE_ISOLATION': s.isolated = false; s.allowHosts = []; break;
        case 'COMMAND_KIND_BLOCK_APP': s.blockedApps.set(`${c.app!.match_type}:${c.app!.value}`, c.rule_id); break;
        case 'COMMAND_KIND_UNBLOCK_APP': s.blockedApps.delete(`${c.app!.match_type}:${c.app!.value}`); break;
        case 'COMMAND_KIND_SET_USB_POLICY': s.usb.set(c.usb!.device_class, c.usb!.mode); break;
        case 'COMMAND_KIND_KILL_PROCESS': s.killed.push(c.process!.pid); break;
        case 'COMMAND_KIND_QUARANTINE_FILE': s.quarantined.push(c.file!.path); break;
        case 'COMMAND_KIND_SUSPEND_WRITES': s.suspended.push(c.process!.pid); break;
        case 'COMMAND_KIND_RESTORE_FILE': s.restored.push(c.file!.path); break;
      }
      this.send({ command_result: { command_id: c.command_id, status: 'RESULT_STATUS_APPLIED', detail: '' } });
      return;
    }
    this.destroy(); // anything else from the engine is a protocol violation
  }
}
