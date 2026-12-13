// Engine side of the sensor channel (contract 8, C-29 to C-32). The engine runs as the user: it verifies the sensor
// (socket owner + signed hello against the pinned install key) but can never order it around on its own word: every
// activation and command it forwards carries fleet-signed authority that the sensor checks itself.
import { connect, type Socket } from 'node:net';
import { lstatSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomBytes, verify, type KeyObject } from 'node:crypto';
import { EventEmitter } from 'node:events';
import {
  frame, splitFrames, helloSigningMessage, SENSOR_PROTOCOL_VERSION, HEARTBEAT_INTERVAL_MS, HEARTBEAT_MISSES,
} from '../contracts/sensor.ts';
import { encodeFrame, decodeFrame } from './codec.ts';
import type { ActivationState, Body, CapabilityReport, CommandResult, EnforcementCommand, Frame, PrivilegedActivation } from './types.ts';
export type { SensorEventFrame } from './types.ts';

/**
 * OS check of the serving end before any frame is read. POSIX: the socket (and its directory) must be owned by root,
 * be a real socket (not a symlink) and not writable by group or others. Windows: Node cannot read the pipe server's
 * process id, so pipe squatting is caught by the signed hello (the pinned install key); the sensor's own restricted
 * DACL and client-PID check live in sensor/core/src/peer.rs. Returns null when acceptable, else the refusal reason.
 */
export function defaultPeerCheck(endpoint: string): string | null {
  if (process.platform === 'win32') return null;
  try {
    const s = lstatSync(endpoint);
    if (!s.isSocket()) return 'sensor endpoint is not a socket';
    if (s.uid !== 0) return 'sensor socket is not owned by root';
    if (s.mode & 0o002) return 'sensor socket is world-writable';
    const d = lstatSync(dirname(endpoint));
    if (d.uid !== 0 || d.mode & 0o022 || d.isSymbolicLink()) return 'sensor socket directory is not root-only';
    return null;
  } catch (e) {
    return `sensor endpoint unavailable: ${(e as NodeJS.ErrnoException).code ?? 'error'}`;
  }
}

export interface SensorClientOptions {
  endpoint: string;
  /** sensor install keys pinned in the signed policy bundle (key_id -> Ed25519 public key) */
  sensorKeys: ReadonlyMap<string, KeyObject>;
  deviceId: string;
  osUser: string;
  engineVersion: string;
  peerCheck?: (endpoint: string) => string | null;
  heartbeatMs?: number;
  /** engine pid as the sensor sees it (tests); the real value is process.pid */
  pid?: number;
  reconnectMs?: number;
}

export type ClientState = 'idle' | 'connecting' | 'authenticating' | 'ready' | 'closed';

/**
 * Events: 'ready' (HelloAck verified), 'capabilities', 'activation', 'event', 'command_result', 'heartbeat',
 * 'refused' (peer check / auth / protocol violation, with a reason), 'disconnected', 'protection_disabled' (three
 * missed sensor heartbeats, C-32) and 'protection_restored'.
 */
export class SensorClient extends EventEmitter {
  state: ClientState = 'idle';
  protocolVersion = 0;
  sensorVersion = '';
  activation: ActivationState | null = null;
  capabilities: CapabilityReport | null = null;
  /** true while protection_disabled is raised and not yet restored */
  heartbeatLost = false;
  lastHeartbeatAt = 0;
  /** sensor silence this engine was awake to observe; see tick() */
  private silentMs = 0;
  private lastTickAt = 0;
  private opts: SensorClientOptions;
  private sock: Socket | null = null;
  private rx: Buffer = Buffer.alloc(0);
  private seqOut = 0;
  private seqIn = 0;
  private nonce: Uint8Array = new Uint8Array(0);
  private timers: NodeJS.Timeout[] = [];
  private reconnectTimer: NodeJS.Timeout | null = null;
  private pending = new Map<string, (r: CommandResult) => void>();
  private activationWaiters: ((s: ActivationState) => void)[] = [];
  private stopped = false;

  constructor(opts: SensorClientOptions) {
    super();
    this.opts = opts;
  }

  get hbMs() { return this.opts.heartbeatMs ?? HEARTBEAT_INTERVAL_MS; }

  /** Starts connecting and the missed-heartbeat watchdog. The watchdog runs whether or not the sensor is reachable. */
  start() {
    this.stopped = false;
    this.lastHeartbeatAt = Date.now();
    this.silentMs = 0;
    this.lastTickAt = performance.now();
    const hb = setInterval(() => this.tick(), Math.max(10, Math.floor(this.hbMs / 2)));
    hb.unref();
    this.timers.push(hb);
    this.connect();
  }

  stop() {
    this.stopped = true;
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.sock && this.state === 'ready') { try { this.send({ goodbye: { reason: 'engine stopping' } }); } catch { /* closing anyway */ } }
    this.sock?.destroy();
    this.sock = null;
    this.state = 'closed';
    for (const [id, r] of this.pending) r({ command_id: id, status: 'RESULT_STATUS_FAILED', detail: 'engine stopping' });
    this.pending.clear();
  }

  private tick() {
    if (this.stopped) return;
    if (this.state === 'ready') { try { this.send({ heartbeat: this.ownHeartbeat() }); } catch { /* socket closing */ } }
    // Time the engine itself did not run (laptop sleep, a starved CPU) says nothing about the sensor, and after it timers run
    // before the buffered heartbeats are read. So one tick adds at most one interval; stalls can slow the count, never reset it.
    const now = performance.now();
    this.silentMs += Math.min(now - this.lastTickAt, this.hbMs);
    this.lastTickAt = now;
    if (!this.heartbeatLost && this.silentMs > HEARTBEAT_MISSES * this.hbMs) {
      this.heartbeatLost = true;
      this.emit('protection_disabled', { route: 'heartbeat_lost', since: this.lastHeartbeatAt });
    }
  }

  private ownHeartbeat() {
    const m = process.memoryUsage();
    return { events_sent: 0, events_dropped: 0, queue_depth: this.pending.size, cpu_percent: 0, rss_bytes: m.rss, degraded: [] };
  }

  private connect() {
    if (this.stopped) return;
    const problem = (this.opts.peerCheck ?? defaultPeerCheck)(this.opts.endpoint);
    if (problem) { this.refuse(problem, false); return; }
    this.state = 'connecting';
    this.seqIn = 0; this.seqOut = 0; this.rx = Buffer.alloc(0);
    const sock = connect(this.opts.endpoint);
    this.sock = sock;
    sock.on('connect', () => {
      this.state = 'authenticating';
      this.nonce = Buffer.from(randomBytes(32));
      this.send({ hello: { min_protocol_version: 1, max_protocol_version: SENSOR_PROTOCOL_VERSION, engine_version: this.opts.engineVersion, nonce: this.nonce, device_id: this.opts.deviceId, os_user: this.opts.osUser, engine_pid: this.opts.pid ?? process.pid } });
    });
    sock.on('data', (d) => this.onData(d));
    sock.on('error', () => { /* 'close' follows */ });
    sock.on('close', () => {
      if (this.sock !== sock) return;
      this.sock = null;
      const was = this.state;
      this.state = this.stopped ? 'closed' : 'idle';
      if (was !== 'idle') this.emit('disconnected');
      this.scheduleReconnect();
    });
  }

  private scheduleReconnect() {
    if (this.stopped || this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => { this.reconnectTimer = null; this.connect(); }, this.opts.reconnectMs ?? 2000);
    this.reconnectTimer.unref();
  }

  private refuse(reason: string, close = true) {
    this.emit('refused', reason);
    if (close && this.sock) { this.sock.destroy(); }
    else this.scheduleReconnect();
  }

  private send(body: Body) {
    if (!this.sock) throw new Error('sensor not connected');
    const f = { protocol_version: this.protocolVersion || SENSOR_PROTOCOL_VERSION, seq: ++this.seqOut, sent_at_ms: Date.now(), ...body } as Frame;
    this.sock.write(frame(encodeFrame(f)));
  }

  private onData(d: Buffer) {
    this.rx = Buffer.concat([this.rx, d]);
    let frames: Buffer[];
    try { ({ frames, rest: this.rx } = splitFrames(this.rx)); } catch (e) { this.refuse((e as Error).message); return; }
    for (const raw of frames) {
      if (!this.sock || this.sock.destroyed) return; // a refusal earlier in this chunk ends the session: nothing after it counts
      let f: Frame;
      try { f = decodeFrame(raw); } catch (e) { this.refuse(`undecodable frame: ${(e as Error).message}`); return; }
      if (f.seq !== this.seqIn + 1) { this.refuse(`sequence ${f.seq} after ${this.seqIn}: frames must be gap-free`); return; }
      this.seqIn = f.seq;
      this.handle(f);
    }
  }

  private handle(f: Frame) {
    if (this.state === 'authenticating') {
      if (!f.hello_ack) { this.refuse('sensor sent a frame before HelloAck'); return; }
      const a = f.hello_ack;
      if (a.protocol_version < 1 || a.protocol_version > SENSOR_PROTOCOL_VERSION || f.protocol_version !== a.protocol_version) { this.refuse(`no common protocol version (sensor offered ${a.protocol_version})`); return; }
      const key = this.opts.sensorKeys.get(a.sensor_key_id);
      if (!key) { this.refuse('sensor key is not pinned'); return; }
      if (!verify(null, helloSigningMessage(this.nonce, a.nonce, this.opts.pid ?? process.pid), key, a.signature)) { this.refuse('sensor hello signature invalid'); return; }
      this.protocolVersion = a.protocol_version;
      this.sensorVersion = a.sensor_version;
      this.state = 'ready';
      this.activation = { status: a.activation, active: [], reason: '' };
      this.noteHeartbeat();
      this.emit('ready', a);
      return;
    }
    if (f.protocol_version !== this.protocolVersion) { this.refuse('protocol version changed mid-session'); return; }
    if (f.heartbeat) { this.noteHeartbeat(); this.emit('heartbeat', f.heartbeat); }
    else if (f.capability_report) { this.capabilities = f.capability_report; this.emit('capabilities', f.capability_report); }
    else if (f.activation_state) {
      this.activation = f.activation_state;
      for (const w of this.activationWaiters.splice(0)) w(f.activation_state);
      this.emit('activation', f.activation_state);
    } else if (f.event) {
      // The sensor collects nothing before activation (C-32); an event before it is a protocol violation.
      if (this.activation?.status !== 'ACTIVATION_STATUS_ACTIVE' && this.activation?.status !== 'ACTIVATION_STATUS_DEGRADED') { this.refuse('sensor sent telemetry while privileged mode is inactive'); return; }
      this.emit('event', f.event);
    } else if (f.command_result) {
      const r = this.pending.get(f.command_result.command_id);
      this.pending.delete(f.command_result.command_id);
      r?.(f.command_result);
      this.emit('command_result', f.command_result);
    } else if (f.goodbye) { this.sock?.end(); }
    else this.refuse('unexpected frame from the sensor');
  }

  private noteHeartbeat() {
    this.lastHeartbeatAt = Date.now();
    this.silentMs = 0;
    this.lastTickAt = performance.now();
    if (this.heartbeatLost) { this.heartbeatLost = false; this.emit('protection_restored'); }
  }

  /** Forwards a PrivilegedActivation (built by gateActivation) and resolves with the sensor's ActivationState. */
  activate(a: PrivilegedActivation, timeoutMs = 10_000): Promise<ActivationState> {
    if (this.state !== 'ready') return Promise.reject(new Error('sensor not ready'));
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('sensor did not answer the activation')), timeoutMs);
      const w = (s: ActivationState) => { clearTimeout(t); resolve(s); };
      this.activationWaiters.push(w);
      try { this.send({ privileged_activation: a }); } catch (e) { clearTimeout(t); this.activationWaiters = this.activationWaiters.filter((x) => x !== w); reject(e); }
    });
  }

  /** Sends an enforcement command; resolves with the sensor's result (never throws for a rejection). */
  command(c: EnforcementCommand, timeoutMs = 10_000): Promise<CommandResult> {
    if (this.state !== 'ready') return Promise.resolve({ command_id: c.command_id, status: 'RESULT_STATUS_FAILED', detail: 'sensor not connected' });
    return new Promise((resolve) => {
      const t = setTimeout(() => { this.pending.delete(c.command_id); resolve({ command_id: c.command_id, status: 'RESULT_STATUS_FAILED', detail: 'sensor did not answer' }); }, timeoutMs);
      this.pending.set(c.command_id, (r) => { clearTimeout(t); resolve(r); });
      try { this.send({ command: c }); } catch (e) {
        // an invalid command (no authority, two params blocks, ...) never reaches the wire
        clearTimeout(t); this.pending.delete(c.command_id);
        resolve({ command_id: c.command_id, status: 'RESULT_STATUS_FAILED', detail: (e as Error).message.slice(0, 2000) });
      }
    });
  }
}
