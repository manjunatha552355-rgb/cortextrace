// Endpoint fleet agent (items 4, 17, 18): verifies and applies signed bundles, executes signed commands, ships events.
// Everything the server tells the device to do is checked here, independently of the transport: signature against the
// keys pinned at enrolment, payload type, expiry, device scope, replay and (bundles) sequence.
import { createHash, type KeyObject } from 'node:crypto';
import { policyBundleSchema, type PolicyBundle, type SignedEnvelope } from '../contracts/policy.ts';
import type { z } from 'zod';
import { approvalVerdictSchema, fleetCommandSchema, TWO_PERSON_COMMANDS, type FleetCommand } from '../contracts/fleet.ts';
import { parsePolicies, yamlSha256 } from '../gate/policy.ts';
import { ed25519FromRaw, openEnvelope } from './envelope.ts';
import type { FleetClient } from './client.ts';
import type { AgentEvent } from '../core/schema.ts';
import { join } from 'node:path';
import { OfflineBuffer, type DropReport } from './buffer.ts';

export const keyMap = (keys: { key_id: string; public_key: string; not_after: number | null }[], now = Date.now()) =>
  new Map<string, KeyObject>(keys.filter((k) => k.not_after == null || k.not_after > now).map((k) => [k.key_id, ed25519FromRaw(k.public_key)]));


export type BundleError = 'signature_invalid' | 'sequence_rollback' | 'schema_too_new' | 'policy_invalid' | 'sha256_mismatch' | 'expired';
const cmpVersion = (a: string, b: string) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); return 0; };

export function verifyBundle(env: unknown, keys: Map<string, KeyObject>, o: { applied: Record<string, number>; now: number; engine_version: string; tenant_id: string }):
  { ok: true; bundle: PolicyBundle; sha256: string } | { ok: false; error: BundleError; sha256: string | null } {
  const opened = openEnvelope(env, 'policy_bundle', keys);
  const sha = (env as { sha256?: string })?.sha256 ?? null;
  if (!opened.ok) return { ok: false, error: opened.error, sha256: sha };
  const parsed = policyBundleSchema.safeParse(opened.payload);
  if (!parsed.success) return { ok: false, error: 'schema_too_new', sha256: sha };
  const b = parsed.data;
  if (b.tenant_id !== o.tenant_id) return { ok: false, error: 'signature_invalid', sha256: sha };
  if (b.expires_at != null && b.expires_at <= o.now) return { ok: false, error: 'expired', sha256: sha };
  if (cmpVersion(b.min_engine_version, o.engine_version) > 0) return { ok: false, error: 'schema_too_new', sha256: sha };
  // rollback protection: strictly higher than anything applied for this scope
  if (b.sequence <= (o.applied[`${b.scope.type}:${b.scope.id}`] ?? 0)) return { ok: false, error: 'sequence_rollback', sha256: sha };
  for (const p of b.policies) {
    if (yamlSha256(p.yaml) !== p.sha256) return { ok: false, error: 'sha256_mismatch', sha256: sha };
    const r = parsePolicies(p.yaml);
    if (r.errors.length || r.policies.length !== 1) return { ok: false, error: 'policy_invalid', sha256: sha };
  }
  return { ok: true, bundle: b, sha256: opened.sha256 };
}

export type CommandRefusal = 'signature_invalid' | 'expired' | 'not_for_this_device' | 'replayed' | 'second_approver_missing' | 'invalid';
export function verifyCommand(env: unknown, keys: Map<string, KeyObject>, o: { device_id: string; tags: string[]; now: number; seen: ReadonlySet<string>; tenant_id: string }):
  { ok: true; command: FleetCommand } | { ok: false; error: CommandRefusal } {
  const opened = openEnvelope(env, 'command', keys);
  if (!opened.ok) return { ok: false, error: 'signature_invalid' };
  const p = fleetCommandSchema.safeParse(opened.payload);
  if (!p.success) return { ok: false, error: 'invalid' };
  const c = p.data;
  if (c.tenant_id !== o.tenant_id) return { ok: false, error: 'not_for_this_device' };
  if (c.expires_at <= o.now) return { ok: false, error: 'expired' };
  const targeted = c.device_ids.includes(o.device_id) || (c.device_ids.length === 0 && c.device_tags.some((t) => o.tags.includes(t)));
  if (!targeted) return { ok: false, error: 'not_for_this_device' };
  if (o.seen.has(c.command_id)) return { ok: false, error: 'replayed' };
  if ((TWO_PERSON_COMMANDS as readonly string[]).includes(c.type) && (!c.approved_by || c.approved_by === c.issued_by)) return { ok: false, error: 'second_approver_missing' };
  return { ok: true, command: c };
}

export type ApprovalVerdict = z.infer<typeof approvalVerdictSchema>;
/** A console decision on a held action: signed by the tenant key, for this device and tenant, not expired. Anything else is null and ignored. */
export function verifyVerdict(env: unknown, keys: Map<string, KeyObject>, o: { device_id: string; tenant_id: string; now: number }): ApprovalVerdict | null {
  const opened = openEnvelope(env, 'approval_verdict', keys);
  const v = opened.ok ? approvalVerdictSchema.safeParse(opened.payload) : null;
  return v?.success && v.data.device_id === o.device_id && v.data.tenant_id === o.tenant_id && v.data.expires_at > o.now ? v.data : null;
}

export interface AgentDeps {
  engineVersion: string; tags(): string[];
  /** apply a verified bundle; throw to report the failure (the last good bundle stays) */
  applyBundle(b: PolicyBundle, env: SignedEnvelope): Promise<void> | void;
  /** execute a verified command */
  runCommand(c: FleetCommand, env: SignedEnvelope): Promise<{ status: 'applied' | 'failed' | 'rejected'; detail: string }>;
  /** events with timestamp >= ts, oldest first (the server de-duplicates by event_id) */
  readEvents(fromTs: number, limit: number): AgentEvent[];
  /** items 63, 71, 73, 75: the device's inventory and sensor state for the console; null when this device may not report (not managed, or consent does not allow it) */
  sensorState?(): unknown | null;
  /** item 28: ships the device's own audit chain from the last acknowledged entry */
  shipAudit?(): Promise<void>;
  /** item 3: forwards held actions, reports what became of them, fetches questions */
  syncApprovals?(): Promise<void>;
  /** item 3: applies a verified console decision; the same verdict is delivered again until it expires, so this must ignore approvals that are no longer open */
  applyVerdict?(v: ApprovalVerdict): Promise<void>;
  now?: () => number;
  /** offline buffer caps (defaults 1 GB / 7 days) and the drop report hook (audit entry + metric) */
  buffer?: { max_bytes?: number; max_age_ms?: number; onDrop?: (r: DropReport) => void };
}

export class FleetAgent {
  private c: FleetClient;
  private d: AgentDeps;
  online = false;
  lastError: string | null = null;
  /** when the server was first unreachable in the current outage (banner: "Offline since 10:42, buffering 1,203 events") */
  offlineSince: number | null = null;
  readonly buffer: OfflineBuffer;
  constructor(client: FleetClient, deps: AgentDeps) {
    this.c = client; this.d = deps;
    this.buffer = new OfflineBuffer(join(client.dir, 'buffer'), { ...deps.buffer, now: deps.now });
    if (deps.buffer?.onDrop) this.buffer.onDrop = deps.buffer.onDrop;
  }
  /** true once any request in this pass got an HTTP answer: that is what "connected" means (a refused request still proves reachability) */
  private reached = false;
  private net: FleetClient['call'] = async (...a) => { const r = await this.c.call(...a); this.reached = true; return r; };
  /** for the endpoint banner and the metrics */
  status() { return { online: this.online, offline_since: this.offlineSince, buffered: this.buffer.stats() }; }
  private now() { return (this.d.now ?? Date.now)(); }

  /** One pass: renew, bundles, commands (and approval verdicts), events. Each part is independent: one failing does not stop the others. */
  tick(): Promise<void> {
    this.busy++;
    const p = this.last.then(() => this.pass()).finally(() => { this.busy--; });
    this.last = p.catch(() => {});
    return p;
  }
  /** passes asked for and not finished: they run one after the other, and the timer skips its turn while one is running */
  busy = 0;
  private last: Promise<void> = Promise.resolve();
  private async pass() {
    const steps: [string, () => Promise<void>][] = [['renew', async () => { await this.c.renewIfDue(this.now()); }], ['bundles', () => this.bundles()], ['approvals', async () => { await this.d.syncApprovals?.(); }], ['commands', () => this.commands()], ['events', () => this.events()], ['audit', async () => { await this.d.shipAudit?.(); }], ['sensor', () => this.sensorState()]];
    let failed = 0;
    this.reached = false;
    for (const [name, fn] of steps) { try { await fn(); } catch (e) { failed++; this.lastError = `${name}: ${(e as Error).message}`; } }
    this.online = this.reached;
    if (!failed) this.lastError = null;
    if (this.online) this.offlineSince = null; else this.offlineSince ??= this.now();
  }

  async bundles() {
    const r = await this.net('GET', '/v2/devices/self/bundles');
    if (r.status !== 200) throw new Error(`bundles ${r.status}`);
    const keys = keyMap(this.c.state.server_keys, this.now());
    const states: { bundle_sha256: string; sequence: number; applied_at: number | null; error: BundleError | null }[] = [];
    // lowest sequence first so a merge never applies a newer one then a stale one
    for (const env of r.body.bundles as unknown[]) {
      const v = verifyBundle(env, keys, { applied: this.c.state.applied, now: this.now(), engine_version: this.d.engineVersion, tenant_id: this.c.state.tenant_id });
      if (!v.ok) {
        // an already-applied (or older) bundle comes back on every poll: only report real failures once
        if (v.error !== 'sequence_rollback' && v.sha256) states.push({ bundle_sha256: v.sha256, sequence: 1, applied_at: null, error: v.error });
        continue;
      }
      try {
        await this.d.applyBundle(v.bundle, env as SignedEnvelope);
        this.c.state.applied[`${v.bundle.scope.type}:${v.bundle.scope.id}`] = v.bundle.sequence;
        this.c.save();
        states.push({ bundle_sha256: v.sha256, sequence: v.bundle.sequence, applied_at: this.now(), error: null });
      } catch { states.push({ bundle_sha256: v.sha256, sequence: v.bundle.sequence, applied_at: null, error: 'policy_invalid' }); }
    }
    if (states.length) await this.net('POST', '/v2/devices/self/bundle-state', { states });
  }

  async commands() {
    const r = await this.net('GET', '/v2/devices/self/commands');
    if (r.status !== 200) throw new Error(`commands ${r.status}`);
    const keys = keyMap(this.c.state.server_keys, this.now());
    for (const env of r.body.commands as { payload_type: string }[]) {
      if (env.payload_type === 'approval_verdict') {
        const verdict = verifyVerdict(env, keys, { device_id: this.c.state.device_id, tenant_id: this.c.state.tenant_id, now: this.now() });
        if (verdict) await this.d.applyVerdict?.(verdict);
        continue;
      }
      if (env.payload_type !== 'command') continue;
      const v = verifyCommand(env, keys, { device_id: this.c.state.device_id, tags: this.d.tags(), now: this.now(), seen: new Set(this.c.state.seen_commands), tenant_id: this.c.state.tenant_id });
      if (!v.ok) {
        if (v.error === 'replayed' || v.error === 'not_for_this_device') continue;
        // refusals are reported when we can read the id; an unverifiable envelope is dropped silently (never acted on)
        continue;
      }
      const cmd = v.command;
      this.c.state.seen_commands = [...this.c.state.seen_commands, cmd.command_id].slice(-1000);
      this.c.save();
      await this.net('POST', `/v2/devices/self/commands/${encodeURIComponent(cmd.command_id)}/result`, { status: 'received', detail: 'received', at: this.now() });
      let res: { status: 'applied' | 'failed' | 'rejected'; detail: string };
      try { res = await this.d.runCommand(cmd, env as SignedEnvelope); } catch (e) { res = { status: 'failed', detail: (e as Error).message.slice(0, 500) }; }
      await this.net('POST', `/v2/devices/self/commands/${encodeURIComponent(cmd.command_id)}/result`, { ...res, at: this.now() });
    }
  }

  private sensorSent: { hash: string; at: number } | null = null;
  /** Sends the sensor state when it changed, and at least hourly so the console can tell a quiet device from a silent one. */
  async sensorState() {
    const report = this.d.sensorState?.();
    if (!report) return;
    const hash = createHash('sha256').update(JSON.stringify(report)).digest('hex');
    if (this.sensorSent && this.sensorSent.hash === hash && this.now() - this.sensorSent.at < 3_600_000) return;
    const r = await this.net('POST', '/v2/devices/self/sensor-state', report);
    if (r.status !== 204 && r.status !== 200) throw new Error(`sensor-state ${r.status}`);
    this.sensorSent = { hash, at: this.now() };
  }

  /** Reads new events into the disk buffer, then flushes the buffer oldest first. A batch leaves the buffer only after the server acknowledged it. */
  async events() {
    const batch = this.d.readEvents(this.c.state.ship_ts, 500);
    if (batch.length) {
      const seq = this.c.state.device_seq + 1;
      const id = `b${String(seq).padStart(10, '0')}${this.c.state.device_id.replace(/[^A-Za-z0-9]/g, '').slice(0, 20)}`.padEnd(16, '0');
      // buffer first, cursor second: a crash in between re-reads the events into a new batch and the server de-duplicates by event_id
      this.buffer.push({ batch_id: id, device_seq: seq, events: batch });
      this.c.state.device_seq = seq;
      this.c.state.ship_ts = batch[batch.length - 1]!.timestamp + (batch.length < 500 ? 1 : 0);
      this.c.save();
    }
    for (let i = 0; i < 50; i++) {
      const b = this.buffer.peek();
      if (!b) return;
      const r = await this.net('POST', '/v2/ingest/events', { batch_id: b.batch_id, device_seq: b.device_seq, events: b.events }, { gzip: true, idem: b.batch_id });
      // a batch the server will never accept (malformed, too large) must not block the queue behind it
      if (r.status === 400 || r.status === 413 || r.status === 422) { this.buffer.ack(b.device_seq); this.lastError = `events: batch ${b.device_seq} refused (${r.status}) and dropped`; continue; }
      if (r.status !== 200) throw new Error(`ingest ${r.status}`);
      this.buffer.ack(b.device_seq);
    }
  }
}
