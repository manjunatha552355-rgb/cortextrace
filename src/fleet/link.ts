// Connects the engine to the fleet server when the device is enrolled (items 4, 17, 18).
// Control reaches the engine only through this mTLS channel (never local HTTP). Policy bundles become policies +
// locked settings; signed `kill` commands stop sessions through the same Engine.killSession as the local kill switch.
import { arch, hostname, platform, release } from 'node:os';
import { join } from 'node:path';
import { rmSync, writeFileSync } from 'node:fs';
import { PRIVILEGED_BUNDLE_FILE } from '../sensor/trust.ts';
import type { Engine } from '../core/engine.ts';
import { FleetClient } from './client.ts';
import { FleetAgent, type ApprovalVerdict } from './agent.ts';
import { redactText } from '../core/redact.ts';
import { severityAtLeast, type Approval } from '../gate/approvals.ts';
import type { PolicyBundle, SignedEnvelope } from '../contracts/policy.ts';
import { FLEET_ROUTES, type FleetCommand } from '../contracts/fleet.ts';
import type { FleetTransport } from '../governance/outbox.ts';
import type { KeyVault } from '../governance/keys.ts';

/**
 * Delivery of governance records (consents, escalations, backup runs) over the mTLS channel. Before the first record the
 * device pins its governance signing key (set once on the server; consent signatures are verified against it). A 4xx
 * answer is permanent for that record, anything else (network, 5xx, 429) is retried by the outbox.
 */
export function fleetTransport(client: FleetClient, keys: Pick<KeyVault, 'publicKeyPem' | 'fingerprint' | 'pendingRotation' | 'clearRotation'>): FleetTransport {
  const call = (op: string) => { const r = FLEET_ROUTES.find((x) => x.op === op); if (!r) throw new Error(`no such route ${op}`); return r; };
  const fail = (op: string, status: number, body: any) => Object.assign(new Error(`${op} refused (${status}): ${body?.error?.message ?? 'unknown error'}`), { status, permanent: status >= 400 && status < 500 && status !== 408 && status !== 429 });
  let pinnedFp: string | null = null;
  const send = async (op: string, body: unknown, idem: string) => {
    const route = FLEET_ROUTES.find((r) => r.op === op);
    if (!route || route.path.includes('{')) throw Object.assign(new Error(`${op} is not a device route`), { permanent: true });
    const r = await client.call(route.method.toUpperCase(), route.path, body, { idem });
    if (r.status >= 300) throw fail(op, r.status, r.body);
    return r.body;
  };
  return {
    async call(op, body, key) {
      const fp = keys.fingerprint();
      if (pinnedFp !== fp) {
        const reg = call('registerGovernanceKey');
        const r = await client.call('POST', reg.path, { public_key_pem: keys.publicKeyPem() }, { idem: `govkey-${fp.slice(0, 32)}` });
        if (r.status === 409) {
          // a different key is pinned: only a rotation signed by that key replaces it (WSC-33); without the proof this stays refused
          const proof = keys.pendingRotation();
          if (!proof) throw fail('registerGovernanceKey', 409, r.body);
          const rot = call('rotateGovernanceKey');
          const rr = await client.call('POST', rot.path, proof, { idem: `govrot-${fp.slice(0, 32)}` });
          if (rr.status >= 300) throw fail('rotateGovernanceKey', rr.status, rr.body);
          keys.clearRotation();
        } else if (r.status >= 300) throw fail('registerGovernanceKey', r.status, r.body);
        pinnedFp = fp;
      }
      return send(op, body, key);
    },
  };
}

const AUDIT_SEGMENT = 300, AUDIT_SEGMENT_BYTES = 700_000, AUDIT_SEGMENTS_PER_PASS = 20;
/** Ships the local audit chain in signed segments (item 28). When the server's copy is behind or unknown, it is compared again from the start. */
async function shipAudit(engine: Engine, client: FleetClient) {
  const st = client.state;
  const from = st.audit_seq ?? 0;
  let cursor = from, resynced = from === 0;
  for (let i = 0; i < AUDIT_SEGMENTS_PER_PASS; i++) {
    let size = 0;
    const entries = engine.audit.since(cursor, AUDIT_SEGMENT).filter((e, n) => (size += JSON.stringify(e).length) < AUDIT_SEGMENT_BYTES || n === 0);
    const last = entries.at(-1);
    if (!last || !engine.gov.fleet) return;
    try {
      const ack = await engine.gov.fleet.call('shipAuditSegment', { prev_hash: entries[0]!.prev_hash, entries, head_signature: engine.gov.keys.sign(`${last.seq}:${last.hash}`) }, `audit-${last.seq}-${last.hash.slice(0, 32)}`) as { acknowledged_seq: number };
      cursor = st.audit_seq = ack.acknowledged_seq;
      client.save();
    } catch (e) {
      if ((e as { status?: number }).status !== 409 || resynced) throw e;
      resynced = true; cursor = 0;
    }
  }
}

/** Item 3: held actions go to the console's approvers, decisions and questions come back. The gate stays the only place an approval is decided. */
class ApprovalLink {
  private engine: Engine;
  private client: FleetClient;
  private unsent = new Map<string, { rule_ids: string[]; policy_ids: string[] }>();
  private busy: Promise<void> | null = null;
  constructor(engine: Engine, client: FleetClient) { this.engine = engine; this.client = client; }

  held(a: Approval, matched = { rule_ids: [] as string[], policy_ids: [] as string[] }) { this.unsent.set(a.approval_id, matched); void this.sync().catch(() => {}); }

  /** address to register at a chat or ticket provider for one channel; null until the device has talked to its server */
  callbackUrl(type: string, channel?: string) { return this.cbUrl ? this.cbUrl.replace('{type}', type) + (channel ? `&channel=${encodeURIComponent(channel)}` : '') : null; }
  private cbUrl: string | null = null;
  private cbSeq = 0;
  /** answers the server already has, per approval */
  private answered = new Map<string, number>();
  /** Chat buttons, ticket webhooks and canary hits that reached the server. Each is verified here with the provider's secret, exactly as on the control socket. */
  private async waiting() {
    const r = await this.client.call('GET', `/v2/devices/self/callbacks?after=${this.cbSeq}`);
    if (r.status !== 200) throw new Error(`callbacks ${r.status}`);
    this.cbUrl = r.body.url;
    for (const q of r.body.questions as { approval_id: string; question: string; asked_by: string; at: number }[]) {
      const a = this.engine.gate.approvals.get(q.approval_id);
      if (a?.status === 'pending' && !a.asked_info.some((x) => x.at === q.at)) this.engine.gate.askInfo(a.approval_id, q.question, { actor: { type: 'user', id: `fleet:${q.asked_by}`, role: 'approver', via: 'fleet' } }, q.at);
    }
    for (const c of r.body.items as { seq: number; type: string; channel_id: string | null; headers: Record<string, string>; body_b64: string }[]) {
      this.cbSeq = c.seq;
      const rawBody = Buffer.from(c.body_b64, 'base64');
      try {
        if (c.type === 'canary') this.engine.adv.relayedCanaryCallback(c.headers['x-cortextrace-timestamp'] ?? '', rawBody.toString('utf8'), (c.headers['x-cortextrace-signature'] ?? '').replace(/^sha256=/, ''));
        else await this.engine.connectors.notify.handleCallback(c.channel_id ?? '', { headers: c.headers, rawBody, receivedAt: Date.now() });
      } catch (e) { this.engine.log.warn('fleet', 'callback refused', { type: c.type, error: (e as Error).message }); }
    }
  }

  /** someone may be waiting right now: ask the server every couple of seconds instead of every poll */
  urgent() { return [...this.unsent.keys(), ...(this.client.state.open_approvals ?? [])].some((id) => { const a = this.engine.gate.approvals.get(id); return a?.status !== 'pending' || Date.now() - a.created_at < 15 * 60_000; }); }

  /** one pass at a time; a call during a pass waits for that pass and then runs its own */
  sync(): Promise<void> {
    const run = (this.busy ?? Promise.resolve()).catch(() => {}).then(() => this.pass());
    this.busy = run;
    return run;
  }

  private async pass() {
    const { engine, client } = this;
    if (engine.stopped) return;
    const st = client.state;
    const setOpen = (ids: string[]) => { st.open_approvals = ids; client.save(); };
    const clean = (s: string, n: number) => redactText(s).text.slice(0, n);
    for (const [id, matched] of this.unsent) {
      const a = engine.gate.approvals.get(id);
      if (a?.status === 'pending') {
        const r = await client.call('POST', '/v2/devices/self/approvals', {
          approval_id: id, decision_id: a.decision_id, severity: a.severity, risk_score: a.risk_score, action: { kind: a.kind, target: clean(a.request.target, 1024), tool_name: a.request.tool_name?.slice(0, 200) ?? null },
          agent_type: a.agent_type.slice(0, 64), session_id: a.session_id?.slice(0, 200) ?? null, user_id: /^[A-Za-z0-9._:-]{1,128}$/.test(a.requester ?? '') ? a.requester : null,
          rule_ids: matched.rule_ids.slice(0, 200), policy_ids: matched.policy_ids.slice(0, 200), approvers: a.approvers.slice(0, 50).map((x) => x.slice(0, 200)),
          explanation: { what: clean(`${a.agent_type} wants to run ${a.kind}: ${a.request.target}`, 500), why: clean(a.reasons.join('; ') || 'Held for approval by policy.', 1000), next: 'Approve it once or for this session, or deny it with a reason.' }, expires_at: a.expires_at,
        }, { idem: `approval-${id}` });
        if (r.status >= 500 || r.status === 429) throw new Error(`approval ${r.status}`); // tried again
        if (r.status < 300) setOpen([...(st.open_approvals ?? []), id]);
        else engine.log.warn('fleet', 'the server refused a held action; it can only be decided on this device', { approval_id: id, status: r.status });
      }
      this.unsent.delete(id);
    }
    for (const id of st.open_approvals ?? []) {
      const a = engine.gate.approvals.get(id);
      const status = a?.status ?? 'expired';
      const answers = (a?.asked_info ?? []).filter((q) => q.answer !== null);
      if (status === 'pending' && answers.length === (this.answered.get(id) ?? 0)) continue; // nothing new to tell
      const r = await client.call('POST', `/v2/devices/self/approvals/${encodeURIComponent(id)}/state`, {
        status, approver: a?.approver?.slice(0, 200) ?? null, channel: (['desktop', 'console', 'slack', 'teams', 'mobile'] as const).find((c) => c === a?.channel) ?? null, reason: a?.reason ? clean(a.reason, 2000) : null,
        answers: answers.map((q) => ({ at: q.at, answer: clean(q.answer!, 2000) })).slice(-50),
      });
      if (r.status >= 300 && r.status !== 404) throw new Error(`approval state ${r.status}`);
      if (status !== 'pending' || r.status === 404) { setOpen((st.open_approvals ?? []).filter((x) => x !== id)); this.answered.delete(id); } else this.answered.set(id, answers.length);
    }
    await this.waiting();
  }

  async apply(v: ApprovalVerdict) {
    const a = this.engine.gate.approvals.get(v.approval_id);
    if (a?.status !== 'pending') return;
    // the gate never caches a HIGH or CRITICAL decision: "for this session" allows this one action
    const verdict = v.verdict === 'deny' ? 'deny' : v.verdict === 'allow_session' && !severityAtLeast(a.severity, 'HIGH') ? 'allow_always' : 'allow_once';
    await this.engine.gate.respond(a.approval_id, verdict, { actor: { type: 'user', id: `fleet:${v.approver}`, role: 'approver', via: 'fleet' }, reason: v.reason, confirmed: true, channel: 'console', fleet_verdict: true });
  }
}

export const fleetDir = (dataDir: string) => join(dataDir, 'fleet');
export interface EnrolRequest { server_url: string; token: string; ca_pem?: string; ca_sha256?: string }
/** Joins this computer to a fleet (item 17). The token is used once and never stored. */
export const enrolDevice = (dataDir: string, o: EnrolRequest, version: string) => FleetClient.enrol(fleetDir(dataDir), {
  ...o, device: { hostname: process.env.CORTEXTRACE_HOSTNAME || hostname(), /* a pod reports the name of its node */ os: platform() === 'win32' ? 'windows' : platform() === 'darwin' ? 'macos' : 'linux', os_version: release(), arch: arch(), hardware_serial_sha256: null, engine_version: version, sensor_version: null },
});
const POLL_MS = 10_000, APPROVAL_POLL_MS = 2_000;

export function startFleetLink(engine: Engine, opts: { dir: string; version: string; poll_ms?: number; approval_poll_ms?: number }): { agent: FleetAgent; callbackUrl: ApprovalLink['callbackUrl']; stop(): void } | null {
  const dir = opts.dir;
  if (!FleetClient.enrolled(dir)) return null;
  const client = new FleetClient(dir);
  const sys = (who: string, reason?: string) => ({ actor: { type: 'system' as const, id: who, role: null, via: 'fleet' }, reason: reason ?? null });
  const approvals = new ApprovalLink(engine, client);
  const managed = () => Object.values(client.state.managed ?? {});
  const lock = () => { engine.config.fleetLocked = [...new Set(managed().flatMap((m) => m.locked))]; };
  lock();
  const agent = new FleetAgent(client, {
    engineVersion: opts.version,
    tags: () => [],
    applyBundle(b: PolicyBundle, env: SignedEnvelope) {
      const yaml = b.policies.map((p) => p.yaml).join('\n---\n');
      const by = sys(`fleet:${b.created_by}`, `fleet bundle ${b.bundle_id}`);
      if (yaml) engine.savePolicies(yaml, `fleet bundle ${b.bundle_id} (sequence ${b.sequence})`, by, `${env.signature.key_id}:${env.signature.value}`);
      // a policy the new bundle no longer has goes away, unless a bundle of another scope still brings it
      const scope = `${b.scope.type}:${b.scope.id}`, before = client.state.managed?.[scope]?.policies ?? [];
      client.state.managed = { ...client.state.managed, [scope]: { policies: b.policies.map((p) => p.policy_id), locked: b.settings.locked } };
      const kept = new Set(managed().flatMap((m) => m.policies));
      for (const id of before) if (!kept.has(id) && engine.policies.current(id)) engine.removePolicy(id, by);
      // settings from the bundle: managed values; a bundle is signed policy, so it may tighten or relax what the admin chose centrally
      if (Object.keys(b.settings.values).length) engine.config.update(b.settings.values, by);
      lock();
      // item 75: the signed envelope that enables privileged mode is kept as-is (the sensor re-verifies it); the latest applied bundle wins (ponytail: per-group scopes would need one file per scope)
      const pb = join(dir, PRIVILEGED_BUNDLE_FILE);
      if (b.privileged_mode?.enabled) writeFileSync(pb, JSON.stringify(env), { mode: 0o600 }); else rmSync(pb, { force: true });
      engine.refreshSensor();
    },
    async runCommand(c: FleetCommand, env: SignedEnvelope) {
      if (c.type !== 'kill') {
        // items 69, 70: lock, wipe, isolate and release run in the sensor manager, which re-verifies the signed envelope; it refuses (fail closed) without a verified sensor
        const r = await engine.sensor.handleFleetCommand(env);
        return { status: r.status === 'applied' ? 'applied' as const : r.status === 'rejected' || r.status === 'unsupported' ? 'rejected' as const : 'failed' as const, detail: r.detail };
      }
      const wantSessions = new Set(c.session_ids), wantAgents = new Set(c.agent_types);
      const live = engine.store.listSessions({ active_since: Date.now() - 24 * 3600_000, limit: 5000 }).filter((s) => (s as { status?: string }).status !== 'killed' && (s as { status?: string }).status !== 'ended');
      const targets = live.filter((s) => (!wantSessions.size || wantSessions.has(s.session_id)) && (!wantAgents.size || wantAgents.has(s.agent_type)));
      for (const s of targets) await engine.killSession(s.session_id, sys(`fleet:${c.issued_by}`, `${c.reason} (fleet command ${c.command_id}, approved by ${c.approved_by ?? 'n/a'})`));
      return { status: 'applied', detail: `killed ${targets.length} session(s)` };
    },
    buffer: {
      // item 17: the oldest batches go first when the 1 GB / 7 day caps are hit; the loss is audited and counted, never silent
      onDrop: (r) => {
        engine.metrics.inc('fleet.buffer_dropped_events', r.events);
        engine.metrics.inc('fleet.buffer_dropped_batches', r.batches);
        if (!engine.stopped) engine.appendAudit({ actor: { type: 'system', id: 'fleet-buffer', role: null, via: 'fleet' }, action: 'fleet.buffer_dropped', category: 'data_lifecycle', target: 'fleet.buffer',
          reason: `offline buffer over its ${r.reason === 'age' ? '7 day' : '1 GB'} cap`, after: { ...r, severity: 'HIGH' } });
      },
    },
    sensorState: () => engine.sensorReport(),
    shipAudit: () => shipAudit(engine, client),
    syncApprovals: () => approvals.sync(),
    applyVerdict: (v) => approvals.apply(v),
    readEvents: (fromTs, limit) => engine.store.queryEvents({ from: fromTs, order: 'asc', limit } as never),
  });
  engine.gov.fleet = fleetTransport(client, engine.gov.keys);
  engine.gov.shipExistingHolds();
  const poll = () => { if (!engine.stopped && !agent.busy) void agent.tick().catch(() => {}); };
  const first = setImmediate(poll); // contact the server now, not after the first interval: a computer that just joined must not read as offline
  const t = setInterval(poll, opts.poll_ms ?? POLL_MS);
  t.unref();
  const onHeld = (a: Approval, matched?: { rule_ids: string[]; policy_ids: string[] }) => approvals.held(a, matched);
  engine.on('gate.held', onHeld);
  let polling = false;
  const fast = setInterval(() => {
    if (polling || engine.stopped || !approvals.urgent()) return;
    polling = true;
    void agent.commands().then(() => approvals.sync()).catch(() => {}).finally(() => { polling = false; });
  }, opts.approval_poll_ms ?? APPROVAL_POLL_MS);
  fast.unref();
  return { agent, callbackUrl: (type, channel) => approvals.callbackUrl(type, channel), stop: () => { clearImmediate(first); clearInterval(t); clearInterval(fast); engine.off('gate.held', onHeld); } };
}
