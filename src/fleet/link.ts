// Connects the engine to the fleet server when the device is enrolled (items 4, 17, 18).
// Control reaches the engine only through this mTLS channel (never local HTTP). Policy bundles become policies +
// locked settings; signed `kill` commands stop sessions through the same Engine.killSession as the local kill switch.
import { join } from 'node:path';
import { rmSync, writeFileSync } from 'node:fs';
import { PRIVILEGED_BUNDLE_FILE } from '../sensor/trust.ts';
import type { Engine } from '../core/engine.ts';
import { FleetClient } from './client.ts';
import { FleetAgent } from './agent.ts';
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
  const fail = (op: string, status: number, body: any) => Object.assign(new Error(`${op} refused (${status}): ${body?.error?.message ?? 'unknown error'}`), { permanent: status >= 400 && status < 500 && status !== 408 && status !== 429 });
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

export const fleetDir = (dataDir: string) => join(dataDir, 'fleet');
const POLL_MS = 10_000;

export function startFleetLink(engine: Engine, opts: { dir: string; version: string; poll_ms?: number }): { agent: FleetAgent; stop(): void } | null {
  const dir = opts.dir;
  if (!FleetClient.enrolled(dir)) return null;
  const client = new FleetClient(dir);
  const sys = (who: string, reason?: string) => ({ actor: { type: 'system' as const, id: who, role: null, via: 'fleet' }, reason: reason ?? null });
  const agent = new FleetAgent(client, {
    engineVersion: opts.version,
    tags: () => [],
    applyBundle(b: PolicyBundle, env: SignedEnvelope) {
      const yaml = b.policies.map((p) => p.yaml).join('\n---\n');
      if (yaml) engine.savePolicies(yaml, `fleet bundle ${b.bundle_id} (sequence ${b.sequence})`, sys(`fleet:${b.created_by}`, `fleet bundle ${b.bundle_id}`));
      // settings from the bundle: managed values; a bundle is signed policy, so it may tighten or relax what the admin chose centrally
      if (Object.keys(b.settings.values).length) engine.config.update(b.settings.values, sys(`fleet:${b.created_by}`, `fleet bundle ${b.bundle_id}`));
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
    readEvents: (fromTs, limit) => engine.store.queryEvents({ from: fromTs, order: 'asc', limit } as never),
  });
  engine.gov.fleet = fleetTransport(client, engine.gov.keys);
  engine.gov.shipExistingHolds();
  const t = setInterval(() => { if (!engine.stopped) void agent.tick().catch(() => {}); }, opts.poll_ms ?? POLL_MS);
  t.unref();
  return { agent, stop: () => clearInterval(t) };
}
