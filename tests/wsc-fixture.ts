// Shared fixture for the WS-C fleet server tests: a FleetServer on PGlite (real Postgres in WASM, RLS included),
// in-process requests through FleetApp.handle (same pipeline as the TLS listener), simulated devices.
import { randomBytes } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import { Db, pgDriver, pgliteDriver, type Driver } from '../server/db.ts';
import { serverConfigSchema, type ServerConfig } from '../server/config.ts';
import { createFleetServer, type FleetServer } from '../server/server.ts';
import { createIssuingCa, createRootCa, createCsr, generateKeyPair, exportPrivatePem, certFingerprint, type Ca, type KeyPair } from '../src/fleet/pki.ts';
import { createSession } from '../server/routes/identity.ts';
import { randomId, sha256 } from '../server/crypto.ts';
import type { Role } from '../src/contracts/fleet.ts';
import { ed25519FromRaw } from '../src/fleet/envelope.ts';
import type { KeyObject } from 'node:crypto';
import type { BlobMeta, BlobStore } from '../src/contracts/storage.ts';

let sharedPki: Promise<{ root: Ca; issuing: Ca }> | null = null;
const pki = () => (sharedPki ??= (async () => { const root = await createRootCa('Test'); return { root, issuing: await createIssuingCa(root, 'Test') }; })());

/** In-memory BlobStore for tests (no files in the working directory). */
export class MemoryBlobStore implements BlobStore {
  readonly worm = false;
  m = new Map<string, { data: Buffer; meta: BlobMeta }>();
  put(key: string, data: Uint8Array, o: { content_type?: string; expires_at?: number | null; retain_until?: number | null } = {}) {
    const meta: BlobMeta = { key, size: data.byteLength, sha256: sha256(Buffer.from(data)), content_type: o.content_type ?? 'application/octet-stream', created_at: Date.now(), expires_at: o.expires_at ?? null, retain_until: o.retain_until ?? null };
    this.m.set(key, { data: Buffer.from(data), meta });
    return meta;
  }
  get(key: string) { return this.m.get(key) ?? null; }
  head(key: string) { return this.m.get(key)?.meta ?? null; }
  delete(key: string) { return this.m.delete(key); }
  list(prefix: string) { return { items: [...this.m.values()].map((v) => v.meta).filter((x) => x.key.startsWith(prefix)).sort((a, b) => a.key.localeCompare(b.key)), next_cursor: null }; }
}

export interface Fixture {
  srv: FleetServer; db: Db; blobs: MemoryBlobStore; config: ServerConfig; clock: { now: number };
  tenants: { a: string; b: string };
  api(method: string, path: string, o?: { token?: string; key?: string; body?: unknown; device?: Dev; headers?: Record<string, string>; idem?: string | false; cert?: string | null; remote?: string }): Promise<{ status: number; body: any; headers: Record<string, string> }>;
  user(tenant: string, roles: Role[], id?: string, email?: string): Promise<{ token: string; user_id: string }>;
  stepUp(token: string): Promise<void>;
  device(tenant: string, o?: { tags?: string[]; groups?: string[]; hostname?: string }): Promise<Dev>;
  close(): Promise<void>;
}
export interface Dev { device_id: string; tenant_id: string; fingerprint: string; keys?: KeyPair; cert_pem?: string }

/**
 * PGlite, or a fresh database on a real server when CORTEXTRACE_TEST_POSTGRES is set (CI job fleet-postgres): PGlite and
 * the `pg` driver send parameters differently, so a suite that only ever ran on PGlite says nothing about a real install.
 */
export async function testDriver(): Promise<Driver> {
  const url = process.env.CORTEXTRACE_TEST_POSTGRES;
  if (!url) return pgliteDriver(new PGlite({ parsers: { 20: Number } } as never) as never);
  const run = async (sql: string) => { const d = await pgDriver(url, 1); const c = await d.acquire(); try { await c.exec(sql); } finally { c.release(); await d.close(); } };
  const name = `ct_test_${randomBytes(6).toString('hex')}`;
  await run(`CREATE DATABASE ${name}`);
  const d = await pgDriver(Object.assign(new URL(url), { pathname: `/${name}` }).href);
  return { acquire: () => d.acquire(), close: async () => { await d.close(); await run(`DROP DATABASE ${name} WITH (FORCE)`); } };
}

export async function fixture(over: Record<string, unknown> = {}): Promise<Fixture> {
  const db = new Db(await testDriver());
  await db.migrate();
  const config = serverConfigSchema.parse({ tenancy: { mode: 'multi' }, public_url: 'https://fleet.test', data_dir: './data-test', ...over });
  const clock = { now: Date.now() };
  const blobs = new MemoryBlobStore();
  const srv = await createFleetServer({ config, db, blobs, kek: randomBytes(32), now: () => clock.now, pki: await pki(), log: (l, m, d) => { if (process.env.WSC_LOG) console.error(l, m, JSON.stringify(d)); } });
  const mk = (n: string) => srv.tenancy.create(db, { name: n, region: 'eu', parent_tenant_id: null, quotas: {} }, 'test', `t_${n}`);
  const tenants = { a: await mk('a'), b: await mk('b') };
  let n = 0;
  const fx: Fixture = {
    srv, db, blobs, config, clock, tenants,
    async api(method, path, o = {}) {
      const headers: Record<string, string> = { ...(o.headers ?? {}) };
      if (o.token) headers.authorization = `Bearer ${o.token}`;
      if (o.key) headers.authorization = `Bearer ${o.key}`;
      const raw = o.body === undefined ? Buffer.alloc(0) : o.body instanceof Buffer ? o.body : Buffer.from(JSON.stringify(o.body));
      if (o.body !== undefined && !(o.body instanceof Buffer)) headers['content-type'] = 'application/json';
      if (o.idem !== false && method !== 'GET') headers['idempotency-key'] = o.idem ?? `k${(++n).toString().padStart(8, '0')}${randomBytes(8).toString('hex')}`;
      const r = await srv.app.handle({ method, url: path, headers, body: raw, client_cert_fingerprint: o.device?.fingerprint ?? o.cert ?? null, client_cert_authorized: !!(o.device || o.cert), remote: o.remote ?? '127.0.0.1' });
      return { status: r.status, body: r.body ? JSON.parse(r.body) : null, headers: r.headers };
    },
    async user(tenant, roles, id = randomId('u_'), email = `${id}@example.test`) {
      return db.tx(tenant, async (q) => {
        await q('INSERT INTO users (user_id, email, created_at, updated_at, created_by) VALUES ($1,$2,$3,$3,$4) ON CONFLICT DO NOTHING', [id, email, clock.now, 'test']);
        for (const r of roles) await q(`INSERT INTO role_bindings (binding_id, subject, role, scope_type, created_by, created_at) VALUES ($1,$2,$3,'tenant','test',$4)`, [randomId('rb_'), `user:${id}`, r, clock.now]);
        const s = await createSession(q, { user_id: id, groups: [], now: clock.now, lifetime_s: 28_800, step_up: true });
        return { token: s.token, user_id: id };
      });
    },
    async stepUp(token) { await db.tx(tenants.a, (q) => q('UPDATE console_sessions SET step_up_at = $2, last_seen = $2 WHERE token_hash = $1', [sha256(token), clock.now])); },
    async device(tenant, o = {}) {
      const id = randomId('d_');
      const fp = sha256(`fp:${id}`);
      await db.tx(tenant, async (q) => {
        await q(`INSERT INTO devices (device_id, hostname, os, os_version, arch, mode, tags, groups, last_seen, created_at, updated_at, created_by) VALUES ($1,$2,'linux','6','x64','managed',$3,$4,$5,$5,$5,'test')`,
          [id, o.hostname ?? `host-${id}`, JSON.stringify(o.tags ?? []), JSON.stringify(o.groups ?? []), clock.now]);
        await q('INSERT INTO certificates (serial, device_id, fingerprint, not_after, created_at) VALUES ($1,$2,$3,$4,$5)', [`s-${id}`, id, fp, clock.now + 30 * 86_400_000, clock.now]);
      });
      return { device_id: id, tenant_id: tenant, fingerprint: fp };
    },
    close: () => srv.stop(),
  };
  return fx;
}

/** Real enrolment through the API: returns a device with a real certificate and key. */
export async function enrolDevice(fx: Fixture, tenant: string, admin: string, o: { tags?: string[] } = {}) {
  const tok = await fx.api('POST', '/v2/enrolment-tokens', { token: admin, body: { tags: o.tags ?? [], mode: 'managed', max_uses: 1, expires_at: fx.clock.now + 3600_000 } });
  if (tok.status !== 201) throw new Error(`token: ${tok.status} ${JSON.stringify(tok.body)}`);
  const keys = await generateKeyPair();
  const csr = await createCsr(keys, 'laptop');
  const r = await fx.api('POST', '/v2/enrol', { body: { token: tok.body.token, csr_pem: csr, device: { hostname: 'laptop', os: 'linux', os_version: '6.1', arch: 'x64', hardware_serial_sha256: null, engine_version: '2.0.0', sensor_version: null } } });
  return { res: r, token: tok.body.token as string, keys, csr, key_pem: await exportPrivatePem(keys.privateKey), dev: r.status === 201 ? { device_id: r.body.device_id, tenant_id: tenant, fingerprint: certFingerprint(r.body.certificate_pem), keys } as Dev : null };
}

export const serverKeys = (resBody: { server_keys: { key_id: string; public_key: string }[] }) => new Map<string, KeyObject>(resBody.server_keys.map((k) => [k.key_id, ed25519FromRaw(k.public_key)]));
