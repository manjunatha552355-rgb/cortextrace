// Postgres access for the fleet server (items 20, 21). Every request runs in a transaction that drops to the
// application role `ct_app` (NOBYPASSRLS, not the table owner) and sets `app.tenant_id` from the authenticated
// principal: row-level security on every tenant table does the scoping, so a forgotten WHERE cannot leak data.
// Pre-authentication lookups (certificate fingerprint, session token, API key prefix, enrolment token) go through
// SECURITY DEFINER functions that return only what authentication needs.
//
// Drivers: `pg` (MIT) for a real server, PGlite (Apache-2.0, real Postgres in WASM) for tests and the benchmark.
export interface Q {
  <T = Record<string, any>>(text: string, params?: unknown[]): Promise<T[]>;
}
interface Conn { query(text: string, params?: unknown[]): Promise<{ rows: any[] }>; exec(text: string): Promise<unknown>; release(): void }
export interface Driver { acquire(): Promise<Conn>; close(): Promise<void> }

/** PGlite is one connection: transactions are serialised through a promise chain. */
export function pgliteDriver(db: { query: (t: string, p?: unknown[]) => Promise<{ rows: any[] }>; exec: (t: string) => Promise<unknown>; close: () => Promise<void> }): Driver {
  let tail: Promise<void> = Promise.resolve();
  return {
    acquire() {
      let release!: () => void;
      const next = new Promise<void>((r) => (release = r));
      const ready = tail.then(() => ({ query: (t: string, p?: unknown[]) => db.query(t, p), exec: (t: string) => db.exec(t), release }));
      tail = tail.then(() => next);
      return ready;
    },
    close: () => db.close(),
  };
}

/**
 * `pg` writes every JS array as a Postgres array, PGlite looks at the type of the parameter. No table has an array column:
 * an array is one only where the statement says so (ANY, ALL, ?|, ?&, ::text[]), and everywhere else it is the value of a jsonb column.
 */
export const pgParams = (text: string, params?: unknown[]) => params?.map((v, i) =>
  Array.isArray(v) && !new RegExp(`(?:(?:\\b(?:ANY|ALL)\\s*\\(|\\?[|&])\\s*\\$${i + 1}\\b)|(?:\\$${i + 1}::\\w+\\[\\])`, 'i').test(text) ? JSON.stringify(v) : v);

/** 57P03: the database is starting; 08*: no connection yet. A wrong password or name is not in the list: waiting does not cure it. */
const NOT_UP_YET = /^(57P03|08\w{3}|ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|EHOSTUNREACH)$/;

/**
 * Runs the start of a server alone. Pods start together, against one database and one volume: the first one migrates and
 * makes the CA and the first tenant while the others wait, then find everything in place. Also waits for a database that is
 * still starting. The lock belongs to the connection, so a server that dies here frees it.
 */
export async function startAlone<T>(driver: Driver, fn: () => Promise<T>, waitMs = 60_000): Promise<T> {
  const until = Date.now() + waitMs;
  let c: Conn;
  for (;;) {
    try { c = await driver.acquire(); break; } catch (e) {
      if (!NOT_UP_YET.test(String((e as { code?: string }).code)) || Date.now() > until) throw e;
      console.log(`waiting for the database (${(e as { code?: string }).code})`);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  try {
    await c.query('SELECT pg_advisory_lock(7067201)');
    try { return await fn(); } finally { await c.query('SELECT pg_advisory_unlock(7067201)'); }
  } finally { c.release(); }
}

export async function pgDriver(url: string, max = 20): Promise<Driver> {
  const pg = (await import('pg')).default;
  pg.types.setTypeParser(20, Number); // int8 epoch ms fit in a double
  const pool = new pg.Pool({ connectionString: url, max });
  return {
    async acquire() {
      const c = await pool.connect();
      return { query: (t, p) => c.query(t, pgParams(t, p)), exec: (t) => c.query(t), release: () => c.release() };
    },
    close: () => pool.end(),
  };
}

import { AsyncLocalStorage } from 'node:async_hooks';

export class Db {
  /** the connection of the transaction we are inside (async context): a nested tx() reuses it, so a single-connection driver cannot deadlock */
  private active = new AsyncLocalStorage<{ q: Q; c: Conn }>();
  readonly driver: Driver;
  constructor(driver: Driver) { this.driver = driver; }

  /** Runs fn in one transaction as ct_app with app.tenant_id = tenantId ('' for pre-auth system work). */
  async tx<T>(tenantId: string, fn: (q: Q) => Promise<T>): Promise<T> {
    const outer = this.active.getStore();
    if (outer) {
      // nested: same connection and transaction, tenant switched for the inner scope and restored after
      const prev = (await outer.c.query(`SELECT current_setting('app.tenant_id', true) AS t`)).rows[0]?.t ?? '';
      await outer.c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      try { return await fn(outer.q); } finally { await outer.c.query(`SELECT set_config('app.tenant_id', $1, true)`, [prev]).catch(() => {}); }
    }
    const c = await this.driver.acquire();
    try {
      await c.exec('BEGIN');
      await c.exec('SET LOCAL ROLE ct_app');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      const q = (async (text: string, params?: unknown[]) => (await c.query(text, params)).rows) as Q;
      const out = await this.active.run({ q, c }, () => fn(q));
      await c.exec('COMMIT');
      return out;
    } catch (e) {
      await c.exec('ROLLBACK').catch(() => {});
      throw e;
    } finally { c.release(); }
  }

  /** Owner connection: migrations only. */
  async migrate() {
    const c = await this.driver.acquire();
    try {
      await c.exec(`CREATE TABLE IF NOT EXISTS ct_migrations (id int PRIMARY KEY, applied_at bigint NOT NULL)`);
      const done = new Set((await c.query('SELECT id FROM ct_migrations')).rows.map((r) => Number(r.id)));
      for (const [i, sql] of MIGRATIONS.entries()) {
        if (done.has(i + 1)) continue;
        await c.exec('BEGIN');
        try {
          await c.exec(sql);
          await c.query('INSERT INTO ct_migrations VALUES ($1, $2)', [i + 1, Date.now()]);
          await c.exec('COMMIT');
        } catch (e) { await c.exec('ROLLBACK'); throw new Error(`migration ${i + 1} failed: ${(e as Error).message}`); }
      }
    } finally { c.release(); }
  }

  close() { return this.driver.close(); }
}

/** Tables that carry tenant_id and get the RLS policy. */
const BASE_TENANT_TABLES = [
  'tenants', 'tenant_keys', 'signing_keys', 'users', 'role_bindings', 'console_sessions', 'api_keys', 'enrolment_tokens', 'devices', 'certificates',
  'policies', 'policy_versions', 'bundles', 'device_bundle_state', 'commands', 'command_results', 'device_messages', 'approvals', 'events',
  'device_ingest', 'idempotency', 'audit_log', 'settings', 'kv', 'uninstall_tokens',
] as const;
/** WS-C second pass (migration B): SCIM groups, custom roles, break-glass account. */
const IDENTITY_TENANT_TABLES = ['scim_groups', 'scim_group_members', 'custom_roles', 'break_glass'] as const;
/** WS-H (decision WSH-24, migration D): endpoint sensor state, findings, rules, advisories, extension decisions and privileged mode. */
const SENSOR_TENANT_TABLES = ['sensor_state', 'sensor_items', 'sensor_rules', 'sensor_advisories', 'sensor_extension_status', 'sensor_privileged_mode'] as const;
/** WSC-30: consent records shipped by devices (item 77), append-only. */
const CONSENT_TENANT_TABLES = ['consents'] as const;
/** WSC-31, WSC-32: governance records (items 79, 81). */
const GOVERNANCE_TENANT_TABLES = ['escalations', 'backup_runs', 'legal_holds'] as const;
/** WSC-38: audit chains shipped by devices (item 28), append-only. */
const AUDIT_TENANT_TABLES = ['device_audit'] as const;
/** WSC-41: fleet incidents (item 57). */
const INCIDENT_TENANT_TABLES = ['incidents', 'incident_alerts', 'incident_log'] as const;
export const TENANT_TABLES = [...BASE_TENANT_TABLES, ...IDENTITY_TENANT_TABLES, ...SENSOR_TENANT_TABLES, ...CONSENT_TENANT_TABLES, ...GOVERNANCE_TENANT_TABLES, ...AUDIT_TENANT_TABLES, ...INCIDENT_TENANT_TABLES] as const;

const rls = (t: string) => `
ALTER TABLE ${t} ALTER COLUMN tenant_id SET DEFAULT current_setting('app.tenant_id', true);
ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${t} FORCE ROW LEVEL SECURITY;
CREATE POLICY ${t}_tenant ON ${t} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON ${t} TO ct_app;`;

/** Append-only: never edit an applied migration; add a new one. Every migration is reversible by DOWN_MIGRATIONS. */
export const MIGRATIONS: string[] = [
  // ---- 1: WS-C fleet server schema ----
  `
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ct_app') THEN CREATE ROLE ct_app NOLOGIN NOBYPASSRLS; END IF; END $$;
CREATE TABLE tenants (tenant_id text PRIMARY KEY, name text NOT NULL, region text NOT NULL, plan text NOT NULL DEFAULT 'self_hosted',
  parent_tenant_id text, quotas jsonb NOT NULL DEFAULT '{}', kms_key_id text, created_at bigint NOT NULL, deleted_at bigint);
CREATE TABLE tenant_keys (tenant_id text PRIMARY KEY, dek_sealed text NOT NULL, created_at bigint NOT NULL);
CREATE TABLE signing_keys (tenant_id text NOT NULL, key_id text NOT NULL, public_key text NOT NULL, private_sealed text NOT NULL,
  purposes jsonb NOT NULL, created_at bigint NOT NULL, not_after bigint, PRIMARY KEY (tenant_id, key_id));
CREATE TABLE users (tenant_id text NOT NULL, user_id text NOT NULL, email text NOT NULL, idp_issuer text, idp_subject text, name text,
  disabled boolean NOT NULL DEFAULT false, created_at bigint NOT NULL, updated_at bigint NOT NULL, created_by text NOT NULL,
  PRIMARY KEY (tenant_id, user_id), UNIQUE (tenant_id, email));
CREATE TABLE role_bindings (tenant_id text NOT NULL, binding_id text NOT NULL, subject text NOT NULL, role text NOT NULL, scope_type text NOT NULL,
  scope_id text, created_by text NOT NULL, created_at bigint NOT NULL, PRIMARY KEY (tenant_id, binding_id));
CREATE TABLE console_sessions (token_hash text PRIMARY KEY, tenant_id text NOT NULL, user_id text NOT NULL, groups jsonb NOT NULL DEFAULT '[]',
  created_at bigint NOT NULL, last_seen bigint NOT NULL, expires_at bigint NOT NULL, step_up_at bigint, revoked_at bigint);
CREATE TABLE api_keys (tenant_id text NOT NULL, key_id text NOT NULL, name text NOT NULL, prefix text NOT NULL UNIQUE, secret_hash text NOT NULL,
  scopes jsonb NOT NULL, created_by text NOT NULL, created_at bigint NOT NULL, expires_at bigint, last_used_at bigint, revoked_at bigint, PRIMARY KEY (tenant_id, key_id));
CREATE TABLE enrolment_tokens (tenant_id text NOT NULL, token_id text NOT NULL, token_hash text NOT NULL UNIQUE, tags jsonb NOT NULL, mode text NOT NULL,
  max_uses int NOT NULL, used int NOT NULL DEFAULT 0, expires_at bigint NOT NULL, note text, created_by text NOT NULL, created_at bigint NOT NULL, PRIMARY KEY (tenant_id, token_id));
CREATE TABLE devices (tenant_id text NOT NULL, device_id text NOT NULL, hostname text NOT NULL, os text NOT NULL, os_version text NOT NULL, arch text NOT NULL,
  mode text NOT NULL, owner_user_id text, tags jsonb NOT NULL DEFAULT '[]', groups jsonb NOT NULL DEFAULT '[]', status text NOT NULL DEFAULT 'active',
  isolation_state text NOT NULL DEFAULT 'none', engine_version text, sensor_version text, sensor_capabilities jsonb NOT NULL DEFAULT '[]',
  hardware_serial_sha256 text, bundle_sha256 text, health_score real, last_seen bigint, protection text NOT NULL DEFAULT 'protected', protection_reason text,
  created_at bigint NOT NULL, updated_at bigint NOT NULL, created_by text NOT NULL, PRIMARY KEY (tenant_id, device_id));
CREATE INDEX devices_seen ON devices (tenant_id, last_seen);
CREATE TABLE certificates (serial text PRIMARY KEY, tenant_id text NOT NULL, device_id text NOT NULL, fingerprint text NOT NULL UNIQUE,
  not_after bigint NOT NULL, revoked_at bigint, created_at bigint NOT NULL);
CREATE INDEX certificates_device ON certificates (tenant_id, device_id);
CREATE TABLE policies (tenant_id text NOT NULL, policy_id text NOT NULL, name text NOT NULL, current_version int NOT NULL, deleted boolean NOT NULL DEFAULT false,
  updated_at bigint NOT NULL, updated_by text NOT NULL, PRIMARY KEY (tenant_id, policy_id));
CREATE TABLE policy_versions (tenant_id text NOT NULL, policy_id text NOT NULL, version int NOT NULL, yaml text NOT NULL, sha256 text NOT NULL, mode text NOT NULL,
  signature text, change_comment text NOT NULL, author text NOT NULL, created_at bigint NOT NULL, PRIMARY KEY (tenant_id, policy_id, version));
CREATE TABLE bundles (tenant_id text NOT NULL, bundle_id text NOT NULL, sha256 text NOT NULL, sequence bigint NOT NULL, scope_type text NOT NULL, scope_id text NOT NULL,
  priority int NOT NULL, envelope jsonb NOT NULL, status text NOT NULL, rollout jsonb, created_by text NOT NULL, created_at bigint NOT NULL, updated_at bigint NOT NULL,
  PRIMARY KEY (tenant_id, bundle_id), UNIQUE (tenant_id, scope_type, scope_id, sequence));
CREATE TABLE device_bundle_state (tenant_id text NOT NULL, device_id text NOT NULL, bundle_sha256 text NOT NULL, sequence bigint NOT NULL, applied_at bigint,
  error text, reported_at bigint NOT NULL, PRIMARY KEY (tenant_id, device_id, bundle_sha256));
CREATE TABLE commands (tenant_id text NOT NULL, command_id text NOT NULL, type text NOT NULL, selector jsonb NOT NULL, reason text NOT NULL, params jsonb NOT NULL,
  issued_by text NOT NULL, second_approver text, approved_by text, needs_approval boolean NOT NULL, status text NOT NULL, created_at bigint NOT NULL,
  expires_at bigint NOT NULL, cancel_until bigint, device_ids jsonb NOT NULL, envelope jsonb, PRIMARY KEY (tenant_id, command_id));
CREATE TABLE command_results (tenant_id text NOT NULL, command_id text NOT NULL, device_id text NOT NULL, status text NOT NULL, detail text NOT NULL, at bigint NOT NULL,
  PRIMARY KEY (tenant_id, command_id, device_id));
CREATE TABLE device_messages (tenant_id text NOT NULL, device_id text NOT NULL, seq bigserial, kind text NOT NULL, ref_id text NOT NULL, envelope jsonb NOT NULL,
  created_at bigint NOT NULL, expires_at bigint NOT NULL, PRIMARY KEY (tenant_id, device_id, seq));
CREATE TABLE approvals (tenant_id text NOT NULL, approval_id text NOT NULL, device_id text NOT NULL, doc jsonb NOT NULL, severity text NOT NULL, status text NOT NULL,
  approver text, channel text, reason text, asked_info jsonb NOT NULL DEFAULT '[]', escalation_level int NOT NULL DEFAULT 0, created_at bigint NOT NULL,
  decided_at bigint, expires_at bigint NOT NULL, PRIMARY KEY (tenant_id, approval_id));
CREATE INDEX approvals_status ON approvals (tenant_id, status, created_at);
CREATE TABLE events (tenant_id text NOT NULL, event_id text NOT NULL, ts bigint NOT NULL, device_id text, user_id text, agent_type text NOT NULL,
  session_id text, event_type text NOT NULL, sev int NOT NULL, summary text NOT NULL, doc jsonb NOT NULL, PRIMARY KEY (tenant_id, event_id));
CREATE INDEX events_ts ON events (tenant_id, ts DESC, event_id DESC);
CREATE INDEX events_device_ts ON events (tenant_id, device_id, ts DESC);
CREATE TABLE device_ingest (tenant_id text NOT NULL, device_id text NOT NULL, last_seq bigint NOT NULL, gaps int NOT NULL DEFAULT 0, PRIMARY KEY (tenant_id, device_id));
CREATE TABLE idempotency (tenant_id text NOT NULL, principal text NOT NULL, key text NOT NULL, body_sha256 text NOT NULL, status int NOT NULL, response jsonb,
  created_at bigint NOT NULL, PRIMARY KEY (tenant_id, principal, key));
CREATE TABLE audit_log (tenant_id text NOT NULL, seq bigint NOT NULL, ts bigint NOT NULL, entry jsonb NOT NULL, hash text NOT NULL, PRIMARY KEY (tenant_id, seq));
CREATE TABLE settings (tenant_id text PRIMARY KEY, config jsonb NOT NULL, updated_at bigint NOT NULL);
CREATE TABLE kv (tenant_id text NOT NULL, key text NOT NULL, value text NOT NULL, PRIMARY KEY (tenant_id, key));
CREATE TABLE uninstall_tokens (tenant_id text NOT NULL, token_hash text NOT NULL, device_id text NOT NULL, issued_by text NOT NULL, reason text NOT NULL,
  created_at bigint NOT NULL, expires_at bigint NOT NULL, used_at bigint, PRIMARY KEY (tenant_id, token_hash));
-- pre-authentication state (OIDC/SAML), no tenant data: never readable by tenant, short-lived
CREATE TABLE auth_states (state text PRIMARY KEY, data jsonb NOT NULL, created_at bigint NOT NULL);
CREATE TABLE saml_replay (assertion_id text PRIMARY KEY, expires_at bigint NOT NULL);
GRANT SELECT, INSERT, DELETE ON auth_states, saml_replay TO ct_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ct_app;
${BASE_TENANT_TABLES.map(rls).join('\n')}
-- audit log is append-only for the application role
REVOKE UPDATE, DELETE ON audit_log FROM ct_app;

-- pre-auth lookups: exactly what authentication needs, nothing else
CREATE FUNCTION ct_auth_device(fp text) RETURNS TABLE (tenant_id text, device_id text, revoked boolean, not_after bigint, device_status text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $f$ SELECT c.tenant_id, c.device_id, c.revoked_at IS NOT NULL, c.not_after, d.status FROM certificates c JOIN devices d USING (tenant_id, device_id) WHERE c.fingerprint = fp $f$;
CREATE FUNCTION ct_auth_session(h text) RETURNS TABLE (tenant_id text, user_id text, groups jsonb, created_at bigint, last_seen bigint, expires_at bigint, step_up_at bigint, revoked_at bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $f$ SELECT tenant_id, user_id, groups, created_at, last_seen, expires_at, step_up_at, revoked_at FROM console_sessions WHERE token_hash = h $f$;
CREATE FUNCTION ct_auth_api_key(p text) RETURNS TABLE (tenant_id text, key_id text, secret_hash text, scopes jsonb, expires_at bigint, revoked_at bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $f$ SELECT tenant_id, key_id, secret_hash, scopes, expires_at, revoked_at FROM api_keys WHERE prefix = p $f$;
CREATE FUNCTION ct_enrolment_tenant(h text) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $f$ SELECT tenant_id FROM enrolment_tokens WHERE token_hash = h $f$;
CREATE FUNCTION ct_user_tenants(iss text, sub text, mail text) RETURNS TABLE (tenant_id text, user_id text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $f$ SELECT u.tenant_id, u.user_id FROM users u JOIN tenants t USING (tenant_id) WHERE t.deleted_at IS NULL AND NOT u.disabled
      AND ((u.idp_issuer = iss AND u.idp_subject = sub) OR (u.idp_subject IS NULL AND lower(u.email) = lower(mail))) $f$;
CREATE FUNCTION ct_tenant_exists(t text) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $f$ SELECT EXISTS (SELECT 1 FROM tenants WHERE tenant_id = t AND deleted_at IS NULL) $f$;
-- tenant creation and MSP child listing cross the tenant boundary on purpose; callers check the owner role and audit in both tenants
CREATE FUNCTION ct_create_tenant(t text, n text, r text, parent text, q jsonb, at bigint) RETURNS void
  LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public AS
  $f$ INSERT INTO tenants (tenant_id, name, region, parent_tenant_id, quotas, created_at) VALUES (t, n, r, parent, q, at) $f$;
CREATE FUNCTION ct_child_tenants() RETURNS SETOF tenants
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $f$ SELECT * FROM tenants WHERE deleted_at IS NULL AND (tenant_id = current_setting('app.tenant_id', true) OR parent_tenant_id = current_setting('app.tenant_id', true)) $f$;
REVOKE ALL ON FUNCTION ct_auth_device, ct_auth_session, ct_auth_api_key, ct_enrolment_tenant, ct_user_tenants, ct_tenant_exists, ct_create_tenant, ct_child_tenants FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ct_auth_device, ct_auth_session, ct_auth_api_key, ct_enrolment_tenant, ct_user_tenants, ct_tenant_exists, ct_create_tenant, ct_child_tenants TO ct_app;
`,
  // ---- 2: WS-C background workers need the list of live tenants (rollouts, command and approval expiry, retention) ----
  `
CREATE FUNCTION ct_active_tenants() RETURNS SETOF text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $f$ SELECT tenant_id FROM tenants WHERE deleted_at IS NULL $f$;
REVOKE ALL ON FUNCTION ct_active_tenants FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ct_active_tenants TO ct_app;
`,
  // ==== WS-C second pass, migration A (item 17): device clock skew. Integrator: renumber if other workstreams add migrations. ====
  `
ALTER TABLE devices ADD COLUMN clock_skew_ms bigint, ADD COLUMN clock_skew_at bigint;
`,
  // ==== WS-C second pass, migration B (item 19): SCIM users and groups, custom roles, break-glass account. ====
  `
ALTER TABLE users ADD COLUMN external_id text, ADD COLUMN scim_managed boolean NOT NULL DEFAULT false;
CREATE TABLE scim_groups (tenant_id text NOT NULL, group_id text NOT NULL, display_name text NOT NULL, external_id text, created_at bigint NOT NULL, updated_at bigint NOT NULL,
  PRIMARY KEY (tenant_id, group_id), UNIQUE (tenant_id, display_name));
CREATE TABLE scim_group_members (tenant_id text NOT NULL, group_id text NOT NULL, user_id text NOT NULL, PRIMARY KEY (tenant_id, group_id, user_id));
CREATE TABLE custom_roles (tenant_id text NOT NULL, role_id text NOT NULL, name text NOT NULL, effect text NOT NULL DEFAULT 'allow', permissions jsonb NOT NULL,
  created_by text NOT NULL, created_at bigint NOT NULL, updated_at bigint NOT NULL, deleted_at bigint, PRIMARY KEY (tenant_id, role_id), UNIQUE (tenant_id, name));
CREATE TABLE break_glass (tenant_id text PRIMARY KEY, secret_hash text NOT NULL, credentials jsonb NOT NULL DEFAULT '[]', failures int NOT NULL DEFAULT 0, locked_until bigint,
  created_by text NOT NULL, created_at bigint NOT NULL, last_used_at bigint);
${IDENTITY_TENANT_TABLES.map(rls).join('\n')}
`,
  // ==== WS-C third pass, migration C (items 18, 32): signing keys held outside the server (KMS, HSM, command). ====
  `
ALTER TABLE signing_keys ALTER COLUMN private_sealed DROP NOT NULL, ADD COLUMN provider text NOT NULL DEFAULT 'local', ADD COLUMN key_ref text;
`,
  // ==== WS-H (items 62 to 75, WSH-24), migration D: endpoint sensor tables. Integrator: renumber if other workstreams add migrations. ====
  `
-- per device: the latest inventory, health and sensor status the device reported (item 63, 75)
CREATE TABLE sensor_state (tenant_id text NOT NULL, device_id text NOT NULL, inventory jsonb, health jsonb, sensor jsonb, reported_at bigint NOT NULL, PRIMARY KEY (tenant_id, device_id));
-- findings per device and kind (check, dlp, incident, quarantine, vuln, extension, mail): one row per key, newest wins
CREATE TABLE sensor_items (tenant_id text NOT NULL, device_id text NOT NULL, kind text NOT NULL, key text NOT NULL, ts bigint NOT NULL, data jsonb NOT NULL, PRIMARY KEY (tenant_id, device_id, kind, key));
CREATE INDEX sensor_items_kind_ts ON sensor_items (tenant_id, kind, ts DESC);
CREATE TABLE sensor_rules (tenant_id text NOT NULL, rule_id text NOT NULL, kind text NOT NULL, body jsonb NOT NULL, created_by text NOT NULL, created_at bigint NOT NULL, updated_at bigint NOT NULL, deleted_at bigint, PRIMARY KEY (tenant_id, rule_id));
CREATE TABLE sensor_advisories (tenant_id text NOT NULL, cve_id text NOT NULL, name text NOT NULL, data jsonb NOT NULL, PRIMARY KEY (tenant_id, cve_id, name));
CREATE TABLE sensor_extension_status (tenant_id text NOT NULL, extension_id text NOT NULL, status text NOT NULL, reason text NOT NULL, set_by text NOT NULL, set_at bigint NOT NULL, PRIMARY KEY (tenant_id, extension_id));
CREATE TABLE sensor_privileged_mode (tenant_id text NOT NULL, group_id text NOT NULL, enabled boolean NOT NULL, capabilities jsonb NOT NULL, notice_version text NOT NULL, updated_by text NOT NULL, updated_at bigint NOT NULL, PRIMARY KEY (tenant_id, group_id));
${SENSOR_TENANT_TABLES.map(rls).join('\n')}
`,
  // ==== WSC-30, migration E (item 77): consent records from devices, append-only like the audit chain. ====
  `
CREATE TABLE consents (tenant_id text NOT NULL, consent_id text NOT NULL, status text NOT NULL, device_id text NOT NULL, user_id text NOT NULL, notice_version text NOT NULL,
  record jsonb NOT NULL, audit_seq bigint NOT NULL, received_at bigint NOT NULL, PRIMARY KEY (tenant_id, consent_id, status));
CREATE INDEX consents_user ON consents (tenant_id, user_id, received_at DESC);
${CONSENT_TENANT_TABLES.map(rls).join('\n')}
REVOKE UPDATE, DELETE ON consents FROM ct_app;
`,
  // ==== WSC-31, WSC-32, migration F (items 77, 79, 81): pinned device governance key, escalations, backup runs, legal holds. ====
  `
ALTER TABLE devices ADD COLUMN governance_key_pem text, ADD COLUMN governance_key_fp text, ADD COLUMN governance_key_at bigint;
CREATE TABLE escalations (tenant_id text NOT NULL, escalation_id text NOT NULL, trigger text NOT NULL, user_id text, device_id text, notified jsonb NOT NULL, status text NOT NULL,
  acknowledged_by text, resolution text, note text, exception_expires_at bigint, created_at bigint NOT NULL, resolved_at bigint, sla_due_at bigint NOT NULL, caused_by text NOT NULL,
  flags jsonb NOT NULL DEFAULT '[]', group_count int NOT NULL DEFAULT 1, sla_escalated boolean NOT NULL DEFAULT false, PRIMARY KEY (tenant_id, escalation_id));
CREATE INDEX escalations_status ON escalations (tenant_id, status, created_at DESC);
CREATE TABLE backup_runs (tenant_id text NOT NULL, backup_id text NOT NULL, device_id text NOT NULL, type text NOT NULL, started_at bigint NOT NULL, finished_at bigint, size bigint NOT NULL,
  location text NOT NULL, status text NOT NULL, verified boolean NOT NULL DEFAULT false, received_at bigint NOT NULL, PRIMARY KEY (tenant_id, backup_id));
CREATE TABLE legal_holds (tenant_id text NOT NULL, hold_id text NOT NULL, scope jsonb NOT NULL, reason text NOT NULL, created_by text NOT NULL, created_at bigint NOT NULL,
  released_at bigint, released_by text, release_reason text, PRIMARY KEY (tenant_id, hold_id));
${GOVERNANCE_TENANT_TABLES.map(rls).join('\n')}
-- holds and runs are never deleted by the application role (separation of duties, item 81)
REVOKE DELETE ON escalations, backup_runs, legal_holds FROM ct_app;
`,
  // ==== WSC-33, migration G (item 81): earlier governance keys of a device (records signed before a rotation still verify), device-created legal holds. ====
  `
ALTER TABLE devices ADD COLUMN governance_key_history jsonb NOT NULL DEFAULT '[]';
ALTER TABLE legal_holds ADD COLUMN source_device text;
`,
  // ==== item 3 (migration 10): delegation and the paused clock of an approval (escalation counts un-paused time only) ====
  `
ALTER TABLE approvals ADD COLUMN delegated_to jsonb NOT NULL DEFAULT '[]', ADD COLUMN paused_ms bigint NOT NULL DEFAULT 0;
`,
  // ==== WSC-38, migration 11 (item 28): the server copy of each device's own audit chain, append-only like audit_log. ====
  `
CREATE TABLE device_audit (tenant_id text NOT NULL, device_id text NOT NULL, seq bigint NOT NULL, ts bigint NOT NULL, entry jsonb NOT NULL, hash text NOT NULL, received_at bigint NOT NULL, PRIMARY KEY (tenant_id, device_id, seq));
${AUDIT_TENANT_TABLES.map(rls).join('\n')}
REVOKE UPDATE, DELETE ON device_audit FROM ct_app;
`,
  // ==== WSC-41, migration 12 (item 57): incidents, their alerts (one row per event, so merge and split move rows) and their log of notes, actions and status changes. ====
  `
CREATE TABLE incidents (tenant_id text NOT NULL, incident_id text NOT NULL, group_key text NOT NULL, title text NOT NULL, severity text NOT NULL, status text NOT NULL, owner text, ticket_url text,
  first_ts bigint NOT NULL, last_ts bigint NOT NULL, alert_count int NOT NULL DEFAULT 0, acked_at bigint, resolution text, merged_into text, indicators jsonb NOT NULL DEFAULT '[]', PRIMARY KEY (tenant_id, incident_id));
CREATE INDEX incidents_recent ON incidents (tenant_id, last_ts DESC, incident_id DESC);
CREATE TABLE incident_alerts (tenant_id text NOT NULL, event_id text NOT NULL, incident_id text NOT NULL, device_id text, ts bigint NOT NULL, severity text NOT NULL, title text NOT NULL, doc jsonb NOT NULL, PRIMARY KEY (tenant_id, event_id));
CREATE INDEX incident_alerts_incident ON incident_alerts (tenant_id, incident_id, ts);
CREATE TABLE incident_log (tenant_id text NOT NULL, n bigint GENERATED ALWAYS AS IDENTITY, entry_id text NOT NULL, incident_id text NOT NULL, kind text NOT NULL, at bigint NOT NULL, by_user text NOT NULL, text text NOT NULL, data jsonb NOT NULL DEFAULT '{}', PRIMARY KEY (tenant_id, entry_id));
CREATE INDEX incident_log_incident ON incident_log (tenant_id, incident_id, at);
${INCIDENT_TENANT_TABLES.map(rls).join('\n')}
`,
];

/** Reverse of each migration (item 21: versioned and reversible). Index i undoes MIGRATIONS[i]. */
export const DOWN_MIGRATIONS: string[] = [
  `DROP FUNCTION IF EXISTS ct_auth_device, ct_auth_session, ct_auth_api_key, ct_enrolment_tenant, ct_user_tenants, ct_tenant_exists, ct_create_tenant, ct_child_tenants;
DROP TABLE IF EXISTS ${['auth_states', 'saml_replay', ...BASE_TENANT_TABLES].join(', ')};
DELETE FROM ct_migrations WHERE id = 1;`,
  `DROP FUNCTION IF EXISTS ct_active_tenants;
DELETE FROM ct_migrations WHERE id = 2;`,
  `ALTER TABLE devices DROP COLUMN IF EXISTS clock_skew_ms, DROP COLUMN IF EXISTS clock_skew_at;
DELETE FROM ct_migrations WHERE id = 3;`,
  `DROP TABLE IF EXISTS ${IDENTITY_TENANT_TABLES.join(', ')};
ALTER TABLE users DROP COLUMN IF EXISTS external_id, DROP COLUMN IF EXISTS scim_managed;
DELETE FROM ct_migrations WHERE id = 4;`,
  `UPDATE signing_keys SET private_sealed = '' WHERE private_sealed IS NULL;
ALTER TABLE signing_keys ALTER COLUMN private_sealed SET NOT NULL, DROP COLUMN IF EXISTS provider, DROP COLUMN IF EXISTS key_ref;
DELETE FROM ct_migrations WHERE id = 5;`,
  `DROP TABLE IF EXISTS ${SENSOR_TENANT_TABLES.join(', ')};
DELETE FROM ct_migrations WHERE id = 6;`,
  `DROP TABLE IF EXISTS ${CONSENT_TENANT_TABLES.join(', ')};
DELETE FROM ct_migrations WHERE id = 7;`,
  `DROP TABLE IF EXISTS ${GOVERNANCE_TENANT_TABLES.join(', ')};
ALTER TABLE devices DROP COLUMN IF EXISTS governance_key_pem, DROP COLUMN IF EXISTS governance_key_fp, DROP COLUMN IF EXISTS governance_key_at;
DELETE FROM ct_migrations WHERE id = 8;`,
  `ALTER TABLE legal_holds DROP COLUMN IF EXISTS source_device;
ALTER TABLE devices DROP COLUMN IF EXISTS governance_key_history;
DELETE FROM ct_migrations WHERE id = 9;`,
  `ALTER TABLE approvals DROP COLUMN IF EXISTS delegated_to, DROP COLUMN IF EXISTS paused_ms;
DELETE FROM ct_migrations WHERE id = 10;`,
  `DROP TABLE IF EXISTS ${AUDIT_TENANT_TABLES.join(', ')};
DELETE FROM ct_migrations WHERE id = 11;`,
  `DROP TABLE IF EXISTS ${INCIDENT_TENANT_TABLES.join(', ')};
DELETE FROM ct_migrations WHERE id = 12;`,
];
