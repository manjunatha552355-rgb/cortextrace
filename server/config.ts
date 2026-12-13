// Fleet server config.yaml (item 17 Config). Secrets are never inline: the key-encryption key and the OIDC client
// secret come from environment variables or files named here.
import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { parse } from 'yaml';
import { ROLES } from '../src/contracts/fleet.ts';

const https = z.string().url().refine((u) => u.startsWith('https://'), 'must be https');
export const serverConfigSchema = z.strictObject({
  listen: z.strictObject({ host: z.string().default('0.0.0.0'), port: z.number().int().min(0).max(65535).default(8443) }).prefault({}),
  /** how endpoints and browsers reach this server */
  public_url: https.default('https://localhost:8443'),
  /** names in the server certificate when it is issued by the internal CA */
  hostnames: z.array(z.string().min(1)).min(1).default(['localhost', '127.0.0.1']),
  /** optional externally issued TLS certificate; otherwise the internal CA issues one */
  tls: z.strictObject({ cert_file: z.string().nullable().default(null), key_file: z.string().nullable().default(null) }).prefault({}),
  data_dir: z.string().default('./data'),
  /** env var holding the base64 32-byte key-encryption key (CA keys, tenant data keys); a KMS/HSM provider replaces it in production */
  kek_env: z.string().default('CORTEXTRACE_SERVER_KEK'),
  storage: z.strictObject({
    postgres_url: z.string().nullable().default(null),
    /** dev/test only: PGlite data directory when no postgres_url is set */
    pglite_dir: z.string().nullable().default(null),
    /** where events live (item 21): postgres (default, small installs) or ClickHouse for large ones; plain http only on loopback */
    events: z.enum(['postgres', 'clickhouse']).default('postgres'),
    clickhouse_url: z.string().url().refine((u) => u.startsWith('https://') || /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/.test(u), 'must be https (http only for localhost)').nullable().default(null),
    clickhouse_database: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,62}$/).default('default'),
    clickhouse_user_env: z.string().default('CORTEXTRACE_CLICKHOUSE_USER'),
    clickhouse_password_env: z.string().default('CORTEXTRACE_CLICKHOUSE_PASSWORD'),
    object_store: z.strictObject({ type: z.literal('file'), path: z.string().default('./data/blobs') }).prefault({ type: 'file' }),
  }).refine((s) => s.events !== 'clickhouse' || s.clickhouse_url, { message: 'storage.events: clickhouse needs storage.clickhouse_url', path: ['clickhouse_url'] }).prefault({}),
  tenancy: z.strictObject({ mode: z.enum(['single', 'multi']).default('single') }).prefault({}),
  bootstrap: z.strictObject({ tenant_name: z.string().default('Default'), owner_email: z.email().nullable().default(null), region: z.string().default('local') }).prefault({}),
  oidc: z.strictObject({
    issuer: https, client_id: z.string().min(1), client_secret_env: z.string().nullable().default(null),
    scopes: z.array(z.string()).default(['openid', 'email', 'profile']), groups_claim: z.string().default('groups'),
    /** IdP group name -> built-in role (spec item 19 group mapping) */
    group_roles: z.record(z.string(), z.enum(ROLES)).default({}),
  }).nullable().default(null),
  saml: z.strictObject({
    idp_entity_id: z.string().min(1), idp_sso_url: https, idp_cert_pem: z.string().min(1), sp_entity_id: z.string().min(1),
    groups_attribute: z.string().default('groups'), group_roles: z.record(z.string(), z.enum(ROLES)).default({}),
  }).nullable().default(null),
  /** items 18, 32: where bundle/command signing keys live. `local` = sealed software key (default). Changing it only affects keys made afterwards: rotate to switch a tenant. */
  signing: z.strictObject({
    provider: z.enum(['local', 'command', 'aws_kms']).default('local'),
    /** provider: command. argv = [...args, "public-key" | "sign"]; message on stdin, base64 on stdout (see server/signer.ts) */
    command: z.strictObject({ path: z.string().min(1), args: z.array(z.string()).default([]), env: z.array(z.string()).default([]), timeout_s: z.number().int().min(1).max(120).default(10) }).nullable().default(null),
    /** provider: aws_kms. `key_id` may contain {tenant_id} (for example alias/cortextrace-{tenant_id}); credentials from the named env vars */
    aws_kms: z.strictObject({
      region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-\d$/), key_id: z.string().min(1).max(2048),
      endpoint: z.string().url().nullable().default(null),
      access_key_id_env: z.string().default('AWS_ACCESS_KEY_ID'), secret_access_key_env: z.string().default('AWS_SECRET_ACCESS_KEY'), session_token_env: z.string().default('AWS_SESSION_TOKEN'),
    }).nullable().default(null),
  }).refine((s) => s.provider !== 'command' || s.command, { message: 'signing.provider: command needs signing.command', path: ['command'] })
    .refine((s) => s.provider !== 'aws_kms' || s.aws_kms, { message: 'signing.provider: aws_kms needs signing.aws_kms', path: ['aws_kms'] }).prefault({}),
  /** item 19: off by default; needs a registered hardware key (WebAuthn) and the recovery secret; every use is CRITICAL */
  break_glass: z.strictObject({
    enabled: z.boolean().default(false), session_minutes: z.number().int().min(5).max(120).default(30),
    max_failures: z.number().int().min(1).max(20).default(5), lockout_minutes: z.number().int().min(1).max(1440).default(15),
    /** WebAuthn relying party id (the console's host name) and origin */
    rp_id: z.string().min(1).default('localhost'), origin: z.string().min(1).default('https://localhost:8443'),
  }).prefault({}),
  /** item 72: feeds the server pulls itself; off by default so nothing leaves an air-gapped install */
  vulnerability_feeds: z.strictObject({
    kev: z.strictObject({ enabled: z.boolean().default(false), url: z.url({ protocol: /^https$/ }).default('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json') }).prefault({}),
    /** NVD 2.0 by CPE mapped from the device inventory; an API key (read from this environment variable) raises the rate limit from 5 to 50 requests per 30 s */
    nvd: z.strictObject({ enabled: z.boolean().default(false), url: z.url({ protocol: /^https$/ }).default('https://services.nvd.nist.gov'), api_key_env: z.string().regex(/^[A-Z][A-Z0-9_]*$/).nullable().default(null) }).prefault({}),
    /** OSV by ecosystem and package for the packages devices report (PyPI, npm) */
    osv: z.strictObject({ enabled: z.boolean().default(false), url: z.url({ protocol: /^https$/ }).default('https://api.osv.dev') }).prefault({}),
    epss: z.strictObject({ enabled: z.boolean().default(false), url: z.url({ protocol: /^https$/ }).default('https://api.first.org/data/v1/epss') }).prefault({}),
  }).prefault({}),
  /** item 22: CI jobs and Kubernetes workloads exchange their provider's OIDC token (audience: the origin of public_url) for a 15-minute ingest credential. Nothing listed = every exchange is refused. */
  ci: z.strictObject({
    /** enrolled repositories (`match` is a glob such as acme/*; Kubernetes: namespace/service-account); `tenant_id` may be left out when the server has one tenant */
    repos: z.array(z.strictObject({ provider: z.enum(['github', 'gitlab', 'kubernetes']), match: z.string().min(1).max(300), tenant_id: z.string().min(1).nullable().default(null) })).max(1000).default([]),
    gitlab_issuers: z.array(https).default([]), kubernetes_issuers: z.array(https).default([]),
  }).prefault({}),
  /** the web console (console/), served as static files under /console/ from the build output */
  console: z.strictObject({ enabled: z.boolean().default(true), dir: z.string().default('dist/console') }).prefault({}),
  session: z.strictObject({
    lifetime_s: z.number().int().min(300).max(86_400).default(8 * 3600), idle_s: z.number().int().min(60).max(86_400).default(1800),
    step_up_s: z.number().int().min(30).max(3600).default(300),
  }).prefault({}),
  /** item 57: alerts of one session or person less than `window_min` apart are one incident; minutes to acknowledge, per severity */
  incidents: z.strictObject({ window_min: z.number().int().min(1).max(1440).default(30),
    sla_minutes: z.strictObject({ CRITICAL: z.number().int().min(1).default(15), HIGH: z.number().int().min(1).default(60), MEDIUM: z.number().int().min(1).default(240) }).prefault({}) }).prefault({}),
  retention: z.strictObject({ events_days: z.number().int().min(1).max(3650).default(90), idempotency_hours: z.number().int().min(1).max(168).default(24),
    /** item 21: export expired events to the object store (sealed with the tenant key), verify, then delete */
    archive_events: z.boolean().default(true), archive_days: z.number().int().min(1).max(3650).default(365) }).prefault({}),
  limits: z.strictObject({ enrol_per_minute: z.number().int().min(1).default(60), device_auth_cache_s: z.number().int().min(0).max(30).default(15), query_max_rows: z.number().int().min(1000).default(5_000_000), ingest_batches_per_minute: z.number().int().min(1).default(600),
    /** item 17: a device clock further off than this raises an alert (spec: certificate checks allow 5 minutes) */
    clock_skew_ms: z.number().int().min(1000).default(300_000),
    /** item 17: one certificate seen from two hosts alternately within this window quarantines the device */
    duplicate_cert_window_s: z.number().int().min(10).default(300) }).prefault({}),
});
export type ServerConfig = z.infer<typeof serverConfigSchema>;

export const loadServerConfig = (file: string | null): ServerConfig =>
  serverConfigSchema.parse(file ? parse(readFileSync(file, 'utf8'), { maxAliasCount: 50 }) ?? {} : {});
