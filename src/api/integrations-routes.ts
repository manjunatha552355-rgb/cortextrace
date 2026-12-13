// WS-E routes: read routes for items 23 to 27 and 47 to 51 (token + read router), and control routes for the few actions the
// local engine serves over the user-only socket (the desktop uses IPC). No credential values are ever returned: connector
// configs hold references only. Mutations beyond these (create, edit, delete connectors) go through Electron IPC.
import { userInfo } from 'node:os';
import { z } from 'zod';
import type { Engine } from '../core/engine.ts';
import { deployPackages } from '../integrations/mdm.ts';
import { listWorkloads } from '../integrations/ci.ts';
import { entraToken } from '../integrations/net.ts';
import { HttpError } from '../core/engine.ts';

type Router = 'read' | 'control';
export interface IntegrationRoute {
  method: 'GET' | 'POST'; pattern: RegExp; router: Router; maxBody?: number; doc: { path: string; summary: string; params?: string[]; query?: string[] };
  handler: (c: { engine: Engine; params: string[]; query: URLSearchParams; body: unknown }) => unknown | Promise<unknown>;
}
const num = (q: URLSearchParams, k: string) => { const v = q.get(k); if (v == null || v === '') return undefined; const n = Number(v); if (!Number.isSafeInteger(n) || n < 0) throw new HttpError(400, `${k} must be a non-negative integer`); return n; }; // same rule as intParam in server.ts: a fraction or negative in LIMIT is a 500 or "no limit"
const dec = (s: string) => decodeURIComponent(s);
const cli = (reason: string | null) => { let user = 'local-user'; try { user = userInfo().username; } catch { /* default */ } return { actor: { type: 'user' as const, id: user, role: 'admin', via: 'cli' }, reason }; };
const safeRow = <T extends { config?: unknown }>(r: T) => r; // configs carry credential references only (contract 6), so rows are safe to return
const r = (method: 'GET' | 'POST', re: string, router: Router, doc: IntegrationRoute['doc'], handler: IntegrationRoute['handler'], maxBody?: number): IntegrationRoute =>
  ({ method, pattern: new RegExp(`^/api/v2${re}$`), router, doc, handler, maxBody });

export const INTEGRATION_ROUTES: IntegrationRoute[] = [
  // ---- item 24 ----
  r('GET', '/rules', 'read', { path: '/rules', summary: 'Rules: built-in, Sigma-imported and custom, with ATT&CK/ATLAS/OWASP tags and hits in 7 days' }, ({ engine }) => engine.connectors.rules.list()),
  r('GET', '/rules/([^/]{1,200})/sigma', 'read', { path: '/rules/{id}/sigma', summary: 'A rule exported as Sigma YAML', params: ['id'] }, ({ engine, params }) => {
    const y = engine.connectors.rules.sigmaFor(dec(params[0]!));
    if (y === null) throw new HttpError(404, 'rule not found');
    return { rule_id: dec(params[0]!), yaml: y };
  }),
  r('GET', '/rules/([^/]{1,200})', 'read', { path: '/rules/{id}', summary: 'Rule detail with logic, examples and history', params: ['id'] }, ({ engine, params }) => engine.connectors.rules.detail(dec(params[0]!)) ?? (() => { throw new HttpError(404, 'rule not found'); })()),
  r('GET', '/coverage/attack', 'read', { path: '/coverage/attack', summary: 'ATT&CK and ATLAS coverage matrix with active rules and recent hits' }, ({ engine }) => engine.connectors.rules.coverage()),
  r('POST', '/control/rules/import-sigma', 'control', { path: '/control/rules/import-sigma', summary: 'Import a Sigma rule (control socket only)' }, ({ engine, body }) => {
    const b = z.object({ yaml: z.string().min(1).max(64 * 1024), field_map: z.record(z.string().max(100), z.string().max(100)).default({}), reason: z.string().max(2000).optional() }).strict().safeParse(body ?? {});
    if (!b.success) throw new HttpError(422, 'body must be {"yaml": "...", "field_map"?: {...}, "reason"?: "..."}');
    return engine.connectors.importSigma(b.data.yaml, b.data.field_map, cli(b.data.reason ?? null));
  }, 80 * 1024),
  // ---- item 23 ----
  r('GET', '/export/destinations', 'read', { path: '/export/destinations', summary: 'SIEM export destinations with lag, sent counts and dead-letter size' }, ({ engine }) => engine.connectors.exports.list()),
  // ---- item 25 ----
  r('GET', '/identity-providers', 'read', { path: '/identity-providers', summary: 'Identity providers (configuration holds credential references only) with sync status' }, ({ engine }) => engine.connectors.identity.providers().map(safeRow)),
  r('GET', '/identity/users', 'read', { path: '/identity/users', summary: 'Directory users', query: ['search', 'risk'] }, ({ engine, query }) => engine.connectors.identity.users({ search: query.get('search') ?? undefined, risk: (query.get('risk') ?? undefined) as any })),
  r('GET', '/identity/users/([^/]{1,200})', 'read', { path: '/identity/users/{id}', summary: 'One person: identity risk, sign-ins, devices, sessions and incidents', params: ['id'] }, ({ engine, params }) => engine.connectors.identity.detail(dec(params[0]!)) ?? (() => { throw new HttpError(404, 'user not found'); })()),
  r('GET', '/accounts/sessions', 'read', { path: '/accounts/sessions', summary: 'Sessions with the person and the agent account domain (item 51)' }, ({ engine }) => engine.connectors.accounts.sessions()),
  // ---- item 26 ----
  r('GET', '/channels', 'read', { path: '/channels', summary: 'Notification channels (references only) with status' }, ({ engine }) => engine.connectors.notify.channels().map(safeRow)),
  r('GET', '/routing-rules', 'read', { path: '/routing-rules', summary: 'Routing rules' }, ({ engine }) => engine.connectors.notify.routes()),
  r('GET', '/deliveries', 'read', { path: '/deliveries', summary: 'Delivery log', query: ['limit'] }, ({ engine, query }) => engine.connectors.notify.deliveries(num(query, 'limit') ?? 200)),
  r('POST', '/control/channels/([^/]{1,64})/test', 'control', { path: '/control/channels/{id}/test', summary: 'Send a test alert through a channel (control socket only)', params: ['id'] }, ({ engine, params }) => engine.connectors.notify.sendTest(dec(params[0]!))),
  r('POST', '/control/integrations/([^/]{1,64})/callback', 'control', { path: '/control/integrations/{channel_id}/callback', summary: 'Verified provider callback (chat buttons, ticket webhooks), forwarded by the fleet server with the original headers and raw body', params: ['channel_id'] }, ({ engine, params, body }) => {
    const b = z.object({ headers: z.record(z.string(), z.string()), body_b64: z.string().max(1_400_000), received_at: z.number().int().optional() }).strict().safeParse(body ?? {});
    if (!b.success) throw new HttpError(422, 'body must be {"headers": {...}, "body_b64": "...", "received_at"?: ms}');
    return engine.connectors.notify.handleCallback(dec(params[0]!), { headers: Object.fromEntries(Object.entries(b.data.headers).map(([k, v]) => [k.toLowerCase(), v])), rawBody: Buffer.from(b.data.body_b64, 'base64'), receivedAt: b.data.received_at ?? Date.now() });
  }, 1_500_000),
  // ---- item 27 ----
  r('GET', '/posture', 'read', { path: '/posture', summary: 'Posture score (0-100) with factors and history', query: ['scope', 'from', 'to'] }, ({ engine, query }) => {
    const scope = (query.get('scope') ?? 'tenant').slice(0, 200);
    const now = Date.now();
    return { current: engine.connectors.posture.compute(scope), history: engine.connectors.posture.history(scope, num(query, 'from') ?? now - 30 * 86400_000, num(query, 'to') ?? now), groups: engine.connectors.posture.groups() };
  }),
  r('GET', '/posture/factors', 'read', { path: '/posture/factors', summary: 'Factor breakdown with the entities causing each penalty', query: ['scope'] }, ({ engine, query }) => engine.connectors.posture.compute((query.get('scope') ?? 'tenant').slice(0, 200)).factors),
  // ---- items 47, 48, 49, 50 ----
  r('GET', '/connectors/mail', 'read', { path: '/connectors/mail', summary: 'Mail connectors (read-only scopes; no bodies stored)' }, ({ engine }) => engine.connectors.store.list('mail').map(safeRow)),
  r('GET', '/connectors/mdm', 'read', { path: '/connectors/mdm', summary: 'MDM connectors and synced devices' }, ({ engine }) => ({ connectors: engine.connectors.store.list('mdm').map(safeRow), devices: engine.connectors.mdm.devices() })),
  r('GET', '/label-mappings', 'read', { path: '/label-mappings', summary: 'External label to classification mappings' }, ({ engine }) => engine.connectors.labels.mappings()),
  r('POST', '/control/connectors/purview/sync', 'control', { path: '/control/connectors/purview/sync', summary: 'Pull Purview label definitions through Graph (control socket only)' }, async ({ engine, body }) => {
    const b = z.object({ tenant_id: z.string().max(64), client_id: z.string().max(64), credential_ref: z.string().max(200), reason: z.string().max(2000).optional() }).strict().safeParse(body ?? {});
    if (!b.success) throw new HttpError(422, 'body must be {"tenant_id", "client_id", "credential_ref"}');
    const token = await entraToken(engine.connectors.deps.fetch, b.data.tenant_id, b.data.client_id, () => engine.connectors.deps.credentials(b.data.credential_ref), 'https://graph.microsoft.com/.default').get();
    return engine.connectors.labels.syncPurview(token, cli(b.data.reason ?? null));
  }),
  r('GET', '/deploy/packages', 'read', { path: '/deploy/packages', summary: 'Deployment scripts (Windows, macOS with profile, Linux, Ansible, Puppet) prefilled with the server URL; no token is embedded', query: ['server_url', 'mode', 'team_id', 'ca_sha256'] }, ({ query }) => {
    const url = query.get('server_url') ?? '';
    try { return deployPackages({ server_url: url, mode: query.get('mode') === 'personal' ? 'personal' : 'managed', team_id: query.get('team_id') ?? undefined, ca_sha256: query.get('ca_sha256') ?? undefined }); } catch (e) { throw new HttpError(400, (e as Error).message); }
  }),
  r('GET', '/inventory/ai', 'read', { path: '/inventory/ai', summary: 'AI app and plugin inventory', query: ['kind', 'approved'] }, ({ engine, query }) => engine.connectors.inventory.list({ kind: query.get('kind') ?? undefined, approved: query.get('approved') ?? undefined })),
  r('GET', '/inventory/shadow', 'read', { path: '/inventory/shadow', summary: 'Shadow AI report: unapproved AI apps by device' }, ({ engine }) => engine.connectors.inventory.shadow()),
  // ---- item 22 ----
  r('GET', '/workloads', 'read', { path: '/workloads', summary: 'CI jobs, containers and pods seen', query: ['kind'] }, ({ engine, query }) => listWorkloads(engine.store.db, query.get('kind') ?? undefined)),
];

/** OpenAPI path items for the routes above (keeps the document and the router in step). */
export function integrationOpenApiPaths(bearer: object[], ok: (d: string, s?: object) => object, q: (n: string, t: string, d: string) => object, path: (n: string) => object) {
  const out: Record<string, any> = {};
  for (const route of INTEGRATION_ROUTES) {
    (out[route.doc.path] ??= {})[route.method.toLowerCase()] = {
      summary: route.doc.summary, tags: [route.router === 'control' ? 'control' : 'read'], security: bearer,
      parameters: [...(route.doc.params ?? []).map(path), ...(route.doc.query ?? []).map((n) => q(n, 'string', ''))], responses: ok('OK'),
    };
  }
  return out;
}
