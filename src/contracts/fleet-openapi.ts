// OpenAPI 3.1 document of the fleet server API, generated from FLEET_ROUTES and their zod schemas, so the document,
// the server's validation and the endpoint client cannot drift. `npm run contracts:gen` writes docs/fleet-openapi.json;
// tests/contracts/fleet.test.ts fails when the file is stale.
import { z } from 'zod';
import { eventSchema } from '../core/schema.ts';
import { signedEnvelopeSchema } from './policy.ts';
import {
  FLEET_ROUTES, errorSchema, deviceSchema, approvalSchema, commandSchema, consentView, escalationSchema, auditEntryWire, selectorSchema,
  streamClientMessage, streamServerMessage, STREAM_TOPICS, ERROR_CODES, type FleetRoute, type Auth,
} from './fleet.ts';

const COMPONENTS: Record<string, z.ZodType> = {
  Error: errorSchema, Event: eventSchema, SignedEnvelope: signedEnvelopeSchema, Device: deviceSchema, Approval: approvalSchema, Command: commandSchema,
  Consent: consentView, Escalation: escalationSchema, AuditEntry: auditEntryWire, Selector: selectorSchema,
  StreamClientMessage: streamClientMessage, StreamServerMessage: streamServerMessage,
};
const registry = z.registry<{ id: string }>();
for (const [id, s] of Object.entries(COMPONENTS)) registry.add(s, { id });

type Json = Record<string, any>;
const schemas: Json = {};

/** zod -> JSON Schema 2020-12 (OpenAPI 3.1 dialect), registered schemas lifted into components. */
function js(s: z.ZodType, io: 'input' | 'output'): Json {
  const out = z.toJSONSchema(s, { metadata: registry, io, unrepresentable: 'any' }) as Json;
  const defs = (out.$defs ?? {}) as Json;
  delete out.$defs;
  delete out.$schema;
  const fix = (v: any): any => {
    if (Array.isArray(v)) return v.map(fix);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, k === '$ref' && typeof x === 'string' ? x.replace('#/$defs/', '#/components/schemas/') : fix(x)]));
    return v;
  };
  for (const [k, d] of Object.entries(defs)) schemas[k] ??= fix(d);
  return fix(out);
}
// Wrapping each component in an object makes zod emit it as a $def, which js() lifts into components.schemas.
for (const s of Object.values(COMPONENTS)) js(z.strictObject({ x: s }), 'output');

const SECURITY: Record<Auth, Json[]> = {
  device: [{ deviceMtls: [] }], user: [{ oidc: ['openid'] }], api_key: [{ apiKey: [] }], none: [], signed_callback: [],
};
const json = (schema: Json) => ({ 'application/json': { schema } });
const form = (schema: Json) => ({ 'application/x-www-form-urlencoded': { schema } });
const errorRef = { $ref: '#/components/responses/Error' };

function operation(r: FleetRoute): Json {
  const params: Json[] = [];
  for (const m of r.path.matchAll(/\{(\w+)\}/g)) params.push({ name: m[1], in: 'path', required: true, schema: { type: 'string', minLength: 1, maxLength: 128 } });
  if (r.query) {
    for (const [name, s] of Object.entries(r.query.shape)) params.push({ name, in: 'query', required: !(s as z.ZodType).safeParse(undefined).success, schema: js(s as z.ZodType, 'input') });
  }
  if (r.idempotency) params.push({ $ref: r.idempotency === 'required' ? '#/components/parameters/IdempotencyKey' : '#/components/parameters/IdempotencyKeyOptional' });

  const ok = String(r.status ?? 200);
  const responses: Json = {};
  if (r.op === 'stream') responses['101'] = { description: 'Switching Protocols (WebSocket)' };
  else if (r.response === null) responses['204'] = { description: 'Done', headers: { 'X-Request-Id': { $ref: '#/components/headers/RequestId' } } };
  else if (r.response === 'redirect') responses['302'] = { description: 'Redirect', headers: { Location: { schema: { type: 'string' } } } };
  else if (r.response === 'ndjson') responses[ok] = { description: 'Signed JSONL (one entry per line, last line the signature)', headers: { 'X-Request-Id': { $ref: '#/components/headers/RequestId' } }, content: { 'application/x-ndjson': { schema: { type: 'string' } } } };
  else responses[ok] = { description: r.summary, headers: { 'X-Request-Id': { $ref: '#/components/headers/RequestId' } }, content: json(js(r.response, 'output')) };
  const authed = !r.auth.every((a) => a === 'none' || a === 'signed_callback');
  if (authed) { responses['401'] = errorRef; responses['403'] = errorRef; }
  if (r.path.includes('{')) responses['404'] = errorRef;
  if (r.body) { responses['413'] = errorRef; responses['422'] = errorRef; }
  if (r.idempotency) responses['409'] = errorRef;
  responses['429'] = errorRef;
  responses.default = errorRef;

  const op: Json = {
    operationId: r.op, summary: r.summary, tags: [r.tag], parameters: params, responses,
    security: r.auth.flatMap((a) => SECURITY[a]),
    'x-auth': r.auth, 'x-roles': r.roles, 'x-items': r.items,
  };
  if (r.description) op.description = r.description;
  if (r.step_up) op['x-step-up'] = true;
  if (r.body) op.requestBody = { required: true, content: (r.form ? form : json)(js(r.body, 'input')) };
  if (r.op === 'stream') op['x-websocket'] = { topics: STREAM_TOPICS, client: { $ref: '#/components/schemas/StreamClientMessage' }, server: { $ref: '#/components/schemas/StreamServerMessage' } };
  return op;
}

const paths: Json = {};
for (const r of FLEET_ROUTES) (paths[r.path] ??= {})[r.method] = operation(r);

export const FLEET_OPENAPI = {
  openapi: '3.1.0',
  jsonSchemaDialect: 'https://json-schema.org/draft/2020-12/schema',
  info: {
    title: 'Cortextrace Fleet Server API',
    version: '2.0.0',
    description: [
      'Self-hosted fleet server (items 17 to 22, 76 to 81). HTTPS only, TLS 1.3 only, no plaintext listener.',
      'Endpoints authenticate with mTLS device certificates (deviceMtls), people with OIDC access tokens (oidc), integrations with scoped API keys stored argon2id-hashed (apiKey).',
      'The tenant is taken from the authenticated principal, never from the request; ids of another tenant answer 404.',
      'Lists: ?cursor=&limit= (max 500) returning {items, next_cursor}. Writes take an Idempotency-Key header.',
      'Errors: {"error": {"code", "message", "request_id"}}. Real-time: WebSocket /v2/stream with topic subscriptions.',
      'The endpoint <-> server streaming channel is gRPC (proto/cortextrace/fleet/v1); device-channel routes are its HTTPS JSON fallback.',
    ].join(' '),
  },
  servers: [{ url: 'https://{host}', variables: { host: { default: 'fleet.example.com' } } }],
  tags: [...new Set(FLEET_ROUTES.map((r) => r.tag))].map((name) => ({ name })),
  paths,
  components: {
    schemas: Object.fromEntries(Object.entries(schemas).sort(([a], [b]) => a.localeCompare(b))),
    securitySchemes: {
      deviceMtls: { type: 'mutualTLS', description: 'Device certificate issued at /v2/enrol (30 days, renewed at 20). Checked against the revocation list on every connection.' },
      oidc: { type: 'openIdConnect', openIdConnectUrl: 'https://{host}/.well-known/openid-configuration', description: 'Per-tenant IdP (OIDC with PKCE, or SAML bridged to OIDC). Destructive routes (x-step-up) need a recent re-authentication.' },
      apiKey: { type: 'http', scheme: 'bearer', description: 'Scoped API key `ctk_...`, shown once and stored argon2id-hashed. Bound to one tenant and a scope list.' },
    },
    parameters: {
      IdempotencyKey: { name: 'Idempotency-Key', in: 'header', required: true, schema: { type: 'string', pattern: '^[A-Za-z0-9_-]{16,128}$' }, description: 'Same key and body within 24 h returns the first response; same key, different body: 409 idempotency_conflict.' },
      IdempotencyKeyOptional: { name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string', pattern: '^[A-Za-z0-9_-]{16,128}$' }, description: 'Optional for read-like POSTs and third-party callers.' },
    },
    headers: { RequestId: { schema: { type: 'string' }, description: 'Also in every error body as error.request_id.' } },
    responses: { Error: { description: `Error; code is one of ${ERROR_CODES.join(', ')}`, content: json({ $ref: '#/components/schemas/Error' }) } },
  },
};
