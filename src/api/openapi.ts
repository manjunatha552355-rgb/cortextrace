import { EVENT_TYPES, AGENT_EVENT_TYPES, SEVERITIES, DATA_CLASSES, DECISIONS } from '../core/schema.ts';

const bearer = [{ bearer: [] }];
const json = (schema: object) => ({ content: { 'application/json': { schema } } });
const err = { $ref: '#/components/schemas/Error' };
const ok = (description: string, schema: object = { type: 'object' }) => ({
  200: { description, ...json(schema) }, 401: { description: 'Missing or invalid token', ...json(err) }, 403: { description: 'Router disabled or not reachable over this interface', ...json(err) }, 429: { description: 'Rate limited', ...json(err) },
});
const q = (name: string, type: string, description: string) => ({ name, in: 'query', required: false, schema: { type }, description });
const path = (name: string) => ({ name, in: 'path', required: true, schema: { type: 'string' } });

const V2_PATHS: Record<string, any> = {
  '/health': { get: { summary: 'Liveness (no auth)', tags: ['meta'], responses: { 200: { description: 'ok' } } } },
  '/openapi.json': { get: { summary: 'This document (no auth)', tags: ['meta'], responses: { 200: { description: 'OpenAPI 3.1' } } } },
  '/hooks/{adapter}/{event}': {
    post: {
      summary: 'Receive a native agent hook payload', tags: ['ingest'], security: bearer, parameters: [path('adapter'), path('event')],
      requestBody: json({ type: 'object', maxProperties: 10_000 }), description: 'Body limit 1 MB.',
      responses: { 204: { description: 'Accepted, no decision' }, 200: { description: 'Accepted with runtime-specific policy decision body' }, 404: { description: 'Unknown adapter', ...json(err) } },
    },
  },
  '/events': {
    post: {
      summary: 'Ingest normalized events (SDK / custom agents). Accepts event_version 1 and 2.', tags: ['ingest'], security: bearer, description: 'Body limit 1 MB, at most 5000 events.',
      requestBody: json({ oneOf: [{ $ref: '#/components/schemas/IngestEvent' }, { type: 'array', maxItems: 5000, items: { $ref: '#/components/schemas/IngestEvent' } }] }), responses: ok('Accepted count'),
    },
    get: {
      summary: 'Query events', tags: ['read'], security: bearer,
      parameters: [q('from', 'integer', 'epoch ms'), q('to', 'integer', 'epoch ms'), q('agent_id', 'string', ''), q('session_id', 'string', ''), q('types', 'string', 'comma separated'), q('min_severity', 'string', ''), q('search', 'string', ''), q('limit', 'integer', 'max 5000'), q('offset', 'integer', ''), q('order', 'string', 'asc|desc')],
      responses: ok('Events', { type: 'array', items: { $ref: '#/components/schemas/Event' } }),
    },
  },
  '/agents': { get: { summary: 'Agent inventory', tags: ['read'], security: bearer, responses: ok('Agents', { type: 'array' }) } },
  '/sessions': { get: { summary: 'Sessions', tags: ['read'], security: bearer, parameters: [q('agent_id', 'string', ''), q('active_since', 'integer', 'epoch ms'), q('limit', 'integer', '')], responses: ok('Sessions', { type: 'array' }) } },
  '/sessions/{id}': { get: { summary: 'Session with risk explanation and detections', tags: ['read'], security: bearer, parameters: [path('id')], responses: ok('Session') } },
  '/detections': { get: { summary: 'Detections', tags: ['read'], security: bearer, parameters: [q('from', 'integer', ''), q('session_id', 'string', ''), q('agent_id', 'string', ''), q('limit', 'integer', '')], responses: ok('Detections', { type: 'array' }) } },
  '/alerts': { get: { summary: 'Alerts (deduplicated, grouped into incidents)', tags: ['read'], security: bearer, parameters: [q('status', 'string', 'open|acknowledged|suppressed'), q('from', 'integer', ''), q('limit', 'integer', '')], responses: ok('Alerts', { type: 'array' }) } },
  '/overview': { get: { summary: 'Dashboard aggregates', tags: ['read'], security: bearer, parameters: [q('from', 'integer', ''), q('to', 'integer', '')], responses: ok('Overview') } },
  '/system': { get: { summary: 'Self-observability: collectors, adapters, pipeline metrics', tags: ['read'], security: bearer, responses: ok('System health') } },
  '/control/alerts/{id}/acknowledge': {
    post: {
      summary: 'Acknowledge an alert (control router)', tags: ['control'], security: bearer, parameters: [path('id')],
      description: 'Served only on the user-only socket / named pipe of a headless engine, with the per-run token in control.token. Refused over TCP. Audited.',
      requestBody: json({ type: 'object', properties: { reason: { type: 'string', maxLength: 2000 } }, additionalProperties: false }), responses: ok('ok'),
    },
  },
  '/control/alerts/{id}/reopen': { post: { summary: 'Reopen an alert (control router)', tags: ['control'], security: bearer, parameters: [path('id')], responses: ok('ok') } },
  '/gate/decide': {
    post: {
      summary: 'Pre-execution gate decision for an action (item 1)', tags: ['ingest'], security: bearer,
      description: 'Body: ActionRequest {kind, target, arguments?, agent_type, session_id?, workspace?, tool_name?}. Long-polls up to gate.timeout_s when the action is held for a human. Identity and classification fields are engine-assigned. Held actions can only be answered in the desktop app.',
      requestBody: json({ type: 'object', required: ['kind', 'target', 'agent_type'] }), responses: ok('GateResult {decision: allow|deny|ask, would_decision, decided_by, rule_ids, policy_ids, reason, latency_ms}'),
    },
  },
  '/gate/decisions': { get: { summary: 'Gate decision history', tags: ['read'], security: bearer, parameters: [q('cursor', 'integer', 'epoch ms of the last item'), q('limit', 'integer', 'max 500'), q('session_id', 'string', ''), q('decision', 'string', 'allow|ask|deny')], responses: ok('{items, next_cursor}') } },
  '/policies': { get: { summary: 'Gate policies (read only; writes go through the desktop app or the headless control socket)', tags: ['read'], security: bearer, responses: ok('Policies', { type: 'array' }) } },
  '/egress/sessions': { post: { summary: 'Open an egress proxy session (used by cortextrace run)', tags: ['ingest'], security: bearer, requestBody: json({ type: 'object', required: ['agent_type'] }), responses: ok('{session_id, token, proxy}') } },
  '/egress/sessions/{id}/close': { post: { summary: 'Close your own proxy session (needs its token)', tags: ['ingest'], security: bearer, parameters: [path('id')], requestBody: json({ type: 'object', required: ['token'] }), responses: ok('ok') } },
  '/egress/learned': { get: { summary: 'Destinations recorded in learning mode', tags: ['read'], security: bearer, parameters: [q('agent', 'string', 'agent type')], responses: ok('Learned destinations', { type: 'array' }) } },
  '/control/sessions/{id}/kill': { post: { summary: 'Kill a session (control router, headless only)', tags: ['control'], security: bearer, parameters: [path('id')], requestBody: json({ type: 'object', required: ['reason'] }), responses: ok('{session_id, pids, survivors, soft}') } },
  '/sdk/secret': { post: { summary: 'Short-lived secret from the local broker for a ref listed in config secrets.refs; 403 otherwise (fail closed). The value is never logged or audited (item 35)', tags: ['ingest'], security: bearer, requestBody: json({ type: 'object', required: ['ref', 'purpose'] }), responses: ok('{ref, value, lease_id, ttl_s, expires_at}') } },
  '/sdk/scan-untrusted': { post: { summary: 'Tag content as untrusted and scan it for prompt injection; returns the verdict clean|suspicious|block (item 35). Text is not stored', tags: ['ingest'], security: bearer, requestBody: json({ type: 'object', required: ['text', 'source'] }), responses: ok('{verdict, trust, source, findings, sha256, length}') } },
  '/compliance/frameworks': { get: { summary: 'Compliance frameworks and open gaps (item 29). Informational mapping, not legal advice', tags: ['read'], security: bearer, responses: ok('{items, tasks}') } },
  '/compliance/{framework}/status': { get: { summary: 'Control-by-control status (met, partial, gap) over a period, default last 30 days', tags: ['read'], security: bearer, parameters: [path('framework'), q('from', 'integer', 'epoch ms'), q('to', 'integer', 'epoch ms')], responses: ok('FrameworkStatus with trend') } },
  '/compliance/packs': { get: { summary: 'Generated evidence packs', tags: ['read'], security: bearer, parameters: [q('framework', 'string', '')], responses: ok('{items}') } },
  '/compliance/packs/{id}': { get: { summary: 'One evidence pack with its signature verification result', tags: ['read'], security: bearer, parameters: [path('id')], responses: ok('pack + verification') } },
  '/compliance/packs/{id}/download': { get: { summary: 'Evidence pack as one verifiable bundle (every file base64, manifest signed with Ed25519)', tags: ['read'], security: bearer, parameters: [path('id')], responses: ok('cortextrace-evidence-bundle/1') } },
  '/marketplace/items': { get: { summary: 'Rule marketplace catalog (signed index) with install state, trusted publisher keys and installed items (item 36)', tags: ['read'], security: bearer, parameters: [q('search', 'string', ''), q('type', 'string', 'gate_policy|detection_rule|compliance_mapping|mcp_reputation|egress_template')], responses: ok('{packs, installed, trusted_keys}') } },
  '/marketplace/items/{id}': { get: { summary: 'Installed item with its rule logic, examples and local hit statistics', tags: ['read'], security: bearer, parameters: [path('id')], responses: ok('item') } },
  '/control/compliance/{framework}/packs': { post: { summary: 'Generate an evidence pack in the background (control router; real user names need a reason)', tags: ['control'], security: bearer, parameters: [path('framework')], requestBody: json({ type: 'object', required: ['from', 'to'] }), responses: ok('pack row (status generating)') } },
  '/control/marketplace/refresh': { post: { summary: 'Fetch and verify the signed index from marketplace.source_url (control router)', tags: ['control'], security: bearer, responses: ok('{packs, revoked_now, updated, skipped}') } },
  '/control/marketplace/items/{id}/install': { post: { summary: 'Install a pack from the index (id = pack id) or from a signed pack_file; verified against pinned keys, lands in dry-run (control router)', tags: ['control'], security: bearer, parameters: [path('id')], requestBody: json({ type: 'object' }), responses: ok('install result') } },
  '/control/marketplace/items/{id}/promote': { post: { summary: 'Promote an installed rule from dry-run to live (control router)', tags: ['control'], security: bearer, parameters: [path('id')], responses: ok('{item_id, mode}') } },
  '/control/marketplace/items/{id}/uninstall': { post: { summary: 'Remove an installed pack (id = pack id); removing enforced rules needs admin and a reason (control router)', tags: ['control'], security: bearer, parameters: [path('id')], responses: ok('{removed}') } },
  '/control/policies/apply': { post: { summary: 'Store gate policies (control router, headless only)', tags: ['control'], security: bearer, requestBody: json({ type: 'object', required: ['yaml', 'comment'] }), responses: ok('{saved, warnings}') } },
};

const aliases = (only: string[]) => Object.fromEntries(Object.entries(V2_PATHS).filter(([p]) => only.includes(p)).map(([p, ops]) => [
  `/v1${p}`, Object.fromEntries(Object.entries(ops).map(([m, op]: [string, any]) => [m, { ...op, deprecated: true, description: `Alias of /api/v2${p}, kept for 12 months after v2.0. Errors use the v1 shape {"error": "message"}.` }])),
]));

export const OPENAPI = {
  openapi: '3.1.0',
  info: {
    title: 'Cortextrace Local API',
    version: '2',
    description: [
      'Loopback-only API, also served on a user-only Unix socket / Windows named pipe. Requests with an Origin header are rejected.',
      'Routers: ingest (ingest token: hooks, events, OTLP), read (api token; off with api.read_enabled=false), control (socket only, headless engine only, control.token).',
      'Tokens are rotated on every launch and stored in tokens.json in the data directory; hooks read ingest.header.',
      'v2 errors: {"error": {"code", "message", "request_id"}}.',
    ].join(' '),
  },
  servers: [{ url: 'http://127.0.0.1:47631/api/v2' }],
  components: {
    securitySchemes: { bearer: { type: 'http', scheme: 'bearer' } },
    schemas: {
      Severity: { type: 'string', enum: SEVERITIES },
      EventType: { type: 'string', enum: EVENT_TYPES },
      IngestEventType: { type: 'string', enum: AGENT_EVENT_TYPES, description: 'v2 event types are engine-assigned and refused on ingest (422)' },
      Error: { type: 'object', properties: { error: { type: 'object', required: ['code', 'message', 'request_id'], properties: { code: { type: 'string' }, message: { type: 'string' }, request_id: { type: 'string' } } } } },
      IngestEvent: {
        type: 'object', required: ['event_type', 'agent_type'],
        properties: {
          event_version: { type: 'integer', enum: [1, 2] },
          event_type: { $ref: '#/components/schemas/IngestEventType' }, agent_type: { type: 'string', pattern: '^[a-zA-Z0-9._-]+$' },
          agent_version: { type: 'string' }, session_id: { type: 'string' }, workspace: { type: 'string' }, timestamp: { type: 'integer', description: 'epoch ms' },
          duration_ms: { type: 'number' }, severity: { $ref: '#/components/schemas/Severity' }, process_id: { type: 'integer' }, correlation_id: { type: 'string' },
          trace_id: { type: 'string' }, span_id: { type: 'string' }, parent_span_id: { type: 'string' }, payload: { type: 'object', additionalProperties: true },
          tenant_id: { type: ['string', 'null'], description: 'accepted, ignored: engine-assigned' }, device_id: { type: ['string', 'null'], description: 'accepted, ignored: engine-assigned' },
          user_id: { type: ['string', 'null'], description: 'accepted, ignored: engine-assigned' }, classification: { type: ['string', 'null'], enum: [...DATA_CLASSES, null], description: 'accepted, ignored: engine-assigned' },
          decision: { type: 'string', enum: DECISIONS, description: 'accepted, ignored: only the policy gate decides' }, attack: { type: 'array', items: { type: 'string' }, description: 'accepted, ignored: engine-assigned' },
        },
      },
      Event: {
        type: 'object',
        properties: {
          event_id: { type: 'string' }, event_version: { type: 'integer', const: 2 }, timestamp: { type: 'integer' }, host_id: { type: 'string' },
          tenant_id: { type: ['string', 'null'] }, device_id: { type: ['string', 'null'] }, user_id: { type: ['string', 'null'] },
          classification: { type: ['string', 'null'], enum: [...DATA_CLASSES, null] }, decision: { type: 'string', enum: DECISIONS }, attack: { type: 'array', items: { type: 'string' } },
          agent_id: { type: 'string' }, agent_type: { type: 'string' }, agent_version: { type: ['string', 'null'] }, session_id: { type: ['string', 'null'] }, process_id: { type: ['integer', 'null'] },
          parent_process_id: { type: ['integer', 'null'] }, workspace: { type: ['string', 'null'] }, event_type: { $ref: '#/components/schemas/EventType' },
          source: { type: 'string' }, fidelity: { type: 'string', enum: ['observed', 'inferred'] }, severity: { $ref: '#/components/schemas/Severity' },
          duration_ms: { type: ['number', 'null'] }, payload: { type: 'object' }, correlation_id: { type: ['string', 'null'] }, trace_id: { type: ['string', 'null'] },
          span_id: { type: ['string', 'null'] }, parent_span_id: { type: ['string', 'null'] }, risk_score: { type: 'number' }, security_labels: { type: 'array', items: { type: 'string' } },
        },
      },
    },
  },
  paths: {
    ...Object.fromEntries(Object.entries(V2_PATHS).map(([p, ops]) => [`/api/v2${p}`, ops])),
    ...aliases(['/health', '/openapi.json', '/hooks/{adapter}/{event}', '/events', '/agents', '/sessions', '/sessions/{id}', '/detections', '/alerts', '/overview', '/system']),
    '/v1/alerts/{id}/acknowledge': { post: { summary: 'Removed in v2 (410 Gone): control actions are not served over HTTP', deprecated: true, responses: { 410: { description: 'Gone' } } } },
    '/otlp/v1/logs': { post: { summary: 'OTLP/HTTP JSON logs (token-authenticated variant)', description: 'Content-Encoding gzip or deflate accepted. 8 MB on the wire, 32 MB after decompression; 413 beyond either.', tags: ['ingest'], security: bearer, responses: { ...ok('Accepted'), 413: { description: 'Body over 8 MB, or over 32 MB decompressed' }, 415: { description: 'Unsupported Content-Encoding' } } } },
    '/otlp/v1/traces': { post: { summary: 'OTLP/HTTP JSON traces', tags: ['ingest'], security: bearer, responses: ok('Accepted') } },
    '/otlp/v1/metrics': { post: { summary: 'OTLP/HTTP JSON metrics', tags: ['ingest'], security: bearer, responses: ok('Accepted') } },
  },
};
