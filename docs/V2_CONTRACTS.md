# v2 contracts

These are the interfaces the ten v2 workstreams build against. They were frozen in STEP 1, on branch `v2/contracts`. Import them from `src/contracts/index.ts`. The UI library is the exception: import it from `src/renderer/ui/index.ts`, so that server code stays free of React.

**Workstreams:** WS-A secrets and outbound (items 5 to 8) · WS-B MCP and supply chain (9 to 14, 16, 40, 42, 45) · WS-C fleet server (17 to 21, 31, 32) · WS-D governance (76 to 79, 81) · WS-E integrations (22 to 27, 47 to 51) · WS-F UI (52 to 61) · WS-G advanced detection (30, 37 to 39, 41, 43, 44, 46) · WS-H sensor (62 to 75) · WS-I SDK and compliance (29, 35, 36) · WS-J red team (33).

## Change procedure (all contracts)

1. Write a decision in [V2_DECISIONS.md](V2_DECISIONS.md), section *Contracts*. Use the next `C-` id, and say what changes, why, and which workstreams are affected.
2. Stop and escalate to the owner instead if the change would weaken security, break v1 users, add a paid service or contradict the spec.
3. Change the schema or interface and its fixtures in `tests/contracts/`.
4. Re-pin the frozen schemas with `UPDATE_CONTRACT_PINS=1 npm test`, regenerate the artefacts with `npm run contracts:gen` (`docs/fleet-openapi.json`, `src/renderer/ui/tokens.css`), and put the decision id in the commit message.
5. Tell every affected workstream, and update their code in the same change or in a linked one.

Two tests enforce this procedure: `tests/contracts/frozen.test.ts`, which pins a digest of every frozen zod schema, and the drift tests, which fail when a generated file is stale or when the proto and zod mirrors disagree.

**Versioning rules used below:**

- *Additive* changes do not bump a version: a new optional field, a new event type or a new enum value that old readers can ignore.
- *Breaking* changes bump the version named in each section.
- Proto field numbers are never reused or renumbered. Retire them with `reserved`.

---

## 1. Event schema v2

| | |
|---|---|
| Purpose | The shape of every event on the endpoint, in ingest, in storage and on the fleet wire. Also the payload of every event type, and the audit entry |
| Owners | Every workstream produces events. Schema stewardship: WS-C. Payloads per type: the item owner (for example WS-A owns `secret_*` and `redaction_applied`) |
| Files | `src/core/schema/event.ts` (envelope, `EVENT_TYPES`), `src/core/schema/payloads.ts` (`PAYLOAD_SCHEMAS`, `AGENT_EVENT_TYPES` and `ENGINE_EVENT_TYPES`, `DETECTION_DETAIL_SCHEMAS`, `sensorEventPayloadSchema`), `src/core/schema/audit.ts`. Doc: [EVENT_SCHEMA.md](EVENT_SCHEMA.md) |
| Versioning | `event_version` is 2. Additive changes keep it. A breaking change bumps it and needs an `upgradeEvent()` step. v1 events stay readable and v1 ingest stays accepted for 12 months after v2.0 (`MIN_SCHEMA_VERSION`) |
| Tests | `tests/contracts/events.test.ts` |

- The envelope fields are `tenant_id`, `device_id`, `user_id`, `classification`, `decision` and `attack`. The engine assigns all of them; values sent on ingest are ignored.
- The 27 v1 event types stay agent-submittable. Every v2 type is **engine-only**: the ingest API refuses it with 422 (C-3). The v2 types are `gate_decision`, `secret_requested`, `secret_issued`, `secret_revoked`, `redaction_applied`, `egress_blocked`, `mcp_server_discovered`, `mcp_manifest_changed`, `package_installed`, `canary_triggered`, `rollback_performed`, `consent_given`, `consent_withdrawn`, `protection_disabled`, `device_action`, `sensor_event`, and, new in C-2, `integrity_failed`, `browser_action` and `removable_media`.
- Payloads (C-4):
  - v1 payloads are loose: the known keys are typed and adapter keys are allowed.
  - v2 payloads are strict. Secrets appear only as `fingerprint` (the first 8 hex characters of a SHA-256) or as placeholder ids such as `aws_key:3f9a`.
  - Withdrawal comments, mail content, file content and script text never appear.
- Detection types (`exfil_correlation`, `prompt_injection`, `anomaly`, `email_exfil`) travel as `security_detection` payload `detection_type` plus typed `details`.
- Audit entries use the `auditInputSchema` and `AuditEntry` types, with categories as in item 80.

## 2. ActionRequest and the gate decision API

| | |
|---|---|
| Purpose | How any interception point asks the gate before an action runs, and the answer it gets |
| Owners | WS-A (proxy and broker callers), WS-B (MCP shim), WS-I (SDK `guard()`), WS-H (sensor) and WS-J (red team) call it. The gate itself is the M2a code |
| Files | `src/gate/action.ts` (`actionRequestSchema`, `ACTION_KINDS`, `actionHash`, `READ_ONLY_KINDS`), `src/gate/gate.ts` (`GateResult`, `DECIDED_BY`), `src/contracts/gate.ts` (`gateResultSchema`, `GATE_DECIDE_HTTP`, the `guard()` types, `guardOutcome`). Doc: [GATE.md](GATE.md) |
| Versioning | Path version `/api/v2`. New action kinds and new `decided_by` values are additive. Removing or renaming a field is a new path version |
| Tests | `tests/contracts/gate-policy.test.ts` |

**HTTP:** `POST /api/v2/gate/decide`

- It uses the ingest router, with `Authorization: Bearer <ingest token>` and a 64 KB body. The body is an `ActionRequest`.
- `200` returns a `GateResult`. The other responses are `401`, `422` and `429`.
- A held action long-polls for up to `gate.timeout_s`. If the client disconnects, the action is recorded as `abandoned` and denied.
- Agents can ask but never answer. Answers come only over IPC (`gate.respond`).
- The engine overwrites `user_id`, `device_id` and `classification`.
- If the engine is unreachable, risky kinds fail closed and read-only kinds fail open.

**SDK `guard()`** (item 35; Python mirrors it):

```ts
client.guard(action: GuardAction, opts?: { signal?: AbortSignal; fail_mode?: 'closed' | 'open' }): Promise<GuardResult>
// resolves only on decision 'allow'; throws ActionDenied {result, reason} on deny, on a v1 'ask', and on failure when fail_mode is 'closed' (the default)
```

`guardOutcome(result, failMode, risky)` is the single mapping both SDKs implement (C-6).

## 3. Policy document format (YAML v2) and signed bundles

| | |
|---|---|
| Purpose | The policy language, and how the server ships signed policy and settings to endpoints |
| Owners | WS-C (bundle build, signing, rollout), WS-F (policy builder), WS-H (sensor verifies bundles), WS-D (signed notice, privileged mode) |
| Files | `src/gate/policy.ts` (`gatePolicySchema`, operators, evaluation, `regexProblem`), `src/contracts/policy.ts` (`signedEnvelopeSchema`, `signingMessage`, `policyBundleSchema`, `BUNDLE_SECTIONS`, `PRIVILEGED_CAPABILITIES`) |
| Versioning | `apiVersion: cortextrace.io/v2` for policies and bundles. `envelope_version: 1`. Each bundle section carries its own `schema_version`. Bundles carry a strictly increasing `sequence` and a `min_engine_version` |
| Tests | `tests/contracts/gate-policy.test.ts` (the spec example, strictness, regex safety, and a signed round trip with Ed25519 tamper and domain-separation checks) |

**Signed envelope:**

- The payload is the base64 of the canonical JSON.
- `sha256` is computed over the payload bytes and serves as the content address.
- The signature is Ed25519 over `cortextrace/<payload_type>/v1\n` followed by the payload.
- `payload_type` is one of `policy_bundle`, `command`, `approval_verdict`, `rule_pack` or `evidence_pack` (C-7; the last two added by WSI-CR1, additive, decision WSI-18).

Endpoints refuse a bundle when any of these hold:

- the key id is unknown;
- the signature is bad;
- the sha256 does not match;
- the sequence is not higher than the applied one;
- `min_engine_version` is too new;
- a policy YAML does not parse or does not hash to its sha256.

In each case the endpoint keeps the last good bundle and reports the error. Sections owned by later workstreams are named now and versioned separately (C-8).

## 4. Storage interfaces

| | |
|---|---|
| Purpose | One storage API that both the local SQLite engine and the fleet server (Postgres, ClickHouse, object store) implement |
| Owners | WS-C (server implementations); WS-D (audit, consent and backups via `BlobStore`); WS-G (replay and snapshot blobs) |
| Files | `src/contracts/storage.ts` (`EventStore`, `ConfigStore`, `BlobStore`, `Page`, `MAX_PAGE`, `BLOB_KEY`), `src/storage/adapters.ts` (`localEventStore`, `localConfigStore`), `src/storage/blobs.ts` (`FileBlobStore`) |
| Versioning | Interface changes need a logged decision. Adding a method is additive, but every implementation must add it in the same change |
| Tests | `tests/contracts/storage.test.ts` (`satisfies` checks and a runtime smoke test of all three local implementations) |

- Methods return `T | Promise<T>`, and callers always `await`.
- Tenant scoping is bound into the instance, never passed as a parameter (C-10).
- Appending events is at-least-once safe: event ids de-duplicate.
- `ConfigStore` covers settings (weakening changes need admin and a reason), policy versions, the audit chain and kv. Other records are added by their owners (C-11).
- `BlobStore.worm` says whether `retain_until` is enforced. It is false locally (C-12).

## 5. Fleet server API

| | |
|---|---|
| Purpose | Endpoint to server (enrolment, bundles, commands, ingest, consent, audit shipping, approvals) and console or integration to server |
| Owners | WS-C (server), WS-D (consent, escalation, audit, backups routes), WS-E (callbacks, CI token exchange), WS-F (console client), and the engine fleet client (WS-C) |
| Files | `src/contracts/fleet.ts` (`FLEET_ROUTES` plus a zod schema for every query, body and response, the stream messages, `fleetCommandSchema`, `approvalVerdictSchema`), `src/contracts/fleet-openapi.ts` (`FLEET_OPENAPI`), generated `docs/fleet-openapi.json`, and `proto/cortextrace/fleet/v1/{common,events,policy,commands,device}.proto` |
| Versioning | Path version `/v2`; proto package `cortextrace.fleet.v1`. The server supports endpoints up to N-2 versions old (item 17) |
| Tests | `tests/contracts/fleet.test.ts`: the OpenAPI 3.1 shape (refs resolve, unique operation ids, responses, security, roles, path parameters, Idempotency-Key on writes, `limit` max 500), the `docs/fleet-openapi.json` drift check, schema fixtures, route invariants, proto structure, and the checker's own negative cases |

Conventions (C-13 to C-19):

- **Transport and authentication:**
  - HTTPS only and TLS 1.3 only.
  - Endpoints authenticate with mTLS device certificates (scheme `deviceMtls`). Their routes live under `/v2/devices/self/*`.
  - People authenticate with OIDC (`oidc`). Integrations use scoped API keys (`apiKey`, `ctk_` prefix, argon2id-hashed, shown once).
- **Tenant scoping:**
  - The tenant comes from the principal. Request bodies never carry `tenant_id` or `device_id`.
  - An id from another tenant answers 404.
- **Errors:** the body is `{"error": {"code", "message", "request_id"}}`, with `code` taken from `ERROR_CODES`. Every response carries `X-Request-Id`.
- **Lists:** `?cursor=&limit=` (1 to 500) returning `{items, next_cursor}`.
- **Idempotency:**
  - Writes take `Idempotency-Key`. A replay with the same key and body returns the first response. The same key with a different body gets `409 idempotency_conflict`.
  - The key is optional only for read-like POSTs and for third-party callers.
- **Ingest:** `POST /v2/ingest/events`, or gRPC `EventStream.Push` (bidirectional).
  - Encoding is gzip or zstd, with at most 1 MB on the wire, 8 MB decoded and 5000 events per batch.
  - `batch_id` is the Idempotency-Key. `device_seq` is used for gap detection.
- **Bundles:**
  - People use `POST /v2/bundles/build`, `/{id}/rollout` (staged), `/{id}/rollback` and `/{id}/status`.
  - Devices get bundles through `PolicyService.Watch`, with `GET /v2/devices/self/bundles` and `POST /v2/devices/self/bundle-state` as the HTTPS fallback. The target is 60 s to reach 95 percent of devices.
- **Commands:** `POST /v2/commands` and `POST /v2/devices/{id}/actions` cover kill, lock, wipe_selective, wipe_full_mdm, isolate, release and process_kill.
  - They need step-up auth. Wipes need a second approver who is not the issuer (`/approve`); isolate and wipes need a typed confirmation.
  - A wipe can be cancelled within 10 minutes.
  - Devices receive signed `command` envelopes on `CommandService.Watch` and report results.
- **Approvals:**
  - Devices forward held actions (`/v2/devices/self/approvals`), report what became of them (`/{id}/state`) and fetch questions and provider callbacks (`/v2/devices/self/callbacks`).
  - Approvers use `GET /v2/approvals`, then `/{id}/approve`, `/deny` (reason required) or `/ask-info`. These routes accept users only, never API keys.
  - Verdicts return to the device as signed `approval_verdict` envelopes.
- **Governance:**
  - Devices ship consent records (`/v2/devices/self/consents`, append-only, device-signed) and audit-chain segments (`/v2/devices/self/audit`, which must continue the server's copy).
  - People use `GET /v2/consents`, the escalation queue (acknowledge and resolve), the audit list, verify and export, backups and legal holds.
- **Identity and tenancy:** OIDC login and callback, `switch-tenant`, `logout`, `GET /v2/me`, tenants (owner only), API keys and role bindings.
- **Query:** `GET /v2/events`, `GET /v2/events/{id}`, and `POST /v2/query`, which takes structured filters with a cost guard.
- **Incidents:** `GET /v2/incidents` and `/{id}`; `POST /v2/incidents/{id}` (status, owner, ticket), `/notes`, `/actions`, `/merge`, `/split`; `GET /{id}/report` (WSC-41).
- **WebSocket `/v2/stream`** (served as Server-Sent Events with the topics `events`, `alerts`, `approvals` and `incidents`, WSC-28; the frame format below stays reserved):
  - The client sends `subscribe`, `unsubscribe` or `ping`. The server sends `message` (with a gap-free `seq`), `ack`, `pong`, `error` or `overloaded`.
  - The topics are `events`, `approvals`, `alerts`, `incidents`, `devices`, `commands`, `bundles`, `escalations` and `posture`.

## 6. Connector interfaces

| | |
|---|---|
| Purpose | Pluggable connectors to vaults, SIEMs, IdPs, MDMs, ticketing, chat and mail |
| Owners | WS-A (vaults); WS-E (SIEM, IdP, MDM, ticketing and chat, mail); WS-D (escalation routing uses channels and the IdP manager field) |
| Files | `src/contracts/connectors.ts` |
| Versioning | New connector types and new optional methods are additive. Changing a method signature needs a decision |
| Tests | `tests/contracts/connectors.test.ts` |

- **`VaultConnector`** follows the shape the owner specified exactly (C-21): `type`, `test()`, `read(path)`, `mintDynamic?(role, ttlS)`, `revoke(leaseId)` and `list?(prefix)`. It returns `SecretValue {value: Buffer, lease_id, ttl_s, revocable}`. The caller zeroes `value`.
  - Config: `vaultConfigSchema` covers HashiCorp Vault, AWS Secrets Manager and STS, Azure Key Vault, GCP Secret Manager, 1Password and the OS keychain.
- **`SiemExporter`** sends OCSF 1.3 records (`ocsfRecordSchema`) and returns per-record retryable failures.
  - `OcsfMapper` uses `OCSF_CLASS_FOR_EVENT`, which covers every event type (C-22), and `OCSF_SEVERITY`.
  - Config: `siemConfigSchema` covers Splunk HEC, Sentinel, Elastic, Google SecOps, syslog over TLS, Kafka, Security Lake and webhook.
- **`IdpConnector`** (Okta, Entra ID, Google Workspace) offers `listUsers`, `listGroups`, `signals(since)`, and `revokeSessions?`, which needs opt-in write scopes.
- **`MdmConnector`** (Intune, Jamf, Kandji) offers `listDevices`, `deployPackage`, and `wipe?` and `lock?` (write scopes).
- **`NotificationChannel`** and **`InteractiveChannel`** cover Jira, ServiceNow, PagerDuty, Opsgenie, Slack, Teams, Google Chat and email.
  - Methods: `deliver`, `update?` and `resolve?`, which are idempotent by alert or incident id; `sendApproval(card)`; and `verifyCallback(req)`, which returns null when verification fails.
  - Callbacks are verified with Slack v0 HMAC, a Teams JWT or a webhook HMAC, within a 300 s replay window. Approval buttons also carry single-use tokens bound to the approver (C-23).
- **`MailConnector`** (Microsoft 365, Google Workspace) offers `listMessages`, which returns metadata only, and `scan(id, fn)`, which handles content in memory only (C-24), plus `remediate?`.
- **All configs are strict and never hold credentials.** They use `credential_ref` with a `keychain:`, `kms:` or `env:` prefix, and URLs are HTTPS only (C-20).

## 7. UI component library and design tokens (`@cortextrace/ui`)

| | |
|---|---|
| Purpose | Shared components and tokens for the desktop renderer and the web console (`console/`) |
| Owners | WS-F (owner). Every workstream that adds a screen uses it |
| Files | `src/renderer/ui/tokens.ts` (the source of truth: `COLORS` for each theme, `COLOR_ROLES`, `TEXT_ROLES`, `SPACE`, `TYPE`, `RADII`, `MOTION`, `SEVERITY`, `riskLevel`, `contrast`, `tokensCss`), generated `tokens.css`, `components.css`, `components.tsx`, `strings.ts` (`STRINGS_EN`, `t()`), `contracts.ts` (prop contracts), `index.ts`. `src/renderer/ui.tsx` re-exports all of it and keeps the desktop-only parts |
| Versioning | New tokens, roles, components and string keys are additive. Renaming or removing one needs a decision and an update to every screen that uses it |
| Tests | `tests/contracts/ui-tokens.test.ts` (each severity has a colour, text colour, icon and label; all three themes define every role; text tokens and on-fill pairs reach 4.5:1 in every theme; stylesheets use only defined tokens; strings are externalised) |

- **Themes:**
  - Light is the default. Dark and high contrast apply through `data-theme` or follow the OS (`prefers-color-scheme`, `prefers-contrast`).
  - Reduced motion sets every `--duration-*` token to 0 ms.
- **Severity:** Critical is red, High orange, Medium amber, Low blue and Info grey. Each always comes with an icon (`SEVERITY[s].icon`) and a text label (`SeverityLabel`).
- **Accessibility fixes in the token values** (C-26): `text-3` changed, and the new roles `accent-text`, `sev-*-text`, `on-critical`, `accent-strong` and `on-accent` were added.
- **Prop contracts for the global UI rules** (`contracts.ts`, implemented by WS-F, C-28):
  - `ListScreenProps`: search, filters, sortable columns, saved views, CSV and JSON export, bulk actions, cursor loading with virtual scroll, and a live indicator with pause.
  - `EntityDetailProps`, with all six tabs.
  - `AlertLinesProps`: what, why with evidence links, and next steps as actions.
  - `ScreenState`: loading, empty with a call to action, error with retry and a support id, offline with the last sync time, and permission denied with the required role.
  - `ConfirmDialogProps`: impact, typed confirmation, mandatory reason, and an audited note.
  - i18n: every string comes from `strings.ts`.

## 8. Sensor and engine message format

| | |
|---|---|
| Purpose | The local channel between the privileged sensor (Rust) and the user-level engine |
| Owners | WS-H (sensor and engine client); WS-D (consent gate inputs); WS-C (signed commands and bundles it relies on) |
| Files | `proto/cortextrace/sensor/v1/sensor.proto`; `src/contracts/sensor.ts` (zod mirror `SENSOR_MIRRORS`, `frameSchema`, `frame`, `splitFrames`, `helloSigningMessage`, enum lists, `SENSOR_ENDPOINTS`) |
| Versioning | `Frame.protocol_version` is the major version and is negotiated in Hello (`min_protocol_version` and `max_protocol_version`). New fields and new oneof members are additive |
| Tests | `tests/contracts/sensor.test.ts` (the mirror matches the proto field for field and enum for enum; frame rules; framing; the signed hello) and the proto structure check in `fleet.test.ts` |

- **Transport (C-29):**
  - A root- or LocalSystem-owned socket or named pipe carries frames, each with a 4-byte big-endian length prefix and a 4 MiB maximum.
  - `seq` is gap-free in each direction.
  - Heartbeats go every 5 s. After three misses the engine raises `protection_disabled` (C-32).
- **Mutual authentication (C-30):**
  - Each side checks the other with the OS: peer credentials and the publisher signature of the binary.
  - HelloAck carries an Ed25519 signature by the sensor's install key over both nonces and the engine pid.
- **Authority (C-30):** the sensor never acts on the engine's word alone.
  - `PrivilegedActivation` needs a fleet-signed bundle with `privileged_mode` plus the user's device-signed consent record.
  - Each `EnforcementCommand` needs either a fleet-signed command or a rule of the applied bundle. Isolate, release and restore require a fleet-signed command.
- **Message types:**
  - Handshake: `Hello`, `HelloAck`.
  - Health: `Heartbeat`.
  - Capability negotiation: `CapabilityReport` (available and active capabilities, missing OS approvals, EDR compatibility mode).
  - Consent gate: `PrivilegedActivation` and `ActivationState`.
  - Telemetry: `SensorEvent`, with process, image, file, registry, network, DNS, privilege, script, DLP, posture, app control, ransomware, extension and USB events. It mirrors the `sensor_event` and `removable_media` payloads (C-31).
  - Enforcement: `EnforcementCommand` (isolate, release, block or unblock an app, USB policy, kill process, quarantine or restore a file, suspend writes) and `CommandResult`.
  - Closing: `Goodbye`.

## Existing contracts adopted unchanged

- **Configuration** (`src/core/config.ts`):
  - Keys are namespaced by item area.
  - `weakenings()` lists the changes that weaken protection, and `checkChange()` enforces that they need the admin role and a reason.
  - Every change is audited.
  - New keys follow the same rules, and each new weakening goes into `weakenings()`.
- **Local API** (`src/api/server.ts`, `src/api/openapi.ts`):
  - Requests go to the ingest, read, meta or control routers.
  - Control is never served over TCP. It is available only over Electron IPC, the headless control socket, or the fleet server with mTLS.
  - Every route is in `OPENAPI`.
- **IPC** (`src/main/channels.ts` plus one zod schema per channel in `src/main/main.ts`): a channel cannot exist in only one place.
