# Event schema (v2)

Every observation becomes one `AgentEvent`. The zod schemas in `src/core/schema/` (`event.ts`, `audit.ts`; re-exported by `src/core/schema.ts`) are the source of truth, shared with the fleet server from M4.

| Field | Type | Notes |
|---|---|---|
| `event_id` | string | UUID v4 |
| `event_version` | int | schema version, currently `2` |
| `timestamp` | int | epoch milliseconds (OTLP nanoseconds are truncated) |
| `host_id` | string | first 16 hex chars of SHA-256(hostname) |
| `tenant_id`, `device_id`, `user_id` | string \| null | **v2.** Fleet identity; `null` in personal mode. Engine-assigned, never taken from ingest clients |
| `classification` | `public` `internal` `confidential` `restricted` \| null | **v2.** Data classification of what the event touched (item 16) |
| `decision` | `allow` `deny` `ask` `none` | **v2.** Pre-execution gate decision (item 1); `none` when no gate decided. Only the gate sets it |
| `attack` | string[] | **v2.** MITRE ATT&CK (`T1059.004`) and ATLAS (`AML.T0051`) technique ids, at most 32 |
| `agent_id` | string | `<agent_type>@<host_id>` |
| `agent_type` | string | adapter id: `claude-code`, `cursor`, `custom.<id>`, `otel.<service>` … |
| `agent_version` | string \| null | when reported (OTLP `service.version`, API) |
| `session_id` | string \| null | runtime session id, or `proc:<adapter>:<pid>:<start>` for process-derived sessions |
| `process_id`, `parent_process_id` | int \| null | |
| `workspace` | string \| null | working directory where known |
| `event_type` | enum | see below |
| `source` | enum | `hook` `otlp` `process` `network` `filesystem` `config` `api` `synthetic` `engine` |
| `fidelity` | `observed` \| `inferred` | *inferred* = attributed by correlation (file watching, LLM-API-based discovery) |
| `severity` | `INFO` `LOW` `MEDIUM` `HIGH` `CRITICAL` | raised to the highest detection on the event |
| `duration_ms` | number \| null | tool/command duration where reported or derived from correlated pre/post hooks |
| `payload` | object | type-specific, redacted, minimised per privacy settings |
| `correlation_id` | string \| null | tool call id, or for detection events the triggering event id |
| `trace_id`, `span_id`, `parent_span_id` | string \| null | OpenTelemetry identifiers when available |
| `risk_score` | 0–100 | event-level risk from its detections |
| `security_labels` | string[] | redaction labels (`github_token`, …) and matched rule ids |

## Event types

`agent_started` `agent_stopped` `session_started` `session_completed` `prompt_observed` `response_metadata` `tool_call` `tool_result` `command_execution` `process_started` `process_exited` `file_created` `file_modified` `file_deleted` `file_read` `directory_access` `network_connection_metadata` `mcp_call` `mcp_server_activity` `approval_requested` `approval_granted` `approval_denied` `authentication_event` `error` `warning` `security_detection` `policy_violation`

New in v2 (producers arrive with their items): `gate_decision` `secret_requested` `secret_issued` `secret_revoked` `redaction_applied` `egress_blocked` `mcp_server_discovered` `mcp_manifest_changed` `package_installed` `canary_triggered` `rollback_performed` `consent_given` `consent_withdrawn` `protection_disabled` `device_action` `sensor_event` `integrity_failed` `browser_action` `removable_media`. `approval_requested` will link to the `approvals` table (item 3).

The v2 types are **engine-only**. `POST /api/v2/events` refuses them with 422, so an agent cannot forge a gate decision, a consent record or a device action. The v1 types are accepted as before.

Each event type has a payload contract in `src/core/schema/payloads.ts` (`PAYLOAD_SCHEMAS`, checked with `payloadProblems(type, payload)`):

- v1 payloads are loose. The known keys below are typed, and extra adapter keys are allowed.
- v2 payloads are strict. Secrets appear only as fingerprints (the first 8 hex characters of a SHA-256) or as placeholder ids.
- Detection types (`exfil_correlation`, `prompt_injection`, `anomaly`, `email_exfil`) travel as `security_detection` payload `detection_type` + `details`.

See [V2_CONTRACTS.md](V2_CONTRACTS.md), contract 1.

## Common payload keys

| Event | Keys |
|---|---|
| `command_execution` | `command`, `tool_name`, `cwd`, `executable`, `parent_name`, `success`, `exit_code`, `observed_via` |
| `file_*` / `directory_access` | `path`, `operation`, `size`, `content_length`, `relative_path`, `pattern` |
| `network_connection_metadata` | `remote_ip`, `remote_port`, `host`, `url`, `loopback`, `direction`, `process_name`, `via` |
| `mcp_call` | `mcp_server`, `mcp_tool`, `tool_name`, `arguments` |
| `tool_result` | `tool_name`, `success`, `error`, `output_length`, `output` (only in *redacted* mode) |
| `prompt_observed` | `prompt_length`, `prompt_sha256`, `prompt` (only in *redacted*/*full* mode) |
| `response_metadata` | `model`, `input_tokens`, `output_tokens`, `cost_usd`, … |
| `security_detection` / `policy_violation` | `detection_id`, `rule_id`, `rule_name`, `reason`, `evidence`, `classification`, `confidence` |

## Versioning and compatibility

- Additive changes (new optional fields, new payload keys, new event types) do not bump `event_version`.
- Breaking changes bump `event_version`. Stored rows keep their version. `upgradeEvent()` in `schema.ts` upgrades old shapes on read, so callers only ever see the current shape.
- A reader refuses events from a *newer* schema version rather than misinterpreting them.
- Database schema changes are appended to `MIGRATIONS` in `storage/db.ts` and tracked with `PRAGMA user_version`.
- **v1 → v2 migration.** Migration 2 adds the v2 columns (`tenant_id`, `device_id`, `user_id`, `classification`, `decision`, `attack`) with `ALTER TABLE`. Existing rows are **not rewritten**. They keep `event_version = 1`, and `upgradeEvent()` maps them to v2 on read with the new fields `null`, `decision: none` and `attack: []`. The migration is O(1) regardless of database size.
- **Ingest compatibility.** `POST /api/v2/events` (and its `/v1/events` alias) accepts both v1 shapes and v2 shapes (`event_version` 1 or 2) for at least 12 months after v2.0 ships (`MIN_SCHEMA_VERSION` in `schema/event.ts`). Clients may send the v2 identity, decision, classification and attack fields, but they are ignored: the engine assigns them.

## Audit entries (items 28, 80)

Stored in `audit_log`, schema in `src/core/schema/audit.ts`:

| Field | Notes |
|---|---|
| `seq` | 1, 2, 3, … without gaps. Authoritative order |
| `ts` | epoch ms. Informative only (clocks change) |
| `tenant_id` | `null` in personal mode |
| `actor` | `{type: user\|device\|system, id, role, via: desktop\|cli\|engine\|fleet}` |
| `action` | dotted lower-case, for example `protection.disabled`, `config.weakened`, `alert.acknowledged`, `integration.hooks_refreshed`, `export.audit` |
| `category` | `consent` `policy` `protection` `privilege` `identity` `data_lifecycle` `system` |
| `target`, `subject` | what changed; `subject` is the person, device, agent or policy affected (per-subject views) |
| `before`, `after` | redacted values; anything over 512 characters is stored as `{sha256, length}` |
| `reason` | required for weakening changes; redacted |
| `request_id`, `links` | `links`: `incident_id`, `approval_id`, `escalation_id`, `alert_id`, `parent_seq` (bulk children) |
| `prev_hash`, `hash` | `hash = SHA-256(canonical(entry without hash) || prev_hash)`; canonical = JSON with sorted keys; the first entry links to 64 zeros |

## Storage mapping

Indexed columns: `ts`, `(session_id, ts)`, `(agent_id, ts)`, `(event_type, ts)`, `(agent_type, ts)`, `(workspace, ts)`, `(tool, ts)`, `(event_type, summary, ts)`, `correlation_id`. `payload` and `labels` are stored as JSON text. `summary` is a short human-readable string (command, path, destination, tool) used for search and top-N views.
