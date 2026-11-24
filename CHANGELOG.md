# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [SemVer](https://semver.org/).

## [Unreleased] - v2.0 M1 Foundations

Builds on v0.1.0 toward v2.0 (`docs/V2_SPEC.md`). Personal mode keeps working unchanged: `/v1` API aliases stay for 12 months, v1 events stay readable, and installed hooks are upgraded automatically.

### Added
- **Event schema v2**: `tenant_id`, `device_id`, `user_id`, `classification`, `decision`, `attack`, and 16 new event types. Schemas now live in `src/core/schema/`. Migration 2 adds columns without rewriting rows; v1 rows are upgraded on read. Ingest accepts v1 and v2, but identity, decision, classification and attack fields are always engine-assigned.
- **Tamper-evident audit log (items 28, 80)**: append-only SHA-256 hash chain in SQLite, enforced by triggers. Covers settings changes (redacted before/after), agent trust, alert triage, integration installs and removals, hook refreshes, retention runs and exports. Item 80 categories, per-subject and bulk (parent/child) entries. Anchors go to a table and to `audit-anchors.jsonl`. The verifier runs daily and on demand, and raises a CRITICAL alert on failure (194k rows/s; projected 8.6 min for 100M rows). Audit page with filters, a verification badge, entry details and JSONL export. CLI: `cortextrace audit verify`, `audit export`.
- **Remote anchor receiver** (`anchor-receiver/`, separate package): `POST /v1/anchors`, per-device hashed tokens, KMS ECC_NIST_P256 signatures, S3 Object Lock in COMPLIANCE mode, rollback protection, `GET /v1/anchors/:device_id`, `GET /v1/keys`. Key rotation only through rotation records signed by the old key (`scripts/rotate-key.ts`); `scripts/provision.ts` prints the key fingerprint to pin. Terraform for Lambda + API Gateway + KMS + S3 + IAM + CloudWatch, with test mode (1-day retention), optional custom domain and mTLS. Endpoint side: `audit.remote_anchor_url`, `remote_anchor_token_file` and the mandatory pinned `remote_anchor_key_sha256` (a URL without a pin is refused; keys are never fetch-and-trust), a random per-installation device id (`device.json`, `cortextrace device-id`), an offline queue with retry, and verification against signed remote anchors.
- **Config conventions**: namespaced keys `api.tcp_enabled`, `api.socket_enabled`, `api.read_enabled`, `audit.*`. Changes that weaken protection need the admin role and a reason (a dialog in the app) and are audited under `protection`. The audit write happens before the change is applied.
- **Locked-down local API and IPC (item 34)**: ingest, read and meta routers on `/api/v2`, with no control actions over HTTP. A user-only Unix socket or named pipe; a headless-only CLI control path (`cortextrace alerts ack`) with a per-run `control.token`. Tokens rotate every launch; hooks read `ingest.header` (curl 7.55 or newer is checked at install). v2 error bodies `{error: {code, message, request_id}}`. Rejected requests are shown in Settings › Security. Every IPC channel has a zod schema from one shared channel list; webviews, new windows, navigation and permission checks are blocked for every web contents.
- Settings › Security tab (interfaces, rejected requests, audit anchoring with device id and key fingerprint, anchor interval marked "applies after restart"), Audit Log page, device id on the About page, `docs/V2_SPEC.md`, `docs/V2_OPEN_QUESTIONS.md`, ADR-8 to ADR-10.

### Changed
- `POST /v1/alerts/:id/acknowledge` and `/reopen` now return 410. Use the desktop app, or `cortextrace alerts ack` with a headless engine.
- Hooks point at `/api/v2/hooks/...` and carry no token. On first start, v0.1 hooks on the default data directory are rewritten (after a backup, audited). Hooks of other data directories are never touched.
- `POST /events` body limit is 1 MB (was 5 MB). OTLP keeps 8 MB on the wire, now accepts gzip and deflate, and caps decompressed bodies at 32 MB (zip-bomb guard); 413 beyond either. Compressed bodies on other routes get 415.
- The headless control token is deleted on stop, on any process exit and at the next start.
- A second engine on an already-served data directory refuses to start.
- Tray "Pause monitoring…" opens the app to ask for a reason; resuming needs none.
- A custom `CORTEXTRACE_HOME` now gets its own Chromium profile and single-instance lock, so e2e runs no longer collide with a running monitor. `CORTEXTRACE_AGENT_HOME` isolates agent-config discovery.

### Fixed
- A literal NUL byte in `stableId()` (which made `schema.ts` look binary to tools) is now written as `\u0000`; ids are unchanged.

## [0.1.0] - 2026-09-17

First public preview.

### Added
- Desktop app for Windows, macOS and Linux: tray, desktop notifications, start at login, pause monitoring, first-run onboarding with a data-source disclosure, light and dark themes.
- Discovery of 23 built-in agent types from process metadata and configuration locations; custom agents via configuration; discovery of unidentified processes that call LLM APIs.
- Collectors: process tree snapshots (Windows/Linux/macOS), per-process network connection metadata, workspace file watching. Each is supervised with isolation and backoff.
- Integrations with one-click install/remove and backups: Claude Code hooks and OpenTelemetry, Cursor hooks, Codex hooks and OpenTelemetry, Gemini CLI telemetry.
- OTLP/HTTP JSON receiver (logs, traces, metrics) and an authenticated local REST API with OpenAPI 3.1.
- Versioned event schema; redaction of secrets; privacy modes for prompts, tool output and command lines.
- SQLite storage with WAL, indexes, retention, integrity checks with automatic recovery, and JSONL/CSV export; optional OTLP export.
- Detection engine: 39 tested rules, policy engine (observe / alert / require approval), heuristics, learned activity baselines, first-seen destinations and MCP servers.
- Explainable risk scores per session and agent across 10 dimensions.
- Alerts with dedupe, suppression, incident grouping, JSONL log and webhook.
- Dashboard: Overview, Live Activity, Threats, Timeline, Agents, Sessions with replay and risk explanation, Relationship graph, Processes, Commands, Files, Tools, Network, MCP, Policies, Analytics, System Health, Settings.
- Synthetic agent generator, unit/integration/API/collector/rule tests, desktop E2E, performance benchmark, CI and release workflows.
