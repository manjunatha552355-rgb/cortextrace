# v2 decisions log

Every decision taken while building v2, with who decided it and why. Owner decisions came from the project owner; agent decisions were made during implementation under the standing rules (secure by default, fail closed for risky actions, no control actions over local HTTP, no new dependency without a reason, personal mode stays unprivileged). Agent decisions that would weaken security, break v1 users, add a paid service or contradict the spec are escalated to the owner instead.

Spec ambiguities for M1 are in [V2_OPEN_QUESTIONS.md](V2_OPEN_QUESTIONS.md) (all decided).

## M1 Foundations

| # | Decision | By | Rationale |
|---|---|---|---|
| M1-D1 | Read routes stay on HTTP behind the API token; `api.read_enabled` (default on) turns them off | owner | headless and CLI users need them; locked-down setups can disable |
| M1-D2 | Keep `config.json`; YAML arrives with M2 policies | owner | no dependency for a format change |
| M1-D3 | Local signing of chain heads and fleet-locked settings deferred to M4 | owner | a key next to the data proves nothing; no fleet yet |
| M1-A1 | Headless-only CLI control path (`alerts ack`) on the user-only socket with a per-run token, deleted on exit | owner | headless users lost the HTTP ack route |
| M1-A2 | Remote anchor receiver with KMS signing and S3 Object Lock; mandatory key pinning; rotation only via records signed by the old key; random per-installation device id | owner | real tamper evidence against a same-user attacker |
| M1-A3 | Secret files get an explicit user-only DACL on Windows (by SID), mode 0600 on POSIX | owner | not relying on inheritance |

## M2 (plan decisions, approved by the owner)

| # | Decision | Notes |
|---|---|---|
| M2-D1 | Control actions (kill, policy writes, rule changes, token revoke) go through IPC and the headless control socket; only `gate/decide`, `egress/sessions` (and in M2b `broker/request`) are agent-facing HTTP | item 34 |
| M2-D2 | Fail closed through split hook matchers and `curl … \|\| exit 2`, no helper binary | owner added: auto-upgrade backs up configs, touches only Cortextrace entries, audits each rewrite |
| M2-D3 | Headless engines have no local approver: held asks resolve to `default_on_timeout` immediately | the CLI must never be able to approve: an agent could read `control.token` |
| M2-D4 | Regex safety via a checked RE2-style subset, no new dependency | |
| M2-D5 | Policies load only from the database; `policy.dir` defaults to `<data dir>/policies` for authoring | an agent running as the user could edit live files |
| M2-D6 | v1 `config.policies` stay detection policies; `require_approval` keeps asking through the agent's own prompt | v1 compatibility |
| M2-D7 | Self-approval `all` in personal mode, `low_only` managed; **CRITICAL needs a reason and a second confirmation** (owner addition) | |
| M2-D8 | Reversible redaction built in M2b, default off until the streamed-response tests pass | |
| M2-D9 | `@peculiar/x509` for the opt-in local CA; **Name Constraints limited to the allowlisted LLM/redaction hosts; on Linux with the `basic_text` safeStorage backend the CA key goes to the ACL'd 0600 file with a visible warning** (owner additions) | M2b |
| M2-D10 | AWS SigV4 written by hand, tested against the published vectors | M2b |
| M2-D11 | Split into M2a (1, 2, 3, 4, 15) and M2b (8, 5, 6, 7) | |
| M2-A1 | THREAT_MODEL states that secrets injected with `cortextrace run --secret` are readable by other same-user processes; the Secrets UI labels static secrets "lease only, not revocable" | owner, M2b |
| M2-A2 | Broker caller check needs the per-session credential as well as the PID check | owner, M2b |
| M2-A3 | Personal default stays `observe`; first run and Settings recommend `ask_on_risky` with a one-click switch | owner |

## M2a implementation decisions (agent)

| # | Decision | Rationale |
|---|---|---|
| M2a-1 | Gate modes: `observe` never blocks (records `would_decision` as if `ask_on_risky`); `ask_on_risky` holds risky actions with HIGH/CRITICAL findings; `enforce` denies CRITICAL and holds risky HIGH/MEDIUM. Gate policies in `enforce` mode apply in every gate mode | spec item 1 config + secure by default without breaking personal mode |
| M2a-2 | Final decision = most restrictive of the winning enforce policy and the rule-based decision. A policy `allow` does not silence a rule finding; exceptions go through `detection.disabled_rules` (audited, reason required) | secure by default; spec silent on policy-vs-rule precedence |
| M2a-3 | In `observe` mode hooks stay fail-open, exactly as v0.1; the fail-closed fallback is installed only in `ask_on_risky`/`enforce`, and hooks are rewritten automatically (backup, audited) when the mode changes | otherwise quitting Cortextrace would block every v1 user's agents (breaks v1); nothing is enforced in observe anyway |
| M2a-4 | Exit code 2 is the blocking code for Claude Code, Codex and Cursor hooks; Cursor's behaviour is listed in V2_MANUAL_CHECKS.md for verification on a real install | cross-shell, no JSON quoting |
| M2a-5 | Only pre-execution hooks wait for the gate (hold = `gate.timeout_s`); agent-side hook timeout = hold + 15 s, curl `-m` = hold + 5 s, so our timeout always fires first | item 1 edge case |
| M2a-6 | "Allow always" is not offered for HIGH or CRITICAL actions | a cached allow for a high-risk action defeats the gate; spec silent |
| M2a-7 | A reason is required for every deny and for approving HIGH/CRITICAL (spec item 3); the modal asks for it inline | spec |
| M2a-8 | `gate_decision` events are emitted for every decision except quiet allows in observe mode (no findings, no policy) | event volume; every decision is still a `gate_decisions` row |
| M2a-9 | Kill needs a reason and an explicit confirmation; hook-only sessions are matched to process roots by agent type and working directory (soft kill when none is found); respawn block is persisted in the kv table (survives restarts) | spec item 4; exact pid mapping comes with the sensor (M8) |
| M2a-10 | Egress mode is global (`egress.mode`), rules are per agent; proxied connections are never held: an `ask` is a block with "Request access"; approving adds an allow rule (source `approval`) | a proxy cannot hold a TCP tunnel for minutes |
| M2a-11 | Adding an egress allow rule or removing a deny rule is a weakening change (admin + reason, audited) | principle 5 |
| M2a-12 | The learning period starts with the first proxied session; after `egress.learn_days` the Egress Control page prompts to enforce | spec "learn for 7 days then prompt" |
| M2a-13 | Proxy decides HTTPS on the CONNECT host without TLS interception; upstream prefers IPv4 | certificate-pinning agents keep working; interception is opt-in in M2b |
| M2a-14 | Local approvals only in M2a: escalation tiers, ask-info, delegation, console inbox and chat approvals come with M4/M5 | they need routing and identities |
| M2a-15 | List-screen CSV/JSON export, saved views and virtual scroll for the new screens follow the global UI rules in M6 | M6 owns the global UI rules |
| M2a-16 | YAML parsing caps alias expansion (`maxAliasCount: 50`) and refuses unknown fields (strict schema) | billion-laughs and tag-injection guards |
| M2a-17 | `yaml` (ISC, zero dependencies) is the only new runtime dependency in M2a | approved in M2-D5/ADR-10 |
| M2a-19 | Gated actions are never evaluated on truncated data: any field over its limit (payload strings > 4096, arrays > 500, nesting > 12, ids over the schema limits, action target > 4096) labels the event `truncated`; on a gated hook that is a deny in ask/enforce plus a HIGH `gate.oversized_field` alert in every mode (observe still never blocks). Events that fail validation on a gated hook are denied. Hook payloads carry file sizes, not contents, so ordinary writes are unaffected; an MCP call with a string argument over 4096 characters is denied | owner's instruction after the red-team finding RT-GATE-02/03/04: a padded command must not be decided on its safe prefix; truncation only for storage and display |
| M2a-20 | The WS-J red-team fixes that touch M1/M2a code are backported to `v2/m2a` with regression tests (`tests/redteam-backport.test.ts`) and flow to `v2/contracts` and every workstream branch | the bugs existed in M2a; fixing them only on the red-team branch would leave every other branch vulnerable |
| M2a-18 | Shutdown order: `engine.stopped` → gate resolves held actions (recorded) → flush → close; the store throws "store is closed" after close; desktop timers check `stopped`. Listener close is bounded at 5 s and the desktop quit at 15 s as a safety net only | root cause of the e2e quit hang (owner rule: fix root causes, timeouts only as a net) |

## Contracts (STEP 1, frozen interfaces for the parallel workstreams)

Contracts are listed in [V2_CONTRACTS.md](V2_CONTRACTS.md). From here on, changing any of them needs a new entry in this table and an update to every affected workstream.

| # | Decision | Rationale |
|---|---|---|
| C-1 | Contracts that already had a home stay there (`src/core/schema/`, `src/gate/`, `src/api/`, `src/main/channels.ts`); new ones go in `src/contracts/`; `src/contracts/index.ts` re-exports all of them | adopt, do not reinvent; one import path for workstreams |
| C-2 | Three event types added: `integrity_failed` (item 31), `browser_action` (item 43), `removable_media` (item 66) | named in those items' Data parts but missing from the v2 type list; additive, no `event_version` bump |
| C-3 | Every v2 event type is engine-only: `POST /api/v2/events` (and `/v1/events`) refuses them with 422. The 27 v1 types are accepted exactly as before | an agent must not forge a `gate_decision`, `consent_given`, `device_action` or `secret_issued`; v1 clients never sent these types, so nothing breaks |
| C-4 | Payload contract per event type in `src/core/schema/payloads.ts`: v1 types loose (known keys typed, adapter keys allowed), v2 types strict (unknown keys refused). Detection types (`exfil_correlation`, `prompt_injection`, `anomaly`, `email_exfil`) travel as `security_detection` payload `detection_type` + `details` until WS-G adds detection columns | v1 ingest compatibility; strict v2 payloads stop a producer from slipping a raw value into an event (secrets only as fingerprints) |
| C-5 | `ActionRequest`, `GateResult` and `POST /api/v2/gate/decide` are frozen as built in M2a. `DecidedBy` becomes a const list (`DECIDED_BY`); `gateResultSchema` mirrors `GateResult` with a compile-time equality check | adopt the existing contract; the zod mirror lets SDKs and tests validate responses |
| C-6 | SDK `guard()` resolves only on `allow`; `deny`, a v1-style `ask` and an unreachable engine (default `fail_mode: closed`) throw `ActionDenied`. Read-only kinds fail open, as hooks do. `fail_mode: open` must be explicit | item 35 "fail_closed for guards by default"; an SDK has no permission prompt of its own, so `ask` cannot mean allow |
| C-7 | One signed envelope for everything the server tells an endpoint to do (bundles, commands, approval verdicts): base64 canonical JSON payload, SHA-256 content address, Ed25519 over `cortextrace/<payload_type>/v1\n` + payload | domain separation stops a signed command being replayed as a bundle; canonical JSON reuses the audit-chain canonicaliser |
| C-8 | The bundle contract types the cross-cutting parts (policies with sha256, settings + locked keys, notice, privileged mode, monotonic `sequence`, scope, priority); sections owned by later workstreams (egress rules, app rules, DLP rules, ...) are named now and carry their own `schema_version` | rollback protection and signed notices are needed by WS-C/WS-D now; item schemas of later sections are their owners' to define without reopening the bundle |
| C-9 | Freeze guard: `tests/contracts/frozen.test.ts` pins a digest of the JSON Schema of every frozen zod schema (`tests/contracts/pins.json`); re-pinning needs `UPDATE_CONTRACT_PINS=1` and a decision id | makes an unlogged contract change fail CI |
| C-10 | `ConfigStore`, `EventStore`, `BlobStore` live in `src/contracts/storage.ts` (the spec's `server/storage/` will import them). Methods return `T \| Promise<T>`; tenant scoping is bound into the store instance, never a parameter. The local classes conform through thin adapters (`src/storage/adapters.ts`) and a new `FileBlobStore` (`src/storage/blobs.ts`); the engine keeps using the classes directly | one interface both SQLite and Postgres/ClickHouse/object storage can implement without behaviour change; a forgotten tenant filter becomes impossible by construction |
| C-11 | `ConfigStore` covers what exists today (settings, policy versions, audit chain, kv). Approvals, consents, devices and the other server tables are added to it by their workstreams with a logged decision | no speculative methods; each owner defines its records |
| C-12 | The local `FileBlobStore` reports `worm: false`; WORM (object lock) is a server/anchor-receiver property callers must check | a user-level process cannot stop the same user deleting files; claiming WORM locally would be false assurance |
| C-13 | The fleet API is one route table (`FLEET_ROUTES` in `src/contracts/fleet.ts`) with a zod schema for every query, body and response; the OpenAPI 3.1 document is generated from it (`src/contracts/fleet-openapi.ts`, `npm run contracts:gen` writes `docs/fleet-openapi.json`, a test fails when it is stale) | document, server validation and endpoint client cannot drift |
| C-14 | Device-side routes live under `/v2/devices/self/...`, are mTLS-only, and take tenant and device id from the certificate; request bodies have no `tenant_id`/`device_id` (strict schemas refuse them). Ids of another tenant answer 404 | identity fields are never accepted from the caller (security rule); item 20 isolation test expects 404 |
| C-15 | `Idempotency-Key` is required on every write except read-like POSTs (`policies/{id}/test`, `query`, `audit/verify`, `switch-tenant`) and third-party callers that cannot send it (OIDC redirects, `ci/token-exchange`, provider callbacks), where it is optional. Same key + same body replays the first response; same key + different body is 409 `idempotency_conflict`; keys kept 24 h. For ingest the key is the `batch_id` | spec "writes accept an Idempotency-Key"; at-least-once ingest needs it |
| C-16 | Ingest accepts `Content-Encoding: gzip` and `zstd`: 1 MB on the wire, 8 MB decoded, 5000 events per batch, plus a per-device `device_seq` for gap detection | the owner brief says gzip, spec item 17 says zstd; accepting both contradicts neither. Same decoded cap as local OTLP keeps one rule |
| C-17 | Approve/deny, command second approval and device actions are `user`-only (never API keys); commands, device actions, tenant creation, API keys and role bindings need step-up auth (`x-step-up`); wipe types need a second approver who is not the issuer, isolate and wipes a typed confirmation | items 4, 19, 69 (separation of duties, principle 8) |
| C-18 | gRPC services (`EventStream.Push` bidirectional, `PolicyService.Watch`, `CommandService.Watch`, `DeviceService`, `GovernanceService`) carry bodies that already have a zod schema as `JsonBody` (schema id + encoding + bytes) instead of duplicating them as proto messages; signed envelopes and small control messages are native proto | one schema per body; the HTTPS fallback and gRPC validate with the same zod schema |
| C-19 | Signed approval verdicts travel on `CommandService.Watch` next to commands (`payload_type: approval_verdict`), bound to approval id, device id, tenant and a nonce | an endpoint must not act on an unsigned "approved" from anything but the server; reuses the command channel and its replay protection |
| C-20 | Connector configs never contain credentials: secrets are named by `credential_ref` (`keychain:`, `kms:` or `env:` prefix) and stored in the OS keychain or the server's envelope-encrypted store. Config schemas are strict, so an inline `password`/`token` field is refused | item 6 "connector credentials are the crown jewels"; configs are stored, audited and displayed |
| C-21 | `VaultConnector` and `SecretValue` adopted exactly as specified by the owner; `SecretValue.value` is a `Buffer` the caller zeroes after delivery | spec item 5 security (zero buffers) |
| C-22 | OCSF 1.3 class per event type is a frozen table (`OCSF_CLASS_FOR_EVENT`); consent, policy, MCP inventory and device actions map to Entity Management, gate and secret events to API Activity, canary and integrity failures to Detection Finding; Cortextrace-only fields go in `unmapped` under `cortextrace.` | item 23 names the classes for the main types; the rest follow the closest OCSF class so every type exports |
| C-23 | Inbound callbacks are verified by the channel (`verifyCallback`, null on failure, 300 s replay window); approval buttons also carry single-use tokens bound to the approver, and the server re-checks the clicking user's role before acting | items 3 and 26 security |
| C-24 | Mail connectors expose metadata only (hashes, domains, auth results); content is reachable only inside `scan(id, fn)` in memory | items 47 and 67: no mail bodies stored |
| C-25 | `@cortextrace/ui` is `src/renderer/ui/`: `tokens.ts` (typed source of truth), generated `tokens.css`, `components.css` (shared component styles moved out of `styles.css`), `components.tsx` (Card, Stat, SevBadge, SeverityLabel, RiskMeter, Segmented, SearchInput, Switch, Empty, Drawer, VirtualList, Icon, Logo), `strings.ts` (i18n), `contracts.ts` (props). Desktop-only pieces (IPC `mutate`, `ReasonHost`, `EventInspector`, `AgentChip`) stay in `src/renderer/ui.tsx`, which re-exports the library so every existing import works | the console can import the library without Electron or IPC; no screen changes |
| C-26 | Contrast fixes required by WCAG 2.2 AA (4.5:1, measured by the token test): `text-3` darkened in light (#898781 to #6b6a65, was 3.2:1) and lightened in dark (to #9c9a93, was 4.2:1); new roles `accent-text`, `sev-*-text`, `on-critical`, `accent-strong` + `on-accent` replace places where a severity or accent fill colour was used as text (badges, lint, deny buttons) or under white text (primary button was 4.4:1 light, 3.6:1 dark). All other values unchanged | spec global UI rules; smallest change that passes, no redesign |
| C-27 | High-contrast theme applies with `data-theme="high-contrast"` or the OS `prefers-contrast: more` when no theme is forced; adding it to the Settings theme picker (`ui.theme`) is left to WS-F | themes follow the OS by default; the picker is a screen change |
| C-28 | Global UI rule components (list screen, entity detail tabs, three-line alert, screen states, confirmation dialog with impact, typed confirmation and mandatory reason) are frozen as prop types in `src/renderer/ui/contracts.ts`; WS-F implements them | contract now, screens later, as instructed |
| C-29 | Sensor channel: a root/LocalSystem-owned Unix socket or named pipe, 4-byte big-endian length-prefixed protobuf `Frame`s (max 4 MiB), per-direction gap-free `seq`, major version negotiated in Hello/HelloAck | spec items 62 and 75 (Rust sensor, local authenticated channel); length prefix keeps the Rust and TypeScript decoders trivial |
| C-30 | Mutual auth = OS peer verification both ways (peer credentials + publisher signature of the binary) plus an Ed25519 hello signed by the sensor install key over both nonces and the engine pid. The sensor never trusts the user-level engine for privilege: activation needs a fleet-signed bundle with `privileged_mode` plus the user's device-signed consent record; every enforcement command needs a fleet-signed command envelope or a rule of the applied signed bundle; isolate, release and restore need a fleet-signed command | the engine runs as the user, so any engine secret is readable by that user's agents; a compromised agent must not be able to isolate, unblock or restore through the sensor |
| C-31 | Sensor telemetry messages mirror the `sensor_event` payload subtypes field for field (and `usb` mirrors `removable_media`); fixed vocabularies are strings carrying exactly the zod enum values; control-plane vocabularies are proto enums whose value names the zod mirror uses verbatim. A test fails on any proto/zod drift | one vocabulary for sensor wire, engine events and SIEM export |
| C-32 | Until a `PrivilegedActivation` is accepted the sensor answers only Hello, Heartbeat and CapabilityReport and collects nothing; three missed sensor heartbeats (15 s) make the engine raise `protection_disabled` with route `heartbeat_lost` | items 75 and 76 (notice before any privileged collection) and 79 |


## WS-D governance, consent and data lifecycle

| # | Decision | Rationale |
|---|---|---|
| WSD-1 | `consent.device_mode` (personal, managed, work_profile, headless) decides gating; personal stays v1 and never gates collection | personal mode unprivileged and unchanged |
| WSD-2 | Before acknowledgement only `consent_given`, `consent_withdrawn` and `protection_disabled` events are recorded; collectors do not run | item 76 acceptance |
| WSD-3 | Consent records are rows in `ws_d_consents` (append-only trigger) with one audit entry in the same transaction, signed by a device Ed25519 key | item 77: provable and offline verifiable |
| WSD-4 | Device keys live in Electron safeStorage when available, else a user-only file | same class as other local secrets; no new dependency |
| WSD-5 | Withdrawal has no HTTP route (always 403 `consent_ui_only`); desktop IPC only, one change per 10 minutes, refusals audited | item 78: no agent or script may withdraw |
| WSD-6 | Giving consent over HTTP only on a headless engine over the control socket, by an admin, with a reason (`admin_on_behalf`) | item 76 service-account edge case |
| WSD-7 | Restricted mode = collection off, gate allows read-only actions and denies risky ones | item 78.3, fail closed |
| WSD-8 | Withdrawing content capture anonymises prompt and output text since consent unless a legal hold applies (audited as `data.deletion_paused`) | items 78.2 and 81 |
| WSD-9 | Escalation routing is a pure function shared with the fleet server; the IdP manager is resolved server side | manager field exists only on the server (item 25) |
| WSD-10 | System-caused failures notify IT only and group into one record per trigger per hour | item 79 edge case |
| WSD-11 | Personal-mode devices never escalate | the device belongs to the user; v1 |
| WSD-12 | Escalation messages use the frozen `AlertMessage` through `NotificationChannel`; delivery failure never loses the record | connectors contract; fair process |
| WSD-13 | Backup = `VACUUM INTO` snapshot plus anchors and config, gzip, AES-256-GCM, data key wrapped by the device key and optionally an RSA recovery key | recovery after device loss |
| WSD-14 | No human role may delete a backup; only the retention job, never under a hold; refusal audited | item 81 separation of duties |
| WSD-15 | Restore drill runs in a temp directory and verifies the audit chain with backed-up anchors | item 81.4 |
| WSD-16 | Audit retention is a signed cut in `ws_d_audit_cuts` (append-only); the verifier accepts a prefix gap only behind a valid cut | Q7 |
| WSD-17 | Backup schedule `auto` = daily on managed devices, off in personal mode | v1 users see no change |
| WSD-18 | Fleet delivery uses a persistent outbox with idempotency keys validated against frozen route bodies | offline withdrawal must sync |
| WSD-19 | Governance UI strings live in `pages/governance-strings.ts` (en complete, hi and kn for the consent screen) | avoids conflicts in the shared catalogue |
| WSD-20 | Default English notice is a labelled draft (`legal_review: pending`) shown with a banner until reviewed organisation text arrives | lawyer review before GA |
| WSD-21 | Escalation acknowledge and resolve, holds and backup actions are desktop IPC only; HTTP has read routes only | no control over local HTTP |
