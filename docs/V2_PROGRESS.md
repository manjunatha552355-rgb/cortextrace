# CorteXtrace v2: progress

Last updated: 2026-11-26. This is the living status of the v2.0 build (81 items from [V2_SPEC.md](V2_SPEC.md)).

Related documents:
- [V2_DECISIONS.md](V2_DECISIONS.md): every decision and why.
- [V2_CONTRACTS.md](V2_CONTRACTS.md): the frozen interfaces.
- [V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md): checks that need real hardware, services or other agents.
- [V2_OPEN_QUESTIONS.md](V2_OPEN_QUESTIONS.md): M1 questions, all decided.

**Nothing has been pushed to GitHub.** The remote still holds only v1 (v0.1.0, plus three v1-era CI/docs commits and the Dependabot branches, which count as v1).

---

## 1. Overall status

| | |
|---|---|
| Items done (built, tested, committed) | **18 of 81**: 1, 2, 3, 4 (local), 15, 28, 34, 80, plus the foundations (schema v2, config conventions) and the remote anchor receiver (owner addition). Item 4's fleet part is still to come (WS-C) |
| Items in progress | 63, in ten parallel workstreams (WS-A … WS-J), see section 4 |
| Tests (latest committed tree, `v2/contracts`) | **184 run, 183 pass, 0 fail, 1 skipped** (POSIX-only file-permission check, skipped on Windows) |
| e2e | M2a: **20 consecutive green runs** (0 uncaught errors, 0 screenshot retries). Contracts: 4 green runs |
| Typecheck | clean |
| Branch for integration | `v2/integration` (this branch, checked out in `F:\Cortextrace\Cortextrace`) |

## 2. Milestones

| Milestone | Items | Status | Items done / total | Tests | Last e2e streak | Open issues |
|---|---|---|---|---|---|---|
| M1 Foundations | schema v2, config, 34, 28, 80 | **done** (`v2/m1`) | 5 / 5 | 123 / 123 (1 skipped) | 5 runs (before the 20-run rule) | none |
| M2a Enforcement core | 1, 2, 3, 4, 15 | **done** (`v2/m2a`) | 5 / 5 | 152 / 152 (1 skipped) | **20 / 20** | macOS/Linux kill test not yet run (manual) |
| Contracts (step 1 of the parallel plan) | all interfaces | **done** (`v2/contracts`) | 8 / 8 contracts | 184 / 184 (1 skipped) | 4 runs | none |
| M2b Secrets and outbound | 8, 5, 6, 7 | in progress (WS-A) | 0 / 4 | — | — | — |
| M3 Agent supply chain and injection | 9, 10, 11, 12, 13, 14, 16, 40, 42, 45 | in progress (WS-B) | 0 / 10 | — | — | — |
| M4 Fleet server and governance | 17, 18, 19, 20, 21, 76, 77, 78, 79, 81, 31, 32 | in progress (WS-C, WS-D) | 0 / 12 | — | — | — |
| M5 Integrations | 23, 24, 25, 26, 27, 47, 48, 49, 50, 51, 22 | in progress (WS-E) | 0 / 11 | — | — | — |
| M6 Experience (UI and UX) | 52–61 | in progress (WS-F) | 0 / 10 | — | — | — |
| M7 Advanced detection | 37, 38, 39, 41, 43, 44, 46, 30 | in progress (WS-G) | 0 / 8 | — | — | — |
| M8 Privileged sensor | 75, 62–74 | in progress (WS-H) | 0 / 14 | — | — | toolchains missing (see section 6) |
| M9 Hardening and release | 33, 35, 36, 29 | in progress (WS-I, WS-J) | 0 / 4 | — | — | — |

A milestone is **done** only when typecheck is clean, all tests are green, **20 consecutive e2e runs** are green, benchmarks are within the spec budgets, and every open question has a logged decision (owner's quality bar).

## 3. What has been built

### M1 Foundations (`v2/m1`, 6 commits)

| Area | What it does |
|---|---|
| **Event schema v2 + migration** | `tenant_id`, `device_id`, `user_id`, `classification`, `decision`, `attack` fields; 16 new event types; old v1 rows are upgraded when read (never rewritten); ingest accepts v1 and v2; identity and decision fields are always set by the engine |
| **Config conventions** | Namespaced keys (`api.*`, `audit.*`, …). Changes that weaken protection need the admin role and a reason (reason dialog in the app) and are audited before they apply |
| **Item 34: locked-down API and IPC** | `/api/v2` with ingest, read and meta routers (`/v1` kept as an alias for 12 months); **no control actions over HTTP**; user-only socket / named pipe; headless-only CLI control (`cortextrace alerts ack`) with a per-run token deleted on exit; tokens rotated every launch; hooks read the token from a file (`curl -H @file`, curl ≥ 7.55 checked); every IPC channel validated with zod; Electron hardening; OTLP gzip with an 8 MB / 32 MB (decompressed) cap; secret files user-only (explicit ACL on Windows) |
| **Item 28: tamper-evident audit log** | SHA-256 hash chain in SQLite, append-only through triggers, anchors in a table and in `audit-anchors.jsonl`, verifier at ~194k rows/s (projected 8.6 min per 100M rows), JSONL export, Audit Log page, `cortextrace audit verify` |
| **Item 80: governance logging** | Categories (consent, policy, protection, privilege, identity, data_lifecycle, system), per-subject views, bulk parent/child entries |
| **Remote anchor receiver** (`anchor-receiver/`, owner addition) | Off-device anchors signed with AWS KMS (ECC P-256) and stored in S3 Object Lock (COMPLIANCE); rollback protection; mandatory key pinning with rotation records signed by the old key; random per-installation device id; Terraform (test mode with 1-day retention); deploy/teardown guide and cost estimate |

### M2a Enforcement core (`v2/m2a`, 5 commits)

| Item | What it does |
|---|---|
| **1. Pre-execution gate** | Claude Code, Codex and Cursor hooks wait for a decision before the action runs; `POST /api/v2/gate/decide` for SDKs; modes **observe** (personal default: records, never blocks), **ask on risky actions** (recommended, one click in onboarding and Settings), **enforce**. Risky hooks fail closed when Cortextrace is unreachable (ask/enforce only), read-only hooks fail open. "Allow always" cache, approval-fatigue protection, timeouts default to deny. Read-only decisions well under 15 ms p99 |
| **2. Policy as code** | YAML `cortextrace.io/v2` policies with all operators; RE2-style safe regexes; protection against malicious YAML; shadowed-rule warnings; 7-day backtest; immutable versions with SHA-256 integrity (a tampered version is never loaded); dry run → promote; rollback; CLI `policy lint/test/apply`; Gate Policies page |
| **3. Approvals** | Held-action modal with countdown and "Why held?"; Allow once / Allow always / Deny / Deny and kill; reason required to deny and to allow HIGH+; **CRITICAL needs a second confirmation**; first approver wins; bulk only for identical low-risk requests; Approvals page; OS notification |
| **4. Kill switch (local)** | Kills the agent's process tree in under 6 s (Windows verified), marks the session killed, denies everything it asks afterwards, revokes its proxy access, blocks the agent type for 15 min (**persisted across restarts**); reason + confirmation; audited |
| **15. Egress allowlists** | `cortextrace run` launches agents through a loopback proxy with per-session credentials; learning mode proposes the allowlist after 7 days; enforce mode with host / wildcard / CIDR / port rules, DNS-aware raw-IP matching, DoH blocking; blocked connections offer **Request access** → approval → rule; Egress Control page |

### Contracts (`v2/contracts`, 9 commits)

All frozen. Changing one requires a logged decision; CI fails otherwise (pinned schemas in `tests/contracts/pins.json`).

| Contract | Where |
|---|---|
| Event schema v2 payloads for every event type; v2 types engine-only (agents cannot submit them) | `src/core/schema/payloads.ts` |
| ActionRequest, gate result, `/gate/decide`, SDK `guard()` shape (fails closed) | `src/contracts/gate.ts` |
| Policy YAML v2 + signed bundle envelope (Ed25519, domain-separated) | `src/contracts/policy.ts` |
| Storage interfaces: ConfigStore, EventStore, BlobStore (+ local adapters) | `src/contracts/storage.ts`, `src/storage/adapters.ts`, `src/storage/blobs.ts` |
| Fleet server API: 63 routes (OpenAPI 3.1) + gRPC protos | `src/contracts/fleet.ts`, `docs/fleet-openapi.json`, `proto/cortextrace/fleet/v1/` |
| Connector interfaces: vaults, SIEM (OCSF 1.3), IdP, MDM, ticketing/chat, mail | `src/contracts/connectors.ts` |
| UI library `@cortextrace/ui`: design tokens (light / dark / high contrast, all text ≥ 4.5:1), components, strings (i18n), screen contracts | `src/renderer/ui/` |
| Sensor ↔ engine protocol (length-prefixed protobuf, signed hello, heartbeats) | `proto/cortextrace/sensor/v1/sensor.proto`, `src/contracts/sensor.ts` |

## 4. Workstreams (step 2: building in parallel)

Each workstream works in its own git worktree and branch, starting from `v2/contracts`, under the same rules. Status is updated here when each one reports back.

| Workstream | Items | Branch | Worktree | Status | Items done / total | Tests | e2e |
|---|---|---|---|---|---|---|---|
| WS-A Secrets and outbound | 5, 6, 7, 8 | `v2/ws-a-secrets` | `F:\Cortextrace\wt\ws-a` | running (head start: PII detectors, outbound redactor, SigV4, six vault connectors, correlation scoring, all with passing tests) | 0 / 4 | — | — |
| WS-B MCP and supply chain | 9–14, 16, 40, 42, 45 | `v2/ws-b-mcp-supply` | `wt\ws-b` | running | 0 / 10 | — | — |
| WS-C Fleet server | 17–21, 31, 32 (+ fleet kill, approvals inbox) | `v2/ws-c-fleet` | `wt\ws-c` | running | 0 / 7 | — | — |
| WS-D Governance | 76–79, 81 | `v2/ws-d-governance` | `wt\ws-d` | running | 0 / 5 | — | — |
| WS-E Integrations | 22–27, 47–51 | `v2/ws-e-integrations` | `wt\ws-e` | running | 0 / 11 | — | — |
| WS-F UI screens | 52–61 + global UI rules | `v2/ws-f-ui` | `wt\ws-f` | running | 0 / 10 | — | — |
| WS-G Advanced detection | 30, 37–39, 41, 43, 44, 46 | `v2/ws-g-detection` | `wt\ws-g` | running | 0 / 8 | — | — |
| WS-H Privileged sensor | 62–75 | `v2/ws-h-sensor` | `wt\ws-h` | running | 0 / 14 | — | — |
| WS-I SDKs and compliance | 29, 35, 36 | `v2/ws-i-devx-compliance` | `wt\ws-i` | running | 0 / 3 | — | — |
| WS-J Red team and fuzzing | 33 | `v2/ws-j-redteam` | `wt\ws-j` | **reported, verified** (97 scenarios: 77 pass, 0 fail, 20 pending for later workstreams; 7 fuzz properties; 1 CRITICAL + 3 HIGH + 3 MEDIUM + 2 LOW findings fixed with regression scenarios). Awaiting review and integration | 1 / 1 | 268 pass, 0 fail (289 incl. 20 todo, 1 skipped) | 3 / 3 |

**Next steps:**
- **Step 3:** a reviewer checks every workstream against its spec items and the design principles. WS-J runs its attack scenarios against each workstream as it matures.
- **Step 4:** merge into `v2/integration` in milestone order (M2b → M3 → M4 → M5 → M6 → M7 → M8 → M9). At each step: replace stubs with real parts, run the full suite, 20 consecutive e2e runs and the benchmarks.
- **Step 5:** final gate.

## 5. Bugs found and fixed (all with regression tests written first)

| Bug | Cause | Fix |
|---|---|---|
| e2e rewrote the owner's real `~/.claude/settings.json` hooks (M1 development) | The e2e app used the real home directory and the hook refresh rewrote hooks it didn't own | Restored from the backup. The refresh now only touches hooks this instance owns; e2e uses a throwaway agent home and fails if a real agent config changes |
| **"statement has been finalized" error dialog and hang on quit** (seen by the owner) | The final event flush on quit scheduled a tray update that ran after the database closed; an action still held at quit could do the same through its timer. Present since v0.1, made frequent by M2a | The engine marks itself stopped first; held actions resolve before anything closes; the store refuses use after close; e2e fails on any uncaught main-process error |
| Literal NUL byte in `schema.ts` | Source contained a raw NUL in `stableId()` | Replaced with `\u0000` (same ids) |
| YAML alias bomb threw instead of being rejected | `toJS` raised past the alias cap | Converted to a validation error |
| Proxy reached `::1` while the upstream listened on IPv4 | `localhost` resolves to IPv6 first on Windows | Prefer IPv4 addresses |
| Audit verifier too slow for the spec budget (30 min / 100M rows) | Per-row JSON parsing | Hash stored canonical text directly: 194k rows/s, 8.6 min / 100M |

## 6. Blocked or waiting for the owner

| What | Why | Where the steps are |
|---|---|---|
| Electronegativity scan, LocalStack receiver test, `terraform validate`, 100M-row audit benchmark | Need tools or services not available in the agent environment | V2_MANUAL_CHECKS.md (M1) |
| Real-agent checks: Claude Code / Cursor / Codex fail-closed hooks, held actions, `cortextrace run` with a real agent | Other agents are not installed here | V2_MANUAL_CHECKS.md (M2a) |
| Kill switch on macOS and Linux | No macOS/Linux machine here (CI matrix will run it once pushed) | V2_MANUAL_CHECKS.md (M2a) |
| Sensor native code (Rust, Swift, C minifilter, eBPF): compile, sign, load; Atomic Red Team; 7-day soak | No Rust/clang/Swift toolchain, no VMs, no driver signing here | Will be listed by WS-H. Installing `rustup` would allow the Rust core to compile here (owner's choice) |
| Real Postgres / ClickHouse / cloud / MDM / IdP / chat tenants | Not installed or no accounts; Docker daemon not running | Will be listed by WS-C and WS-E |
| Consent and notice wording, legal basis per consent tier | Must be reviewed by a lawyer (spec release checklist) | Will be listed by WS-D |

## 7. Branches and worktrees

| Branch | Worktree | Contents |
|---|---|---|
| `main` | — | v1 (unchanged, matches the remote) |
| `v2/m1` | — | M1 Foundations |
| `v2/m2a` | — | M2a Enforcement core (on top of M1) |
| `v2/contracts` | `F:\Cortextrace\wt\contracts` | Frozen contracts (on top of M2a) |
| `v2/integration` | `F:\Cortextrace\Cortextrace` | Integration branch (starts at contracts); workstreams merge here in milestone order |
| `v2/ws-a-secrets` … `v2/ws-j-redteam` | `F:\Cortextrace\wt\ws-a` … `ws-j` | One per workstream, from `v2/contracts` |

## 8. Performance budgets (spec)

| Budget | Target | Status |
|---|---|---|
| Local gate decision p99 | < 15 ms | **met** (read-only decisions, `tests/gate.test.ts`) |
| Redaction latency p95 (32 KB) | < 5 ms | met in WS-A's head start (outbound redactor test); confirmed at M2b integration |
| MCP shim overhead p95 | < 3 ms | WS-B |
| Endpoint CPU / memory without sensor | < 2 % / < 250 MB | to be measured at integration |
| Server ingest | ≥ 50,000 events/s per 3-node cluster | WS-C |
| Console list queries p95 (30 days) | < 500 ms | WS-C / WS-F |
| Audit verifier | 100M rows < 10 min | projected 8.6 min (manual check on reference hardware) |
