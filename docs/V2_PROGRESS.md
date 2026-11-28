# CorteXtrace v2: progress

Last updated: 2026-11-28, 10:15 IST. This is the living status of the v2.0 build (81 items from [V2_SPEC.md](V2_SPEC.md)).

Related documents:
- [V2_DECISIONS.md](V2_DECISIONS.md): every decision and why.
- [V2_CONTRACTS.md](V2_CONTRACTS.md): the frozen interfaces.
- [V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md): checks that need real hardware, services or other agents.
- [V2_OPEN_QUESTIONS.md](V2_OPEN_QUESTIONS.md): M1 questions, all decided.

**Nothing has been pushed to GitHub.** The remote still holds only v1 (v0.1.0, plus three v1-era CI/docs commits and the Dependabot branches, which count as v1).

---

## 0. Status at a glance (2026-11-28, 10:15 IST)

**Done**
- **13 of 81 spec items**: 1, 2, 3, 4, 5, 6, 7, 8, 15, 28, 33, 34, 80.
- Milestones through the quality gate: M1, M2a, **M2b** (20 / 20 e2e on `v2/integration`, 248 tests, latency budgets met).
- Security backport of the red-team findings into `v2/m2a`, `v2/contracts`, `v2/integration`; all workstream branches rebased onto it (`v2/m2a` 20 / 20 e2e afterwards).
- Workstreams reported and verified: **all 10** (WS-A … WS-J; WS-C with gaps, second pass running).
- Flaky timing tests fixed (INT-1): all latency budgets (gate, redaction, MCP shim) now run alone in `npm run bench:budgets`.

**In progress now**
- **M3 gate on `v2/integration`**: 10 / 20 e2e green so far (restarted 09:58). WS-B merged (conflicts resolved keeping both workstreams); typecheck clean, 286 tests (285 pass, 0 fail, 1 skipped); budgets met (gate p99 0.9 ms / 15, redaction p95 1.0 ms / 5, MCP shim p95 0.02 ms / 3); 20-run e2e streak: first attempt 7 / 7 green, then the laptop lid was closed (event log 22:52, "Button or Lid"); restarted 2026-11-28 09:58.
- WS-H (sensor) reported and verified 2026-11-28 10:00.
- WS-I (SDKs and compliance) and the **WS-B follow-up** (registry TLS pinning, spec item 12: pinned CA keys, fail closed, HIGH alert, 244 / 245 tests) reported and verified 10:10. The pinning commit merges into `v2/integration` after the M3 gate and is covered by the M4 gate.
- Agents (Sonnet): **WS-C second pass** (15 commits so far: offline buffer, retention archive, …) and **WS-F follow-up** (restore bulk approvals for identical low-risk requests per item 3; move page text into strings.ts with a guard test) (offline buffer, duplicate-certificate and clock-skew checks, Compose and Helm, SCIM, break-glass, custom roles, retention archive, user-space integrity watchdog).

**Planned next, in order**
1. M3 gate passes → items 9–14, 16, 40, 42, 45 done.
2. Merge WS-C + WS-D (M4) once the WS-C second pass reports. Contract change requests to decide and log: WS-C uninstall-token routes, bundle long-poll, role CRUD; WS-I WSI-CR1 (`rule_pack`, `evidence_pack` signed payload types). All are additive (no weakening).
3. M5 (WS-E), M6 (WS-F), M7 (WS-G), M8 (WS-H), M9 (WS-I) merges and gates, in that order.
4. WS-B follow-up: registry TLS pinning (spec), optional ONNX classifier. WS-F follow-up: page copy into strings.ts; review of the removed bulk-approve bar.
5. Final gate: full suite, 20 e2e, red team (98 scenarios written; 20 waiting for features), fuzzing, benchmarks, coverage table of all 81 items, release checklist.

**Waiting on the owner** (section 6): manual checks that need other machines, services, agents or a lawyer.

**Not pushed.** Nothing leaves this machine until the owner says "push v2".

## 0a. How much is done, and when it should finish (2026-11-28, 10:15 IST)

**Overall: about 55–60 % done, 40–45 % to go.** How the figure is worked out (weights chosen so that "code exists" does not count as "finished"):

| Part of the work | Weight | Done | Why |
|---|---|---|---|
| Build: code and tests for all 81 items on their branches | 60 % | **~86 %** | All 10 workstreams reported and were verified here. 59 items are built to spec; 22 are partial and count half: WS-H 62–75 (engine side done, native sensor never compiled), WS-C 19, 21, 31, 32 (second pass running), WS-F 61, WS-I 29, 35, 36 sub-features |
| Integrate: merge into `v2/integration` and pass each milestone gate (tests, 20 e2e, budgets) | 25 % | **~16 %** | 13 of 81 items through the gate (M1, M2a, M2b). M3 (10 items) is at 10 / 20 e2e |
| Finish: review step, remaining red-team scenarios, final gate, coverage table, release checklist | 15 % | **~10 %** | 98 red-team scenarios written (78 pass, 20 wait for features), 7 fuzz properties; review step and final gate not started |
| **Weighted total** | | **≈ 57 %** | |

**Estimated time to finish what can be finished on this machine: about 2–3 more days (around 30 November – 1 December 2026).**

| Remaining step | Agent time (estimate) |
|---|---|
| M3 gate (running) | ~15 min |
| WS-C second pass, WS-F follow-up (running) | 1–2 h |
| M4–M9 merges: 6 merges, each conflict resolution + full suite + 20-run e2e streak (~25–30 min) + fixing what breaks | 6–9 h |
| Contract change decisions (4 additive requests) | 30 min |
| Review step (all workstreams against spec + principles), red-team scenarios for the merged features | 2–3 h |
| Final gate: full suite, 20 e2e, red team ≥ 50, fuzzing, benchmarks, 81-item coverage table, release checklist | 2–3 h |
| **Total** | **~12–18 h of agent work** |

Why that becomes 2–3 days: the 5-hour usage limit stops all agents after about 1.5–3 h of work per window (it has stopped them five times so far), and e2e streaks need the laptop awake with the lid open. The estimate assumes no large regression at a merge; a big one adds about half a day.

**Not included** (needs the owner, other machines, services or people; listed in V2_MANUAL_CHECKS.md and section 6): compiling, signing and testing the native sensor on Windows/macOS/Linux VMs (Atomic Red Team, 7-day soak), real Postgres/ClickHouse/cloud/IdP/MDM/chat tenants, real agents (Claude Code, Cursor, Codex), lawyer review of the consent and notice text, native-speaker review of Hindi/Kannada, screen-reader passes. These decide when v2.0 can actually ship and cannot be estimated from here.

## 1. Overall status

| | |
|---|---|
| Spec items done (built, tested, committed, milestone quality bar met) | **13 of 81**: 1, 2, 3, 4, 5, 6, 7, 8, 15, 28, 33, 34, 80. Item 4 is done for the local kill switch; its fleet part comes with WS-C |
| Also built (not spec items) | Foundations (event schema v2, config conventions), remote anchor receiver (owner addition), frozen contracts |
| Reported and verified, not yet through the milestone gate | M3 9–14, 16, 40, 42, 45 (gate running); M4 17–21, 31, 32, 76–79, 81; M5 22–27, 47–51; M6 52–61; M7 30, 37–39, 41, 43, 44, 46 |
| Tests | `v2/m2a`: 168 run, 167 pass, 0 fail, 1 skipped. `v2/contracts`: 200 run, 199 pass, 0 fail, 1 skipped. Skipped = POSIX-only file-permission check |
| e2e | `v2/m2a` after the security backport: **20 / 20 consecutive green runs** (0 uncaught errors) |
| Typecheck | clean on `v2/m2a`, `v2/contracts`, `v2/integration` |
| Branch for integration | `v2/integration` (checked out in `F:\Cortextrace\Cortextrace`) |

## 2. Milestones

| Milestone | Items | Status | Spec items done / total | Tests | Last e2e streak | Open issues |
|---|---|---|---|---|---|---|
| M1 Foundations | 28, 34, 80 (+ schema v2, config) | **done** (`v2/m1`) | 3 / 3 | 123 / 123 (1 skipped) | 5 runs (before the 20-run rule) | red-team fixes to M1 code backported via `v2/m2a` |
| M2a Enforcement core | 1, 2, 3, 4, 15 | **done**, security backport applied (`v2/m2a`) | 5 / 5 | 167 / 168 (1 skipped) | **20 / 20** after the backport | macOS/Linux kill: not yet run, manual check |
| Contracts | all interfaces | **done** (`v2/contracts`), backport merged | (not spec items) | 199 / 200 (1 skipped) | 4 runs | none |
| M2b Secrets and outbound | 5, 6, 7, 8 | **done** (gate passed on `v2/integration`) | 4 / 4 | 248 / 249 (1 skipped) | **20 / 20** | — |
| M3 Agent supply chain and injection | 9, 10, 11, 12, 13, 14, 16, 40, 42, 45 | **gate running** (WS-B merged into `v2/integration`) | 0 / 10 (10 on gate pass) | 285 / 286 (1 skipped) | 10 / 20 so far | ONNX classifier (optional) not built; TLS pinning done on the branch, merges next |
| M4 Fleet server and governance | 17, 18, 19, 20, 21, 31, 32, 76, 77, 78, 79, 81 | WS-C and WS-D reported and verified; WS-C has gaps (see section 4) | 0 / 12 | WS-C 230 / 231, WS-D 214 / 215 (1 skipped each) | 3–4 runs each | WS-C: SAML, SCIM, gRPC, Compose/Helm, ClickHouse, offline buffer, watchdog not built |
| M5 Integrations | 22, 23, 24, 25, 26, 27, 47, 48, 49, 50, 51 | WS-E reported and verified; M5 gate later | 0 / 11 | 255 / 256 on `v2/ws-e-integrations` | 3 runs | real tenants, MDM, VMs, clusters: manual |
| M6 Experience (UI and UX) | 52–61 | WS-F reported and verified; M6 gate later | 0 / 10 | 231 / 232 on `v2/ws-f-ui` | 3 + 2 theme runs | item 61 partial |
| M7 Advanced detection | 30, 37, 38, 39, 41, 43, 44, 46 | WS-G reported and verified; M7 gate later | 0 / 8 | 232 / 233 on `v2/ws-g-detection` | 2 runs | Linux/macOS sandbox manual |
| M8 Privileged sensor | 62–75 | WS-H reported and verified (engine side); M8 gate later | 0 / 14 | 238 / 239 on `v2/ws-h-sensor` | 3 runs | native code unbuilt: Atomic Red Team, soak, per-OS blocking need VMs and toolchains |
| M9 Hardening and release | 29, 33, 35, 36 | 33 done (WS-J); WS-I reported and verified; M9 gate later | 1 / 4 | 227 / 228 on `v2/ws-i-devx-compliance` | 3 runs | WSI-CR1 contract change to decide |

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

Each workstream has its own git worktree and branch. **All branches were rebased onto the fixed `v2/contracts` on 2026-11-27** (security backport). Execution agents run on Sonnet, 3 at a time in milestone order; Opus orchestrates, reviews and integrates.

| Workstream | Items | Branch | Worktree | State | Spec items done / total | Tests | e2e |
|---|---|---|---|---|---|---|---|
| WS-A Secrets and outbound | 5, 6, 7, 8 | `v2/ws-a-secrets` | `F:\Cortextrace\wt\ws-a` | **done, integrated** (M2b gate passed) | 4 / 4 | 248 pass, 0 fail, 1 skipped | 3 / 3 (branch); 20 / 20 (integration) |
| WS-B MCP and supply chain | 9–14, 16, 40, 42, 45 | `v2/ws-b-mcp-supply` | `wt\ws-b` | **done, merged** into `v2/integration` (M3 gate running); follow-up done: registry TLS pinning (item 12). ONNX classifier (optional) not built | 10 / 10 reported | 244 pass, 0 fail, 1 skipped | 2 runs green + 1 after pinning |
| WS-C Fleet server | 17–21, 31, 32 (+ fleet kill, approvals inbox) | `v2/ws-c-fleet` | `wt\ws-c` | **second pass running** (first pass: 17, 18, 20 pass; 19 OIDC only; 21 Postgres only; 31 server side only; 32 verify CLI + SBOM only) | 3 full + 4 partial of 7 | 230 pass, 0 fail, 1 skipped (first pass) | 3 / 3 |
| WS-D Governance | 76–79, 81 | `v2/ws-d-governance` | `wt\ws-d` | **done** (reported, verified; server half of 81 and IdP manager lookup deferred to WS-C/WS-E; notice text needs lawyer review) | 5 / 5 reported (counted at the M4 gate) | 214 pass, 0 fail, 1 skipped | 4 runs (one 180 s timeout under load, to investigate) |
| WS-E Integrations | 22–27, 47–51 | `v2/ws-e-integrations` | `wt\ws-e` | **done** (reported, verified; real tenants, MDM installs and K8s are manual checks) | 11 / 11 reported (counted at the M5 gate) | 255 pass, 0 fail, 1 skipped | 3 / 3 |
| WS-F UI screens | 52–61 + global UI rules | `v2/ws-f-ui` | `wt\ws-f` | **follow-up running** (restore bulk approvals, strings rule). First pass done and verified; 61 partial: PPTX, schedules and branding deferred; fleet tiles deferred to WS-C | 9 full + 1 partial of 10 | 231 pass, 0 fail, 1 skipped | 3 runs + dark + high contrast; in-house WCAG check, 0 serious violations |
| WS-G Advanced detection | 30, 37–39, 41, 43, 44, 46 | `v2/ws-g-detection` | `wt\ws-g` | **done** (reported, verified; Linux/macOS sandbox and browser extension are manual checks; DNS canary trigger moved to WS-H) | 8 / 8 reported (counted at the M7 gate) | 232 pass, 0 fail, 1 skipped | 2 runs confirmed |
| WS-H Privileged sensor | 62–75 | `v2/ws-h-sensor` | `wt\ws-h` | **done** (reported, verified): engine side built and tested (fail-closed sensor trust, signed device actions, 81 ATT&CK techniques mapped, controls, ransomware, posture, mail, DLP logic). Native Rust / minifilter / eBPF / Endpoint Security sources written but **never compiled or run** (no toolchains or VMs here): 37 manual checks WS-H-1..37 | engine side of 14 / 14; native 0 | 238 pass, 0 fail, 1 skipped | 3 / 3 |
| WS-I SDKs and compliance | 29, 35, 36 | `v2/ws-i-devx-compliance` | `wt\ws-i` | **done** (reported, verified): Python + TypeScript SDKs (guard() fails closed), 5 compliance frameworks with met/gap evidence checks (informational, not legal advice), signed rule-pack marketplace (pinned keys, downgrade and revocation protection, dry-run first). Gaps: SDK `secret()` / `scan_untrusted()`, some framework integrations, telemetry, two pack content types. Contract change request WSI-CR1 | 3 / 3 reported (some sub-features partial) | 227 pass, 0 fail, 1 skipped | 3 / 3 |
| WS-J Red team and fuzzing | 33 | `v2/ws-j-redteam` | `wt\ws-j` | **done** (98 scenarios: 78 pass, 0 fail, 20 pending for later workstreams; 7 fuzz properties) | 1 / 1 | 285 pass, 0 fail, 1 skipped, 20 todo | 3 / 3 |

**Next steps:**
- **Step 3:** a reviewer checks every workstream against its spec items and the design principles. WS-J runs its attack scenarios against each workstream as it matures.
- **Step 4:** merge into `v2/integration` in milestone order (M2b → M3 → M4 → M5 → M6 → M7 → M8 → M9). At each step: replace stubs with real parts, run the full suite, 20 consecutive e2e runs and the benchmarks.
- **Step 5:** final gate.

## 5. Bugs found and fixed (all with regression tests written first)

### 5a. Security backport (2026-11-27)

The red-team findings in M1/M2a code were fixed on `v2/m2a` (commit `e6ba53b`), merged into `v2/contracts` (`bc24c27`) and `v2/integration`, and every workstream branch was rebased onto the fixed contracts.

| Finding | Severity | Fix |
|---|---|---|
| A gated action with an over-long field (padded command, oversized session or tool id) failed validation and ran without a gate decision | CRITICAL | Truncation only for storage and display. Any gated action with a field over its limit is **denied** in ask/enforce and raises a **HIGH** `gate.oversized_field` alert in every mode; events that fail validation on a gated hook are denied (decision M2a-19). Red-team scenario RT-GATE-16: safe padding + `rm -rf ~` past the limit is denied |
| `bash -c "rm -rf ~/"` not detected | HIGH | rm-root rule matches inside child shells |
| Case / trailing-dot host spellings evaded egress deny rules and the DoH list; loopback spellings reached the engine through its own proxy | HIGH | Host canonicalisation; loopback check on the name and on the resolved address |
| Agents could submit engine-only v2 event types (ingest, custom mappings) | HIGH | Only agent event types accepted |
| New enforced allow outranking a deny, narrowing or de-prioritising a deny, new per-agent override below the default, demoting a v1 policy: no reason needed | MEDIUM | All count as weakenings (admin + reason, audited) |
| `db_password`, `AWS_SECRET_ACCESS_KEY`, `sessionToken` stored in clear | MEDIUM | Substring key match |
| One malformed OTLP field dropped the batch; unbounded kvlist nesting | LOW | Array guards, depth limit |
| Any `file://` page trusted as the IPC sender | LOW | Only the packaged renderer page |

Regression tests: `tests/redteam-backport.test.ts` on `v2/m2a` (16 tests; 15 failed before the fix). Results: `v2/m2a` 168 tests, 167 pass, 0 fail, 1 skipped; `v2/contracts` 200 tests, 199 pass, 0 fail, 1 skipped; red team 78 pass, 0 fail. 20-run e2e streak on `v2/m2a`: the first attempt passed 9 runs; run 10 stopped when the machine slept for six hours in the middle of the run (progress log gap 04:38 → 10:39 UTC), so the streak was restarted from zero. **Second attempt: 20 / 20 green** (17:02–17:23 IST).

**Fixed (INT-1):** two timing assertions (gate p99, redaction p95) failed intermittently. Root cause: wall-clock budgets inside the parallel `node --test` suite measured scheduler contention. They now run alone in `npm run bench:budgets` (0.9 ms vs 15 ms, 1.1 ms vs 5 ms) with unchanged budgets, checked at every milestone gate.

**Environment:** two e2e streaks were broken by the PC going to sleep mid-run (event log 04:38 and 17:46). Streaks now run with sleep blocked (Windows SetThreadExecutionState, user level, released when the streak ends). That blocks idle sleep only: closing the lid or pressing the power button still suspends the machine (third break, 22:52 on 2026-11-27). Keep the lid open while a streak runs, or set the lid action to "Do nothing" when plugged in.

### 5b. Earlier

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
| Kill switch on macOS and Linux | Not yet run: manual check (no macOS/Linux machine here) | V2_MANUAL_CHECKS.md (M2a) |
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
| `v2/m2a` (backport) | `F:\Cortextrace\wt\m2a` | Worktree for the security backport and its e2e streak |
| `v2/ws-a-secrets` … `v2/ws-j-redteam` | `F:\Cortextrace\wt\ws-a` … `ws-j` | One per workstream, rebased onto the fixed `v2/contracts` |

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
