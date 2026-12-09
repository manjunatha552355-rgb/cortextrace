# CortexTrace v2: progress

Last updated: 2026-12-04. Source: the final spec-coverage review of 2026-12-02 (`COVERAGE_81.md`, written against `v2/integration` HEAD `076bf6f`), updated for what has merged since. This replaces the 2026-11-28 status, which was stale: all ten workstreams are now merged into `v2/integration` and the 81 items are mapped to tests.

Related documents:
- [V2_DECISIONS.md](V2_DECISIONS.md): every decision and why (owner decisions LEGAL-1, COST-1 and MAC-1 are the newest).
- [V2_CONTRACTS.md](V2_CONTRACTS.md): the frozen interfaces.
- [V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md): checks that need real hardware, services or other agents.
- [legal/README.md](legal/README.md): legal and privacy templates (the deployer adapts them).
- [../tools/mac-friend/README-FOR-FRIEND.md](../tools/mac-friend/README-FOR-FRIEND.md): the macOS test kit.

**Nothing has been pushed to GitHub.** Version in the tree: `2.0.0-beta.1`.

## 1. Status at a glance

| | Count of 81 items |
|---|---|
| DONE (in-repo part complete, no manual check left) | 26 |
| DONE-WITH-MANUAL-CHECK (in-repo part complete; the check is listed in V2_MANUAL_CHECKS.md) | 46 |
| PARTIAL | 9 (3, 19, 32, 33, 35, 52, 53, 57, 81) |
| MISSING | 0 |

Changes since the 2026-12-02 review:
- **WS-C merged into `v2/integration`** (commit `b5e91c4`): fleet-server consent, escalation, backup, verify and legal-hold routes, key rotation, live feed and the executive dashboard. This addresses the server halves the review listed as missing for items **52, 53, 77, 79 and 81** (the review saw those routes answer 503). They have **not been re-scored here**; treat 52, 53 and 81 as PARTIAL until the coverage review is re-run against the merged tree.
- **Legal (item 76 and the release checklist):** decision **LEGAL-1**. The "lawyer review" release blocker is replaced by templates in `docs/legal/` that each deployer adapts. Item 76's remaining manual check is now only the Hindi and Kannada native-speaker check and the deployer's own adaptation. The in-app default notice reads as a template.
- **Free-only releases (COST-1):** the release workflow now adds a CycloneDX SBOM, GitHub artifact attestations and keyless Sigstore signatures. This narrows (does not close) item 32's missing "CI fails if any artefact lacks a signature, SBOM or provenance" gate.
- **macOS (MAC-1):** `tools/mac-friend/RUN-ME.command` and a `mac-kit` job in `.github/workflows/ci.yml` run install, typecheck, the full tests, e2e, an unsigned `.app` build and a packaged-app smoke test on `macos-latest`. A new test (`tests/sensor-unavailable.test.ts`) proves a missing privileged sensor is refused quietly rather than crashing.
- **Stale manual check fixed:** duplicate-connection detection exists (`DuplicateCertDetector`, `tests/wsc-health.test.ts`); the WS-C row in V2_MANUAL_CHECKS.md no longer says "not built".

## 2. Verification on this branch (`v2/ws-e-integrations` after merging `v2/integration`, 2026-12-04)

| Check | Result |
|---|---|
| `npm run typecheck` | clean (0 errors) |
| `npm test` | 827 tests: 824 pass, 0 fail, 2 skipped, 1 todo |
| `npm run e2e` | `e2e ok: 52 pages rendered without renderer errors`, audit chain verified (one run; the `decisions` page took 55.8 s to render on this cold first launch, others under 0.4 s: worth a second look) |
| macOS kit | not run: no Mac here. `RUN-ME.command` was checked with `bash -n` and ShellCheck 0.12 (clean at style level), and its time-box and function-runner were exercised on Git Bash. The first real run is the friend's Mac or the `mac-kit` CI job |

## 3. Still needs people or other machines

| What | Where |
|---|---|
| Native sensor (Rust, Swift, C minifilter, eBPF): compile, sign, load; Atomic Red Team; 7-day soak | V2_MANUAL_CHECKS.md, WS-H |
| Real Postgres, ClickHouse, cloud, IdP (Keycloak is the free option), MDM and chat tenants | V2_MANUAL_CHECKS.md, WS-C and WS-E |
| Real agents (Claude Code, Cursor, Codex) fail-closed hooks | V2_MANUAL_CHECKS.md, M2a |
| macOS and Linux kill switch, sandbox, signature checks | V2_MANUAL_CHECKS.md; macOS through the friend kit |
| Hindi and Kannada consent wording read by a native speaker | V2_MANUAL_CHECKS.md, WS-D |
| Deployer adapts `docs/legal/` templates to its jurisdiction | decision LEGAL-1 (no lawyer review is commissioned) |
| Owner pins the real marketplace release key | V2_MANUAL_CHECKS.md, WS-I |

## 4. Coverage of all 81 items (2026-12-02 review)

Status key: DONE / DWMC (done with a manual check) / PARTIAL / MISSING. T = tests/ file. MC = V2_MANUAL_CHECKS.md section. Item 76's "lawyer review" entry below predates LEGAL-1.

| # | Title | M | Status | Evidence / missing piece |
|---|---|---|---|---|
| 1 | Pre-execution policy gate | M2 | DWMC | src/gate/gate.ts. T gate.test.ts "item 1: rm -rf ~ denied", "read-only allowed", "unreachable fail closed"; scripts/e2e.mjs asserts all 4 modal buttons; budgets.bench p99. Manual: real Claude Code/Cursor/Codex fail-closed hooks (MC M2a). |
| 2 | Policy-as-code, dry-run | M2 | DONE | src/gate/policy.ts, policy-store.ts. T gate-policy.test.ts: operators table, shadowed rules, tamper, dry-run never blocks, promote. e2e promote flow not seen in e2e.mjs but covered in test "dry-run ... promote makes it enforce". |
| 3 | Human approval queue | M2 | PARTIAL | Done: approvals, bulk rule, self-approval, reason rules, first-write-wins, Slack signature (T gate.test.ts, wsc-fleet-ops "approvals", wse-channels "Slack Approve"). MISSING: tiered escalation `approvals.escalate_after_s` (no such key in src/core/config.ts or src/gate; only `self_approval`, `require_reason`); no "routing and escalation timing test with fake timers" (gate.test.ts fake timer covers only default-deny timeout). Approver metrics / delegation not located. |
| 4 | Kill switch | M2 | DWMC | src/gate/kill.ts. T kill-egress.test.ts "tree killed < 6 s", respawn block persisted; wsc-endpoint "signed fleet kill"; wsc-fleet-ops fleet kill (>10 devices, 2nd approver). Manual: macOS/Linux kill (MC M2a, "not yet run"). Note: "100 simulated endpoints" count not seen in fleet-kill test; 10,000-device rollout test exists. |
| 5 | Secrets broker | M2 | DWMC | src/broker/. T wsa-engine "issue and revoke within 1 s", "killed session tokens revoked", "zero secret values scan", "pid outside tree refused" (fake probe). Manual: real pid check macOS/Linux (MC WS-A). |
| 6 | Vault connectors | M2 | DWMC | src/broker/connectors, T connectors.test.ts (Vault, AWS, Azure, GCP, 1Password, keychain, fakes). Manual: Vault dev server, LocalStack, real tenants (MC WS-A). |
| 7 | Credential-exposure/egress correlation | M2 | DONE | src/detection/correlation.ts. T correlation.test.ts ".env then new domain blocked", "AWS key to amazonaws not blocked", "FP under 1 per 1,000"; wsa-engine item 7. |
| 8 | Outbound redaction | M2 | DWMC | src/egress/outbound.ts, ca.ts, core/pii.ts. T outbound.test.ts (500-sample corpus, split chunks, 32 KB), pii.test.ts (Aadhaar checksum), ca.test.ts. Manual: p95 < 5 ms on reference hardware, real agent interception (MC WS-A). |
| 9 | MCP inventory/allowlist | M3 | DWMC | src/supply/mcp.ts, shim.ts. T wsb-mcp "discovery in every agent config", wsb-shim, wsb-engine; p95 3 ms in budgets.bench. Manual: shim with real agents, blocked server cannot start (MC WS-B). |
| 10 | Tool manifest pinning | M3 | DONE | src/supply/pinning.ts. T wsb-mcp "order-only passes; one word blocked; invisible Unicode flagged", wsb-shim "changed manifest blocks". |
| 11 | Permission diff on updates | M3 | DONE | T wsb-mcp "item 11: no change auto-approves; new shell tool to review; publisher change reviews". |
| 12 | Package/dependency risk | M3 | DWMC | src/supply/packages.ts. T wsb-supply (reqeusts->requests, OSV malicious, hallucinated, < 300 ms warm), wsb-pinning. Manual: live registries (MC WS-B). |
| 13 | Signed agent identity | M3 | DWMC | src/supply/identity.ts. T wsb-trust "renamed curl flagged; modified binary broken" with mocked platform tools. Manual: real signatures on each OS, "not yet run" (MC WS-B). |
| 14 | Injection detection | M3 | DONE | src/supply/injection.ts. T wsb-injection "300+ samples, recall >= 90%, FP < 2%"; wsb-engine "tainted session asks before shell". |
| 15 | Per-agent egress allowlists | M2 | DONE | src/egress/. T kill-egress "learning mode proposes the observed set", "enforce blocks, Request access approves", "raw IP to allowed host passes". |
| 16 | Data classification | M3 | DONE | src/supply/classify.ts. T wsb-supply "highest label wins; marker cannot downgrade", wsb-engine "restricted read then new host = CRITICAL". |
| 17 | Central server + mTLS | M4 | DWMC | server/, src/fleet/, deploy/{Dockerfile.server,docker-compose.yml,helm}. T wsc-endpoint (TLS 1.3 only), wsc-fleet-core (revocation within 60 s), wsc-buffer (no duplicates), wsc-fleet-ops (10,000 devices). Manual: 15-minute compose install, 50k ev/s on 3 nodes, real Postgres 16, Helm (MC WS-C). gRPC EventStream not built (WSC-5). |
| 18 | Fleet policy management | M4 | DONE | server/rollout.ts. T wsc-fleet-ops "10,000 simulated devices converge", "tampering and downgrade caught", "spike rolls back automatically". |
| 19 | SSO (OIDC, SAML) + RBAC | M4 | PARTIAL | Done: SAML end-to-end with test IdP (wsc-saml, 5 tests incl. signature wrapping), access matrix over every route (wsc-fleet-core "access matrix"), custom roles, SCIM, break-glass. MISSING: OIDC login flow is tested only at ID-token verification level (wsc-misc "oidc: ID token signature..."); no Keycloak (or fake OIDC IdP) login test, and none in CI. |
| 20 | Multi-tenancy | M4 | DONE | T wsc-fleet-core "every route with another tenant's id -> 404", crypto-shred; wsc-storage RLS forced; wsc-retention shred. |
| 21 | Scalable server storage | M4 | DWMC | server/storage/pg-*, clickhouse-event-store.ts. T wsc-clickhouse (fake, conformance suite, TTL), wsc-storage, wsc-retention (archive then delete). Manual: real ClickHouse, 1 billion events p95 < 500 ms (MC WS-C). |
| 22 | CI runners, containers, K8s | M5 | DWMC | src/integrations/ci.ts, deploy/ci, deploy/k8s. T wse-mdm-inventory-ci "OIDC token exchange", "workload identity from CI/Docker/K8s admission", "cortextrace ci fails job on deny". Manual: GitHub Action run, kind cluster (MC WS-E). No kind test in CI. |
| 23 | SIEM export OCSF | M5 | DWMC | src/integrations/ocsf.ts. T wse-ocsf-siem (every event type maps; validator; Splunk, Elastic, Sentinel, syslog fakes). Gap vs spec: validation is an in-house validator, not the official OCSF schema; Splunk/Elastic are fakes. Manual: real destinations (MC WS-E). |
| 24 | Sigma + ATT&CK/ATLAS | M5 | DONE | src/detection/rules.ts, mitre.ts. T wse-rules (every built-in has examples and exports to Sigma; 20 community rules fire), rules.test.ts examples. |
| 25 | Identity correlation | M5 | DWMC | src/integrations/idp.ts, identity.ts. T wse-identity (Okta, Entra, Google fixtures; risky sign-in + token use = one detection). Manual: real tenants (MC WS-E). |
| 26 | Ticketing and chat alerting | M5 | DWMC | src/integrations/channels.ts. T wse-channels (Jira, ServiceNow, PagerDuty, Opsgenie, Teams, SMTP, Slack; Slack approve end to end). Manual: real services (MC WS-E). |
| 27 | Live posture score | M5 | DONE | src/integrations/posture.ts. T wse-posture "deterministic from fixtures; a fix changes the score", bands, caps. |
| 28 | Hash-chained audit log | M1 | DWMC | src/storage/audit.ts, core/remote-anchor.ts. T audit.test.ts (alter any field, delete last 10 rows via anchors, re-hashed chain), remote-anchor.test.ts, tests/perf/audit.bench.ts. Manual: 100M-row verify < 10 min on reference hardware (MC M1). |
| 29 | Compliance evidence packs | M9 | DWMC | src/compliance/. T ws-i-compliance (manifest verify, every control reaches met and non-met, pseudonymised ids). Manual: counsel review of framework text (MC WS-I). |
| 30 | Session replay | M7 | DONE | src/replay/replay.ts. T wsg-detection "replay: ordered steps, explicit gaps, content needs analyst role". |
| 31 | Self-protection | M4 | DWMC | src/fleet/integrity.ts, watchdog.ts, core/hook-integrity.ts. T wsc-selfprotect, wsc-misc (uninstall token), hook-integrity, wsc-contract-additions. Manual: service/extension/eBPF kill denial (MC WS-C). |
| 32 | Signed builds, SBOM, SLSA | M4 | PARTIAL | T wsc-misc "artefact verification refuses re-signed tampered build, hash mismatch, downgrade, missing SBOM" (updater side done). MISSING: "CI fails if any artefact lacks a signature, SBOM or provenance". .github/workflows/release.yml only runs tests, builds, writes checksums, drafts a release; no signing, SBOM (`npm run sbom` exists, unused), SLSA provenance step. Real signing is manual (MC WS-C). |
| 33 | Fuzzing + red-team suite | M9 | PARTIAL | Red team: tests/redteam (99 scenarios, 98 pass, 1 pending env, scorecard in docs/redteam); tests/redteam.test.ts asserts >= 50. Fuzz: tests/fuzz.test.ts, seeded, 1,500 iterations per target (hooks, OTLP, policy YAML, config, sensor frames). MISSING: "fuzzers run 1 hour per target nightly" (no scheduled workflow); REST API routes are fuzzed only by the red-team scenarios, no property fuzz. |
| 34 | Locked-down local API/IPC | M1 | DWMC | src/api/server.ts, main/trust.ts. T api-v2.test.ts (control refused over HTTP, browser POST refused), redteam-backport (IPC trusted sender), RT-API-01..16. Manual: Electronegativity zero HIGH (MC M1). |
| 35 | Python/TS SDKs | M9 | PARTIAL | sdk/typescript, sdk/python. T ws-i-sdk (guard, buffer, < 2 ms/call, examples against real engine; Python tests skip if no Python 3.10+). MISSING: example agents for each listed framework in CI. Examples present: LangChain, OpenAI, Anthropic, OTel only; LangGraph, LlamaIndex, CrewAI, AutoGen, OpenAI Agents SDK, Vercel AI SDK, MCP SDKs absent (listed in MC WS-I). Type stubs/docs generation not located. |
| 36 | Rule marketplace | M9 | DWMC | src/marketplace/. T ws-i-marketplace (signing, revocation, downgrade, malformed submission via CI tool). Manual: owner pins the real release key (`release-key.ts` has none; no key may be faked) (MC WS-I). |
| 37 | Behaviour anomaly detection | M7 | DONE | src/detection/anomaly.ts. T wsg-sandbox "anomaly: after 30 days injected anomalies caught with few false alerts", cold start INFO only, tainted sessions not learned. (Recall >= 80 percent assumed from the test's threshold; not re-read.) |
| 38 | Canary tokens / honey files | M7 | DWMC | src/detection/canary.ts. T wsg-detection (honey file CRITICAL and kills, indexers ignored, fingerprint trip, signed callback); sensor-manager "DNS lookups reach canary hook". Manual: real callback service; DNS triggers need the sensor (MC WS-G). |
| 39 | Sandbox mode | M7 | DWMC | src/sandbox/. T wsg-sandbox (launch specs per platform, strict merge-back, Windows AppContainer test runs on Windows only). Manual: Linux bwrap, macOS sandbox-exec (MC WS-G). Strict VM mode not implemented (documented). |
| 40 | Git guardrails | M3 | DONE | src/supply/git.ts. T wsb-supply item 40 (force-push denied, fake AWS key commit blocked, allowed remote passes), wsb-engine. |
| 41 | Cost/token tracking | M7 | DONE | src/detection/usage.ts, llm.ts. T wsg-detection (usage parsing per provider, looping agent paused, budgets 80/100 percent). |
| 42 | Model/LLM allowlists | M3 | DONE | src/supply/llm.ts. T wsb-trust "blocked provider refused; unknown OpenAI-shaped host is shadow AI". |
| 43 | Browser/computer-use detection | M7 | DWMC | src/detection/browser.ts, extension/. T wsg-detection "Playwright login on sensitive domain held", wsg-api. Manual: load extension, CDP detection on each OS (MC WS-G). |
| 44 | Automatic rollback | M7 | DONE | src/rollback/snapshots.ts. T wsg-detection "agent deletes 100 files, all restored byte-identical", conflict markers (no silent overwrite). 2 GB tree is a manual check. |
| 45 | Threat-intel feeds | M3 | DONE | src/supply/intel.ts. T wsb-trust "STIX import; seeded indicator triggers retro-hunt", signed feeds, feed outage stale. Real TAXII is a manual check. |
| 46 | Offline / air-gapped | M7 | DWMC | src/offline/bundle.ts. T wsg-sandbox "signed bundle imports, tamper rejected", "air-gapped egress allows only loopback/internal". Manual: `unshare -n` full test run (MC WS-G). |
| 47 | Email-aware detection | M5 | DONE | src/integrations/mail.ts. T wse-mail-labels (Gmail MCP read then POST to unknown host detected; internal approved app not). |
| 48 | DLP label integration | M5 | DWMC | src/integrations/labels.ts. T wse-mail-labels (Office/PDF labels, Highly Confidential to public LLM blocked). Manual: real Purview (MC WS-E). |
| 49 | MDM rollout | M5 | DWMC | src/integrations/mdm.ts. T wse-mdm-inventory-ci (Intune, Jamf, Kandji connectors, templates, locked managed setting). Gap vs spec: "silent MSI/PKG install in CI VMs" is manual (MC WS-E). |
| 50 | AI app/plugin inventory | M5 | DWMC | src/integrations/inventory.ts. T wse-mdm-inventory-ci "fixture devices produce expected inventory on Linux, macOS, Windows". Manual: real machines (MC WS-E). |
| 51 | Account-based policies | M5 | DONE | src/integrations/accounts.ts. T wse-identity item 51 (group-scoped policy, personal account in company repo flagged). |
| 52 | Home dashboard | M6 | PARTIAL | src/renderer/pages/home.tsx, ui/posture.ts; T wsf-ui "posture: score, caps, ordering and bands"; console-vm posture. MISSING: `GET /v2/dashboard/home` (server/routes/dashboard.ts exists only on v2/ws-c-fleet; 503 on integration); no visual-regression snapshots in light/dark/high contrast; FMP < 1.5 s on 10,000 devices is manual (MC WS-F). |
| 53 | Live activity feed | M6 | PARTIAL | src/renderer/pages/live.tsx, console/src/screens/Events.tsx. MISSING: WebSocket `events` topic (server/stream.ts only on v2/ws-c-fleet; console says "live updates not available", MC WS-E last row); no test for "filter URL round trip" (grep of tests found none); 60 fps at 100,000 rows is manual (MC WS-F). |
| 54 | Attack-chain graph | M6 | DONE | src/renderer/ui/chain.ts. T wsf-ui "chain: injected prompt to secret read to egress is the critical path", keyboard navigation and screen-reader labels, cycles, time slider. |
| 55 | Visual policy builder | M6 | DONE | ui/policy-model.ts. T wsf-ui "round trip YAML to builder to YAML lossless for every template", "every template validates with the gate policy parser". |
| 56 | Approval inbox | M6 | DWMC | ui/inbox-model.ts, console. T console-vm "approvals inbox: urgency order, mine, mandatory reasons and keyboard map", wsf-engine bulk rule. Manual: 375 px viewport and real phones (MC WS-F, WS-E). |
| 57 | Incident timeline + replay view | M6 | PARTIAL | src/renderer/pages/incident.tsx, ui/replay.tsx, incident.ts. T wsf-ui "incident: markdown report lists every timeline event and action", "status mapping and SLA". MISSING: no test found for the acceptance "e2e from a synthetic exfiltration to an incident with all response actions available"; e2e.mjs only walks pages and the gate modal. |
| 58 | Role-based views | M6 | DONE | ui/nav.ts. T wsf-ui "nav: snapshot of navigation per role", console-vm "navigation per role" and "every role the console names exists on that route in the frozen table". |
| 59 | Dark mode, a11y, shortcuts | M6 | DWMC | ui/tokens.*, shortcuts.ts, a11y.ts. T ui-tokens (4.5:1 in all 3 themes), wsf-ui shortcuts, e2e in-house a11y check (fails on "serious"); scripts/console-a11y.cjs. Manual: axe-core run, NVDA and VoiceOver on 5 flows (MC WS-F). Known gap: RiskMeter level only in tooltip (frozen contract 7). |
| 60 | Guided onboarding + health check | M6 | DWMC | pages/health-check.tsx, ui/health.ts. T wsf-ui "health: every failing fixture gives a state and a fix", wsf-engine self-test, console-vm onboarding. Manual: usability test with 5 people (MC WS-F). |
| 61 | Executive reports | M6 | DWMC | ui/report*.ts, core/report-schedule.ts. T wsf-report (golden md/html/csv/model/slides files, pptx validity, schedule slots, branding contrast, user-only files). Gap vs spec: no golden PDFs (PDF is print-to-PDF); time-zone firing not tested across zones. Manual: PPTX opens, golden files with fleet data (MC WS-F). |
| 62 | EDR for all processes | M8 | DWMC | src/sensor/, sensor/ (Rust, never compiled). T sensor-attack ">= 50 techniques, every rule fires on its telemetry", sensor-channel (handshake, compat mode), sensor-codec. Manual WS-H-1..21: Atomic Red Team on VMs, CPU < 3 percent, 7-day soak. Native Rust/driver build and signing unverified. |
| 63 | Device inventory/health | M8 | DWMC | T sensor-controls "item 63", sensor-report, sensor-fleet. Manual WS-H-30. |
| 64 | Disk encryption/firewall/patch checks | M8 | DWMC | T sensor-controls "item 64: passing and failing fixture per OS". Manual WS-H-31. |
| 65 | Application allowlisting | M8 | DWMC | T sensor-controls "item 65", sensor-fleet rules. Manual WS-H-27. |
| 66 | USB/removable media control | M8 | DWMC | T sensor-controls "item 66". Manual WS-H-26. |
| 67 | Email security | M8 | DWMC | src/sensor/mail.ts. T sensor-controls item 67 (>= 90 percent, < 1 percent FP on a synthetic corpus). Manual WS-H-34 (public corpus). |
| 68 | DLP | M8 | DWMC | T sensor-controls "item 68". Manual WS-H-28 (each channel per OS). |
| 69 | Remote lock/wipe/isolate | M8 | DWMC | T sensor-manager "isolate, release, kill", "lock and selective wipe ... second approver ... cancel window". Manual WS-H-22..25. |
| 70 | Network isolation | M8 | DWMC | T sensor-manager isolate; sensor-fleet. Manual WS-H-22 (isolated VM reaches only server). |
| 71 | Ransomware detection/rollback | M8 | DWMC | src/sensor/ransomware.ts. T sensor-controls "stopped within 10 files, every file restored", sensor sensor-manager restore. Manual WS-H-29. |
| 72 | Vulnerability scanning | M8 | DWMC | T sensor-controls item 72, sensor-feeds (NVD, OSV, KEV), sensor-fleet. Manual WS-H-32 (live feeds). |
| 73 | Browser extension control | M8 | DWMC | T sensor-controls item 73, sensor-fleet. Manual WS-H-33 (removal in lab VMs). |
| 74 | Work-profile mode | M8 | DWMC | T sensor-controls "item 74: out-of-scope data dropped before recording", sensor-manager, sensor-wiring selective wipe. Manual: outbound capture on real device. |
| 75 | Privileged mode | M8 | DWMC | src/sensor/privileged.ts, authority.ts. T sensor-channel "items 75 + 76", sensor-config, sensor-fleet. Manual WS-H-35..37 (enable/disable cycles with no residue; driver signing and notarisation). |
| 76 | First-run consent and notice | M4 | DWMC | src/governance/notice.ts, consent.ts. T ws-d-governance "item 76: nothing but the consent event recorded or emitted before acknowledgement", "notice changes when a capability is enabled". Manual (release blocker): lawyer review of notice and legal basis; Hindi/Kannada review (MC WS-D). |
| 77 | Consent record per user/device | M4 | DONE | T ws-d-governance "item 77: every consent event creates exactly one record linked into the chain, export verifies", "consent records ship to fleet endpoint (stub server)". Fleet-server `/v2/consents` handler is on v2/ws-c-fleet only (local API `GET /api/v2/consents` and `/consent/history` are on integration). |
| 78 | Consent withdrawal | M4 | DONE | T ws-d-governance "item 78: withdrawal only from app window, rate limited, restricted mode...", optional capability anonymised unless legal hold, work-profile wipe cancelled by re-consent; api-v2 "consent cannot be withdrawn or given over HTTP". |
| 79 | Escalation | M4 | DWMC | src/governance/escalation.ts. T ws-d-governance "routing rules (missing manager, manager is actor, tamper, system-caused)", "one escalation per trigger; mass failures group; SLA fires once; exceptions logged". Manual: real IdP manager, chat channel, PagerDuty (MC WS-D). Server `/v2/escalations` handler only on v2/ws-c-fleet. |
| 80 | Governance logging | M1 | DONE | T audit.test.ts "item 80: scripted 30 governance actions produce 30 linked entries and chain verifies"; ws-d-governance weakening/audit tests; local `GET /api/v2/audit?category=`. |
| 81 | Encrypted log backup and retention | M4 | PARTIAL | Engine side done: src/governance/backup.ts; T ws-d-governance "item 81: encrypted backup to local and replica stores, tamper detected, restore drill verifies, recovery key, deletion refused", "failed backup alerts and never deletes audit data", legal hold pauses wipe, Q7 retention cut. MISSING on integration: fleet-server `/v2/backups`, `/v2/backups/verify`, `/v2/legal-holds` (503 at HEAD; server/backup.ts and routes/governance.ts exist only on v2/ws-c-fleet, console Backups page in progress); the acceptance "restore drill in CI from backup to a working server" and "backup deleted with production role refused" at server level are on that branch only; Postgres WAL/ClickHouse/WORM object lock are operational (MC WS-D). |

## 5. Branches

All ten workstream branches (`v2/ws-a-secrets` to `v2/ws-j-redteam`) are merged into `v2/integration`. `v2/ws-e-integrations` carries the legal, macOS-kit and cost-documentation work on top of it. `main` still matches the remote (v1).

## 6. Performance budgets (spec)

Budgets (gate p99 under 15 ms, redaction p95 under 5 ms, MCP shim p95 under 3 ms) run alone in `npm run bench:budgets`. Server ingest, console query and 100M-row audit verification need reference hardware (manual checks).
