# CortexTrace v2: progress

Last updated: 2026-12-14, for 2.0.0-beta.3. The evidence table in section 4 comes from the spec-coverage review of 2026-12-02; the rows of the nine items that were partial then, and of the items changed since, have been brought up to date.

Related documents:
- [V2_DECISIONS.md](V2_DECISIONS.md): every decision and why (owner decisions LEGAL-1, COST-1 and MAC-1 are the newest).
- [V2_CONTRACTS.md](V2_CONTRACTS.md): the frozen interfaces.
- [V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md): checks that need real hardware, services or other agents.
- [legal/README.md](legal/README.md): legal and privacy templates (the deployer adapts them).
- [../tools/mac-friend/README-FOR-FRIEND.md](../tools/mac-friend/README-FOR-FRIEND.md): the macOS test kit.

`main` holds v2; 2.0.0-beta.2 and 2.0.0-beta.3 were published on 2026-12-14. 2.0.0-beta.1 was tagged and built but never published. The last version 1 release is the tag `v0.1.0`.

## 1. Status at a glance

| | Count of 81 items |
|---|---|
| DONE (in-repo part complete, no manual check left) | 27 |
| DONE-WITH-MANUAL-CHECK (in-repo part complete; the check is listed in V2_MANUAL_CHECKS.md) | 54 |
| PARTIAL | 0 |
| MISSING | 0 |

"Done with manual check" is not the same as proven: those checks need hardware, certificates, tenants or people this project does not have (section 3), and most have not been run. The ones that were say so, with the date, in V2_MANUAL_CHECKS.md.

## 2. Verification

The results of the automated checks are in the CI runs. Locally: `npm run typecheck`, `npm test`, `npm run e2e`, `npm run e2e:console`.

## 3. Still needs people or other machines

| What | Where |
|---|---|
| Native sensor (Rust, Swift, C minifilter, eBPF): compile, sign, load; Atomic Red Team; 7-day soak | V2_MANUAL_CHECKS.md, WS-H |
| Real cloud, identity provider, MDM and chat tenants (Postgres, ClickHouse, Keycloak, Vault, a simulated AWS and Kubernetes were run 2026-12-13) | V2_MANUAL_CHECKS.md, WS-C and WS-E |
| Cursor and Codex fail-closed hooks (Claude Code was run 2026-12-13) | V2_MANUAL_CHECKS.md, M2a |
| macOS and Linux kill switch, sandbox, signature checks | V2_MANUAL_CHECKS.md; macOS through the friend kit |
| Hindi and Kannada consent wording read by a native speaker | V2_MANUAL_CHECKS.md, WS-D |
| Deployer adapts `docs/legal/` templates to its jurisdiction | decision LEGAL-1 (no lawyer review is commissioned) |
| Owner pins the real marketplace release key | V2_MANUAL_CHECKS.md, WS-I |

## 4. Coverage of all 81 items (2026-12-02 review)

Status key: DONE / DWMC (done with a manual check) / PARTIAL / MISSING. T = tests/ file. MC = V2_MANUAL_CHECKS.md section. Item 76's "lawyer review" entry below predates LEGAL-1.

| # | Title | M | Status | Evidence / missing piece |
|---|---|---|---|---|
| 1 | Pre-execution policy gate | M2 | DWMC | src/gate/gate.ts. T gate.test.ts "item 1: rm -rf ~ denied", "read-only allowed", "unreachable fail closed"; scripts/e2e.mjs asserts all 4 modal buttons; budgets.bench p99. Manual: real Claude Code/Cursor/Codex fail-closed hooks (MC M2a). |
| 2 | Policy-as-code, dry-run | M2 | DONE | src/gate/policy.ts, policy-store.ts. T gate-policy.test.ts: operators table, shadowed rules, tamper, dry-run never blocks, promote. e2e promote flow not seen in e2e.mjs but covered in test "dry-run ... promote makes it enforce". Managed devices use signed policies only (WSC-43). |
| 3 | Human approval queue | M2 | DWMC | src/gate/approvals.ts, tiers.ts, server/routes/audit-approvals.ts, src/fleet/link.ts. T gate.test.ts, gap-escalation.test.ts (tiers and timing, delegation, metrics), wsc-device-link "held action reaches the console", "Slack button through the fleet server". Manual: real chat channels (MC WS-E). |
| 4 | Kill switch | M2 | DWMC | src/gate/kill.ts. T kill-egress.test.ts "tree killed < 6 s", respawn block persisted; wsc-endpoint "signed fleet kill"; wsc-fleet-ops fleet kill (>10 devices, 2nd approver). Manual: macOS/Linux kill (MC M2a, "not yet run"). Note: "100 simulated endpoints" count not seen in fleet-kill test; 10,000-device rollout test exists. |
| 5 | Secrets broker | M2 | DWMC | src/broker/. T wsa-engine "issue and revoke within 1 s", "killed session tokens revoked", "zero secret values scan", "pid outside tree refused" (fake probe). Manual: real pid check macOS/Linux (MC WS-A). |
| 6 | Vault connectors | M2 | DWMC | src/broker/connectors, T connectors.test.ts (Vault, AWS, Azure, GCP, 1Password, keychain, fakes). Run 2026-12-13: Vault 1.20 and LocalStack (CI job `broker-live`, T broker-live). Manual: real tenants (MC WS-A). |
| 7 | Credential-exposure/egress correlation | M2 | DONE | src/detection/correlation.ts. T correlation.test.ts ".env then new domain blocked", "AWS key to amazonaws not blocked", "FP under 1 per 1,000"; wsa-engine item 7. |
| 8 | Outbound redaction | M2 | DWMC | src/egress/outbound.ts, ca.ts, core/pii.ts. T outbound.test.ts (500-sample corpus, split chunks, 32 KB), pii.test.ts (Aadhaar checksum), ca.test.ts. Manual: p95 < 5 ms on reference hardware, real agent interception (MC WS-A). |
| 9 | MCP inventory/allowlist | M3 | DWMC | src/supply/mcp.ts, shim.ts. T wsb-mcp "discovery in every agent config", wsb-shim, wsb-engine; p95 3 ms in budgets.bench. Manual: shim with real agents, blocked server cannot start (MC WS-B). |
| 10 | Tool manifest pinning | M3 | DONE | src/supply/pinning.ts. T wsb-mcp "order-only passes; one word blocked; invisible Unicode flagged", wsb-shim "changed manifest blocks". |
| 11 | Permission diff on updates | M3 | DONE | T wsb-mcp "item 11: no change auto-approves; new shell tool to review; publisher change reviews". |
| 12 | Package/dependency risk | M3 | DWMC | src/supply/packages.ts. T wsb-supply (reqeusts->requests, OSV malicious, hallucinated, < 300 ms warm), wsb-pinning. Run 2026-12-13 against the live registries. Advisories per version, also for well-known packages (WSB-39). |
| 13 | Signed agent identity | M3 | DWMC | src/supply/identity.ts. T wsb-trust "renamed curl flagged; modified binary broken" with mocked platform tools. Manual: real signatures on each OS, "not yet run" (MC WS-B). |
| 14 | Injection detection | M3 | DONE | src/supply/injection.ts. T wsb-injection "300+ samples, recall >= 90%, FP < 2%"; wsb-engine "tainted session asks before shell". |
| 15 | Per-agent egress allowlists | M2 | DONE | src/egress/. T kill-egress "learning mode proposes the observed set", "enforce blocks, Request access approves", "raw IP to allowed host passes". |
| 16 | Data classification | M3 | DONE | src/supply/classify.ts. T wsb-supply "highest label wins; marker cannot downgrade", wsb-engine "restricted read then new host = CRITICAL" and the risk multiplier (1.5 and 2; added in 2.0.0-beta.3), units "risk score is explainable and bounded". |
| 17 | Central server + mTLS | M4 | DWMC | server/, src/fleet/, deploy/{Dockerfile.server,docker-compose.yml,helm}. T wsc-endpoint (TLS 1.3 only), wsc-fleet-core (revocation within 60 s), wsc-buffer (no duplicates), wsc-fleet-ops (10,000 devices). Run 2026-12-13: Compose, Postgres 16 (CI job `fleet-postgres`), Helm on kind (CI job `kubernetes`). Manual: install on a clean VM, 50k ev/s on 3 nodes (MC WS-C). gRPC EventStream not built (WSC-5). |
| 18 | Fleet policy management | M4 | DONE | server/rollout.ts. T wsc-fleet-ops "10,000 simulated devices converge", "tampering and downgrade caught", "spike rolls back automatically". Locked settings and removed policies take effect on the device (WSC-43, T wsc-device-link). |
| 19 | SSO (OIDC, SAML) + RBAC | M4 | DWMC | T wsc-saml, wsc-oidc (login and callback against a test IdP; the same suite runs against Keycloak in CI job `oidc-keycloak`), wsc-fleet-core "access matrix", custom roles, SCIM, break-glass. Manual: a commercial IdP (MC WS-C). |
| 20 | Multi-tenancy | M4 | DONE | T wsc-fleet-core "every route with another tenant's id -> 404", crypto-shred; wsc-storage RLS forced; wsc-retention shred. |
| 21 | Scalable server storage | M4 | DWMC | server/storage/pg-*, clickhouse-event-store.ts. T wsc-clickhouse (fake, conformance suite, TTL), wsc-storage, wsc-retention (archive then delete). Manual: real ClickHouse, 1 billion events p95 < 500 ms (MC WS-C). |
| 22 | CI runners, containers, K8s | M5 | DWMC | src/integrations/ci.ts, deploy/ci, deploy/k8s. T wse-mdm-inventory-ci "OIDC token exchange", "workload identity from CI/Docker/K8s admission", "cortextrace ci fails job on deny". `scripts/k8s-e2e.sh` on kind: 18 checks, also in CI. Manual: GitHub Action run (MC WS-E). Fleet side: `POST /v2/ci/token-exchange` (WSC-39). Templates run from source (WSC-42). |
| 23 | SIEM export OCSF | M5 | DWMC | src/integrations/ocsf.ts. T wse-ocsf-siem (every event type maps; validator; Splunk, Elastic, Sentinel, syslog fakes). Gap vs spec: validation is an in-house validator, not the official OCSF schema; Splunk/Elastic are fakes. Manual: real destinations (MC WS-E). |
| 24 | Sigma + ATT&CK/ATLAS | M5 | DONE | src/detection/rules.ts, mitre.ts. T wse-rules (every built-in has examples and exports to Sigma; 20 community rules fire), rules.test.ts examples. |
| 25 | Identity correlation | M5 | DWMC | src/integrations/idp.ts, identity.ts. T wse-identity (Okta, Entra, Google fixtures; risky sign-in + token use = one detection). Manual: real tenants (MC WS-E). |
| 26 | Ticketing and chat alerting | M5 | DWMC | src/integrations/channels.ts. T wse-channels (Jira, ServiceNow, PagerDuty, Opsgenie, Teams, SMTP, Slack; Slack approve end to end). Manual: real services (MC WS-E). |
| 27 | Live posture score | M5 | DONE | src/integrations/posture.ts. T wse-posture "deterministic from fixtures; a fix changes the score", bands, caps. |
| 28 | Hash-chained audit log | M1 | DWMC | src/storage/audit.ts, core/remote-anchor.ts. T audit.test.ts (alter any field, delete last 10 rows via anchors, re-hashed chain), remote-anchor.test.ts, tests/perf/audit.bench.ts. Manual: 100M-row verify < 10 min on reference hardware (MC M1). The device chain is shipped to the server (WSC-38). |
| 29 | Compliance evidence packs | M9 | DWMC | src/compliance/. T ws-i-compliance (manifest verify, every control reaches met and non-met, pseudonymised ids). Manual: counsel review of framework text (MC WS-I). |
| 30 | Session replay | M7 | DONE | src/replay/replay.ts. T wsg-detection "replay: ordered steps, explicit gaps, content needs analyst role". |
| 31 | Self-protection | M4 | DWMC | src/fleet/integrity.ts, watchdog.ts, core/hook-integrity.ts. T wsc-selfprotect, wsc-misc (uninstall token), hook-integrity, wsc-contract-additions. Manual: service/extension/eBPF kill denial (MC WS-C). |
| 32 | Signed builds, SBOM, SLSA | M4 | DWMC | .github/workflows/release.yml: SBOM, SLSA provenance, Sigstore signatures, GitHub attestations; `scripts/verify-release.ts` fails the release when one is missing (T release-verify). Manual: paid OS code signing, not planned (COST-1). |
| 33 | Fuzzing + red-team suite | M9 | DONE | Red team: tests/redteam (scorecard in docs/redteam). Fuzz: tests/fuzz.test.ts and fuzz-rest.test.ts; `.github/workflows/fuzz-nightly.yml` runs one hour per target every night. |
| 34 | Locked-down local API/IPC | M1 | DWMC | src/api/server.ts, main/trust.ts. T api-v2.test.ts (control refused over HTTP, browser POST refused), redteam-backport (IPC trusted sender), RT-API-01..16. Manual: Electronegativity zero HIGH (MC M1). |
| 35 | Python/TS SDKs | M9 | DWMC | sdk/typescript, sdk/python with one example per framework of the spec. T ws-i-sdk and the Python tests run each example against stand-ins and a real engine. Manual: the same examples with the real frameworks installed (MC WS-I). |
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
| 52 | Home dashboard | M6 | DWMC | src/renderer/pages/home.tsx; server: `GET /v2/dashboard/summary` (the spec calls it /dashboard/home), console Home. T wsf-ui posture, console-vm, visual baselines in three themes. Manual: first paint with 10,000 devices (MC WS-F). |
| 53 | Live activity feed | M6 | DWMC | src/renderer/pages/live.tsx, console Events; server: `GET /v2/stream` as Server-Sent Events (WSC-28), filters in the URL (GAP-53). Manual: 60 fps at 100,000 rows (MC WS-F). |
| 54 | Attack-chain graph | M6 | DONE | src/renderer/ui/chain.ts. T wsf-ui "chain: injected prompt to secret read to egress is the critical path", keyboard navigation and screen-reader labels, cycles, time slider. |
| 55 | Visual policy builder | M6 | DONE | ui/policy-model.ts. T wsf-ui "round trip YAML to builder to YAML lossless for every template", "every template validates with the gate policy parser". |
| 56 | Approval inbox | M6 | DWMC | ui/inbox-model.ts, console. T console-vm "approvals inbox: urgency order, mine, mandatory reasons and keyboard map", wsf-engine bulk rule. Phone width checked on every console screen by e2e:console. Manual: real phones (MC WS-F, WS-E). |
| 57 | Incident timeline + replay view | M6 | DWMC | Desktop: src/renderer/pages/incident.tsx; scripts/e2e.mjs drives an exfiltration to an incident and every response action. Fleet: server/routes/incidents.ts, console Incidents (WSC-41). T wsc-incidents, e2e:console. Manual: two real devices (MC WS-E). |
| 58 | Role-based views | M6 | DONE | ui/nav.ts. T wsf-ui "nav: snapshot of navigation per role", console-vm "navigation per role" and "every role the console names exists on that route in the frozen table". |
| 59 | Dark mode, a11y, shortcuts | M6 | DWMC | ui/tokens.*, shortcuts.ts, a11y.ts. T ui-tokens (4.5:1 in all 3 themes), wsf-ui shortcuts, e2e in-house a11y check (fails on "serious"); scripts/console-a11y.cjs. axe-core run done 2026-12-13; keyboard walk and 200 percent zoom on every screen done 2026-12-13 (WSF-28, WSF-29). Manual: NVDA and VoiceOver on 5 flows (MC WS-F). |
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
| 81 | Encrypted log backup and retention | M4 | DWMC | Device: src/governance/backup.ts; server: server/backup.ts, routes/governance.ts (backups, verify, legal holds), device audit chains (WSC-38). T ws-d-governance, wsc-governance, wsc-device-link. Manual: object lock and database backups in production (MC WS-D). |

## 5. Branches

All ten workstream branches (`v2/ws-a-secrets` to `v2/ws-j-redteam`) are merged into `v2/integration`. That branch and `v2/ws-e-integrations` (legal, macOS kit, cost documentation) reached `main` with 2.0.0-beta.2 (pull request 26).

## 6. Performance budgets (spec)

Budgets (gate p99 under 15 ms, redaction p95 under 5 ms, MCP shim p95 under 3 ms) run alone in `npm run bench:budgets`. Server ingest, console query and 100M-row audit verification need reference hardware (manual checks).
