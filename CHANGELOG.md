# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Fixed
- Linux `.rpm`: on a Fedora set up to skip optional packages the app did not start, because the package did not name two libraries it needs (ALSA and GBM). They are now package dependencies.
- Linux `.rpm`: uninstalling left three empty folders under `/opt/Cortextrace`. The package now removes them.
- Linux `.rpm`: upgrading removed the `cortextrace` command from the path (the app menu entry kept working). The command is now kept, also when upgrading from 2.0.0-beta.3.

## [2.0.0-beta.3] - 2026-12-14

### Fixed
- Risk score: data that leaves after a session read confidential or restricted data now counts 1.5 or 2 times, as specified. Before, only an alert was raised. The session page shows the multiplier.
- Risk score: alerts raised by the engine itself (for example restricted data read, then sent out) now count in the session and agent score at once, not only after the next finding of a rule.
- Linux `.deb`: on a minimal Ubuntu or Debian the app did not start, because the package did not name every library it needs (ALSA first of all). They are now package dependencies. For 2.0.0-beta.2, see [Install](docs/INSTALL.md#linux).
- User guide PDF: links between the guide and the repository pointed to a local path. They now open the page on GitHub.

### Changed
- The README and `product-release/` describe version 2, with a new product guide a 30-second video, flow charts and a map from each feature to its code. The version 0.1.0 package moved to `product-release/v0.1.0/`.

## [2.0.0-beta.2] - 2026-12-13

Second public beta. 2.0.0-beta.1 was tagged and built but never published; its release step rejected the newer signature formats.

### Fixed
- Runaway-loop protection: file changes seen only by the filesystem watcher (a build or render rewriting its output) were counted as repeated agent calls and paused the session. They are no longer counted.
- Resuming a paused session did not stick: a repeat window that slid and refilled paused the session again within seconds. The count restarts after a pause and on resume.
- A paused session now still allows read-only actions; writes, commands and other risky actions stay denied.
- Attack-chain node labels overflowed their boxes (cut by character count, not width). Labels are now fitted by measured width, and the built-in checker reports node text outside its shape as a serious issue.
- Sensor watchdog: after the computer slept, or while the app was starved of CPU, the app could report "Advanced protection stopped reporting" although the sensor was fine. Time the app itself did not run is no longer counted as sensor silence. This was also an intermittent test failure under load.
- Windows: turning off "Start at login" did not remove the login item. A development run no longer registers itself to start at login.
- Console: Sign out now ends the session on the server. Before, only the browser forgot it, and a copied token worked until its idle or lifetime limit. Switching tenant ends the session it leaves.
- SIEM export: records are now checked against the published OCSF 1.3.0 schema. HTTP events lacked two required fields, PATCH used an id that does not exist in 1.3, API events carried a `device` field the class does not have (the device id is now in `src_endpoint.uid`), and some process and sign-in events lacked an identifier. A strict SIEM could have rejected these.
- Managed devices: the settings a fleet bundle locks are now locked on the device. Before, a local admin could set the gate back to observe, or change and delete company policies. Policies not signed by the fleet are no longer used there, and a policy taken out of a bundle (or rolled back) is removed from the device.
- Approvals in the console now decide the action on the device. Before, held actions were never sent to the server, so a managed device could only be answered at the device.
- Slack, Teams, Jira, ServiceNow and canary callbacks reach the device through the fleet server. Register the callback URL shown on the channel.
- CI jobs: the server side of the token exchange was missing, so `cortextrace ci` could not upload events. Enrol repositories under `ci.repos`.
- CI templates and container files: they installed an npm package and pulled images named `cortextrace`, which this project does not publish; someone else could have claimed those names. They now build and run from this repository's source, and the GitHub action no longer pastes its input into a shell script. The engine image lacked dependencies it needs to start; they are installed now.
- A device request that met a connection the server was just closing failed; it is now retried on a new one. Stopping many processes on Windows uses one call instead of one per process, and that call runs at high priority so a busy machine does not delay it.
- Large compressed telemetry: on a computer with all cores busy, a 32 MB compressed OTLP body could take tens of seconds to be answered or refused. Decompression now uses larger chunks and answers in about a second.
- Keyboard: table rows that open details (sessions, agents, alerts, identity, MCP servers and others) could only be opened with the mouse. Enter and Space now work, and the end-to-end run fails on a mouse-only row.
- Accessibility, from a full axe-core run: heading order, contrast of switched-off graph filters, checkbox target size, names of icon buttons and menus, unnamed table columns, and the risk level is now read out and not only shown as a colour.
- Held actions: the "approve or block" dialog and the side panels did not take the keyboard focus, so Tab moved through the page behind them. Focus now moves in, stays inside and returns.
- Console: the panel with event details lay under its own dark overlay; a click on one of its buttons closed it. On phones and tablets the closed menu could still be reached with the Tab key.
- Zoom: at 200 percent the time range, some tabs and wide lists of the desktop app were cut off. The layout now wraps.
- Fleet server on a real Postgres: lists could not be saved, servers that started together could collide, and the server stopped when its database was not ready yet.
- Fleet server certificate: a server with its own CA now sends its root certificate and renews its certificate in time; your own certificate can be used instead.
- Restore drill: it needed about 1 GB of memory and could get the server stopped on Kubernetes. It now uses temporary tables in the server's database and about 140 MB.
- Helm chart: it could not be installed at all (a template included itself). The Kubernetes admission webhook pointed at a service that did not exist; `cortextrace admission` and `deploy/k8s/webhook.sh` provide it.
- Incidents: the same attack on two devices stayed two incidents when the address was only in the command text.
- Vault: a login through AppRole or Kubernetes was not renewed when it ended, so secrets stopped until a restart.
- Package checks: well-known packages were never checked for advisories, and the answer for one version was used for all versions.
- Settings sent by device management (MDM) were ignored by the installers. The generated scripts now write them where the app reads them.
- Fleet server: there was no way to add a second person. Bind a role to an email address to invite them, or connect your identity provider through SCIM, which had no address until now.
- Compose and Helm: secrets such as the OIDC client secret could not be passed to the server. Use `deploy/secrets/server.env` or `server.envFromSecret`.
- The `cortextrace` command named in the documentation did not exist after an install. `npm install --global .` in the source folder now provides it.
- Kubernetes admission webhook: while it was being updated or restarted, a new pod in an enforcing namespace could be refused or wait ten seconds. A stopping webhook pod now answers until the cluster has stopped using it.
- A computer that just joined a fleet, or just started, showed as offline for the first ten seconds. It now contacts the server at once.
- On a very busy computer, connecting an agent could fail with "curl was not found" although curl is installed.
- Windows: `cortextrace run`, `cortextrace ci` and the package checks broke arguments that contain spaces or quotes, and could not start tools installed as `.cmd` files in some cases.
- Console: dates in the future were all shown as "soon". They now say in how many minutes, hours or days. Empty lists explain what fills them.
- Release verification accepts cosign's bundle format and the SLSA generator's Sigstore v0.3 bundle, still checking every field.

### Added
- Fleet incidents: the server groups alerts of all devices into incidents. The console has a list with the time left to acknowledge, and an incident page with timeline, attack chain, replay, notes, owner, stop session, isolate, merge, split and a report.
- The desktop app can join a fleet server with the command shown in the console. The command carries the fingerprint of the server's certificate, so the first connection is already checked.
- Reports show the posture trend over time. The setup checklist of the console also tracks the SIEM or chat channel and the first compliance report.
- Devices send their tamper-evident audit log to the server; the console shows it on the device page and checks the chain.
- Console: API keys can be created, listed and revoked under Users and roles.
- User guide: five new chapters for organisations (fleet server with Postgres and Keycloak, web console, Kubernetes and CI, vaults and other connections, feature reference).
- Approvers can ask a question from the console; it appears on the held action in the desktop app and the answer goes back.

### Changed
- Windows: the MSI now installs for all users of the computer, as device management expects. The EXE still installs per user.
- Helm: one replica by default; more need a volume that several pods can write.
- Helm: `image.repository` is now required. Compose builds the server image itself.
- Dependencies updated: Electron 44.12.2, React 19.3.1, Vite 8.4.2 and build tools. `npm audit` reports no high or critical issue; the moderate ones left are in the installer build tools (electron-builder), which have no fixed stable version yet and are not shipped in the app.

### Tests
- CI now also runs the fleet tests on Postgres 16 and ClickHouse, the vault connectors against Vault and a simulated AWS, and the Helm chart, engine DaemonSet and webhook on a Kubernetes cluster.
- Every console screen is checked at phone and tablet width.
- Fleet kill to 100 devices with per-device status, scheduled reports across time zones and daylight saving changes, and OCSF records against the published schema.

## [2.0.0-beta.1] - 2026-12-09

First public beta of v2. Every `v2.0` section below ships in this release (spec: docs/V2_SPEC.md, decisions: docs/V2_DECISIONS.md, manual checks: docs/V2_MANUAL_CHECKS.md).

### Release status
- CI is green on Windows, Linux and macOS: unit and integration tests, desktop and console end-to-end runs with visual regression, the native sensor (Windows, Linux), the anchor receiver, Keycloak OIDC login and the macOS self-test kit.
- Builds are unsigned (no paid certificates). The release workflow (.github/workflows/release.yml) produces an SBOM, SLSA provenance, Sigstore signatures and GitHub build attestations for each artifact; it runs when the release tag is pushed (docs/RELEASING.md).
- Items marked BLOCKED: ENVIRONMENT UNAVAILABLE in docs/V2_MANUAL_CHECKS.md (kernel components, paid Apple entitlements, real MDM tenants) were not run and are not claimed.

### Fixed during release hardening
- Linux: the process probe returned local addresses in /proc hex form, so the secrets broker refused every SDK `secret()` call on Linux.
- Marketplace: a pack URL on another origin under a local-path index now gets a clear refusal instead of a URL parse error on Linux and macOS.
- Sensor channel: a refusal in the middle of a received chunk stops processing, so the audited reason is the real one (for example "signature invalid").
- Windows: Windows PowerShell 5.1 helpers no longer break when the app is started from PowerShell 7 (inherited PSModulePath).
- Windows sandbox: AppContainer launches use long paths; an 8.3 short path such as `C:\Users\RUNNER~1` cannot be resolved inside an AppContainer.
- CI ingest token: signatures are compared in canonical form, closing a rare acceptance of a re-encoded signature.
- End-to-end runs: native window occlusion, the macOS keychain dialog and GPU-dependent antialiasing no longer affect test results (test harness only).
- Dependencies: `tar` raised to 8.1.5 for a high-severity advisory (build tooling only).
- Windows: the running app no longer locks other applications' `.asar` files it observes (Electron's archive-aware fs kept them open; another app's build or update then failed with EBUSY). The main process uses `original-fs`, and the build fails if plain `fs` reappears.
- Console: counts of one use singular wording ("1 alert", not "1 alerts").
- Interface: text no longer runs outside its box at the minimum window size (1024 x 640). Attack-chain edge labels sit in the gap between nodes, graph labels are decluttered and drawn above nodes, long incident actions wrap, evidence chips and other truncated text show the full value on hover, and wide tables scroll inside their own card instead of the page. The built-in checker now reports text overflow, boxes running past their container and sideways page scrolling.

### Known issues
- On macOS the unsigned app asks for keychain access on first start; the local API starts after the dialog is answered.
- Inside the Windows AppContainer sandbox, Windows PowerShell module auto-loading was unreliable on the GitHub runner image (cmdlets intermittently not recognized); not reproduced on a desktop machine.

## [2.0.0-beta.1] - v2.0 WS-J red team and fuzzing
- Red-team suite (98 runnable scenarios, 1 pending: the native uninstaller, BLOCKED: ENVIRONMENT UNAVAILABLE; MCP, secrets, fleet, consent and chat-approval scenarios run against the integrated M1-M5 code), scorecard in docs/redteam, `npm run redteam`, seeded parser fuzzing.
- Security fixes found by it: Restricted data no longer leaves unflagged to a learned host (gist/paste upload), refused broker caller attestations are audited with a HIGH alert, fail-closed gate for oversized or invalid hook fields, long-command truncation, egress host canonicalisation and loopback checks, custom-agent engine-event spoofing, config/policy weakening gaps, key-substring redaction, OTLP malformed-structure hardening, exact renderer-page IPC trust.
- Found by the M7 scenarios: DNS lookups after a credential read now raise `exfil_correlation` and the DNS-encoded-data gate rule covers flags, `drill` and `Resolve-DnsName`; canary decoys are matched after path normalisation (`../` detours); the gate deny reason no longer says canary.


## [2.0.0-beta.1] - v2.0 WS-H Privileged sensor (items 62 to 75)

See [docs/SENSOR.md](docs/SENSOR.md). The native sensor in `sensor/` is source for review and was not compiled or run; manual checks are in `docs/V2_MANUAL_CHECKS.md` (WS-H).

### Added
- The engine starts the privileged sensor channel itself (`Engine.refreshSensor`, `src/sensor/trust.ts`, WSH-22): only with `sensor.enabled`, managed mode, consent allowing it, enrolment, a pinned sensor key and a given consent record; stopped on withdrawal. The selective wipe now removes collected company data and the `sensor_*` rows, keeps the audit chain and consent records, and respects a legal hold (WSH-23).
- `SensorManager` (`engine.sensor`): verified-sensor activation gate, telemetry to alerts with ATT&CK ids, fleet-signed device actions (isolate, release, process kill, lock, selective wipe) that are accepted only while a verified sensor is connected and are audited before and after; fail closed when the sensor is absent, silent or its hello signature is wrong.
- Endpoint logic with tests: application allowlisting, device control, DLP decisions, work-profile scope, compliance checks and health score, vulnerability matching, browser extension risk and policy documents, ransomware guard and rollback cache, phishing scoring, process tree, hunt, restorable quarantine, privileged-mode settings.
- `sensor.*` config (off by default, weakening rules), `sensor_*` tables, read-only `GET /api/v2/sensor/status` and `/api/v2/sensor/commands`, DNS canary hook `engine.canaryDns`.
- `sensor/`: Rust core, Windows minifilter, ETW and WFP backend, Linux eBPF programs and loader, macOS Endpoint Security client, packaging notes; TypeScript-generated authority parity fixtures for the Rust core.
## [2.0.0-beta.1] - v2.0 WS-I SDKs, compliance evidence, rule marketplace

### Added
- Python and TypeScript SDKs (item 35) with framework examples run in CI against a real engine; SDK badge in the Agents screen. See docs/SDK.md.
- Compliance evidence (item 29): ISO 27001, SOC 2, EU AI Act, NIST AI RMF and DPDP mappings (informational, not legal advice), control status, daily snapshots, gap tasks, signed evidence packs with offline verification (`cortextrace compliance verify`), Compliance screen. See docs/COMPLIANCE.md.
- Community rule marketplace (item 36): signed rule packs verified against pinned keys, dry-run first install, promotion, revocation, downgrade refusal, `pack:tool` CI tool, Marketplace screen. See docs/MARKETPLACE.md.
- SDK `secret()` and `scan_untrusted()`/`scanUntrusted()` (Python and TypeScript) run on the WS-A secrets broker (short-lived scoped leases, gated as `secret_request`, revoked at TTL and at session end) and the WS-B injection scanner (`POST /api/v2/injection/scan`); decision WSI-22.
- Marketplace content types `mcp_reputation` and `egress_template` (WSI-20): signature-verified, dry-run first, promotion audited; egress promotion needs admin and a reason.
- Release key placeholder `src/marketplace/release-key.ts` with a test-only stand-in; the owner must generate and pin the real key (WSI-21, manual check).
- Signed envelope payload types `rule_pack` and `evidence_pack` (additive contract change WSI-CR1, WSI-18).
- SDK workload identity (WSI-23): `identityFile` / `identity_file` registers the agent and signs every event batch with Ed25519; the engine then refuses that agent's unsigned batches. New routes `POST /api/v2/sdk/register` and `POST /api/v2/sdk/events`.
- Compliance and Marketplace pages follow the WS-F UI rules (strings via t(), skeleton and error states, typed phrase and reason for destructive actions) and are in the desktop navigation.
- Config: `marketplace.*`, `compliance.frameworks`. Routes: `/api/v2/compliance/*` and `/api/v2/marketplace/*` (read), `/api/v2/control/{compliance,marketplace}/*` (socket only).
## [2.0.0-beta.1] - WS-G advanced detection

### Added
- Anomaly baselines (item 37), canaries and honey files (38), sandboxed execution (39), usage, budgets and runaway-loop pause (41), browser automation detection with a native messaging host (43), file snapshots and rollback (44), session replay (30), signed offline bundles and air-gapped mode (46). See [docs/WSG_ADVANCED_DETECTION.md](docs/WSG_ADVANCED_DETECTION.md) and decisions WSG-1 to WSG-13.

## [2.0.0-beta.1] - v2.0 M6 UI screens (WS-F)

Items 52 to 61; see [docs/V2_UI.md](docs/V2_UI.md) and decisions WSF-1 to WSF-24.

### Added
- Home dashboard led by the posture score, with top actions, tiles, charts and lists (item 52).
- Live feed with URL filters, saved views, pause with buffer, group by session and export (item 53).
- Attack-chain graph and session replay on the incident and session pages (item 54), and the incident page with SLA, response and notes (item 57).
- Visual policy builder with templates and sample matches (item 55); approval inbox with keyboard shortcuts (item 56).
- Role views and a view switcher (item 58); command palette, shortcut sheet, density, high-contrast theme and an in-house WCAG check run by e2e on every page (item 59).
- Health check with fix paths and a safe self-test (item 60); local executive reports as Markdown, CSV and print layout (item 61).
- IPC `selftest.run` and `export.save`; `disk_free_mb` in system health; samples in the policy back-test.
- Executive reports (item 61): PowerPoint (PPTX) export without a new dependency, logo and accent colour on HTML, PDF and PPTX with text kept at 4.5:1, and scheduled reports written to a folder (`reports.schedules`, audited as `report.scheduled`); golden files for the report model.
- Offline banner; a confirmation dialog with impact, reason and typed phrase for kill session, promote and remove policy, egress enforce and rule removal, evidence deletion and integration removal; `reason` on `policy.promote` and `maintenance.retention`.
- `tests/wsf-rules.test.ts` (static UI rules) and a strings guard that covers every page.

### Changed
- `ui.theme` also accepts `high-contrast`. The Approvals page is the inbox (the multi-select bulk bar was removed).
- All page copy moved into `src/renderer/ui/strings-pages.ts`; pages show a skeleton, then an error with a support log id and Retry, when their first load fails (they used to show "Loading" forever); empty states offer a next step.
- Adding a report delivery folder needs the admin role and a reason (a weakening change).

### Fixed
- The report text read "The score is no earlier history to compare with" and lower-cased acronyms in recommendations ("12 mcp servers").

## [2.0.0-beta.1] - v2.0 WS-A Secrets and outbound (M2b)

See [docs/BROKER.md](docs/BROKER.md) and [docs/REDACTION.md](docs/REDACTION.md); decisions WSA-1 to WSA-15 in [docs/V2_DECISIONS.md](docs/V2_DECISIONS.md).

### Added
- Secrets broker: references instead of values, short-lived leases, dynamic credentials minted and revoked at the vault, revocation at TTL, session end, kill and shutdown, `cortextrace run --secret NAME=ref:ID`, raw-key discovery. A request passes the gate as `secret_request` and the caller is verified by session credential, pid in the session's process tree and connection ownership.
- Vault connectors: HashiCorp Vault, AWS Secrets Manager and STS (hand-written SigV4), Azure Key Vault, Google Secret Manager, 1Password, OS keychain; health checks, backoff, request coalescing, write-only connector credentials.
- Outbound redaction in the egress proxy: secret and PII detectors (Aadhaar, PAN, card, IBAN, phone, email, IP, custom), typed HMAC placeholders, redact, block and log-only modes, reversible mode including streams, gzip/deflate/brotli bodies, per-chunk carry-over; opt-in per-run TLS interception with a per-device, name-constrained CA (`cortextrace run --intercept`).
- Credential-exposure correlation: secret touched then egress scored per session, agent and process tree; synchronous block at the threshold after a 7-day learning period; vendor-default exceptions; Block destination, Mark as expected (30 days).
- Secrets screen (references, live tokens, vaults, raw keys, redaction log and test box, exposure alerts), developer toast, IPC channels `broker.*`, `redaction.*`, `exposure.list`, `destination.block`, `detection.mark_expected`.
- API: `POST /api/v2/broker/request`, `GET /api/v2/broker/tokens`, `POST /api/v2/control/broker/tokens/{id}/revoke` (control router), `GET /api/v2/redactions`, `POST /api/v2/redaction/test`.
- Config: `broker.*`, `redaction.*`, `egress.correlation_window_s`, `egress.block_threshold`, `egress.correlation_learn_days`, `features.broker`, `features.redaction`; every weakening needs the admin role and a reason.
- Dependency: `@peculiar/x509` (MIT) for the CA.

## [2.0.0-beta.1] - v2.0 WS-B: MCP and agent supply chain

### Added
- **Pinned registry hosts (item 12 security).** Registry, OSV and threat-feed fetches go only to a pinned host list over HTTPS with certificate validation on plus SPKI pins (primary and backup per host) and pinned redirects. A mismatch fails closed (the verdict follows the offline rule), raises a HIGH `supply.pin_mismatch` alert and is audited. New `packages.registry_pins` key; changing or removing pins is a weakening.
- **MCP inventory and shim (items 9 to 11).** Discovery from the agent configs of Claude Desktop and Code, Cursor, VS Code, Windsurf, Cline, Roo, Gemini CLI, Antigravity and Codex (plus workspace `.mcp.json`), running MCP processes and egress; status per server (allowed, blocked, pending review, allowed on selected devices); `cortextrace mcp-proxy` shim with strict JSON-RPC validation, a 4 MB cap, manifest pinning (SHA-256 of the canonical manifest), tool-poisoning and shadowing scans, permission diff with auto-approval rules, config rewrite with backup and drift detection. New screen: MCP and Tools.
- **Package checks (item 12).** Install commands and lockfile changes are checked for typosquats (with the intended package), nonexistent (slopsquatted) names, malicious OSV entries, age, downloads, maintainers and threat-intel matches; offline verdicts are marked stale. `POST /api/v2/packages/check`, Packages screen.
- **Prompt-injection detection (item 14).** Content provenance, a rule pack with invisible-text, encoded-payload and hidden-HTML detectors (multilingual), taint-aware gating, chain view, research repos, false-positive tuning. `POST /api/v2/injection/scan`. Red-team corpus of 518 samples: recall 99.8 percent, false positives 0 of 200.
- **Data classification (item 16)** by path, repo remote, file pattern and marker file; events carry the label; confidential or restricted reads before egress raise severity. `POST /api/v2/classify`, Classification screen.
- **Git guardrails (item 40):** force-push to protected branches, unknown remotes, history rewrites, destructive resets outside the workspace and secrets in commits, decided on the command line; opt-in managed hooks.
- **LLM allowlists and shadow AI (item 42):** provider catalogue, region and model allowlists, local-only for restricted data, AI Providers screen.
- **Agent identity (item 13):** Authenticode, codesign and dpkg/rpm verification against an expected-publisher table, exceptions workflow, workload keys for custom agents.
- **Threat intelligence (item 45):** signed JSON, STIX 2.1, TAXII 2.1 and URLhaus feeds, ingest matching, 30-day retro-hunt, suppression with reason, stale-feed handling. Threat Intel screen.
- Config keys `mcp.*`, `packages.*`, `injection.*`, `classification.*`, `git.*`, `llm.*`, `identity.*`, `intel.*` with weakening rules; migration of 14 tables; decisions WSB-1 to WSB-30 in [docs/V2_DECISIONS.md](docs/V2_DECISIONS.md); guide in [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md).

### Fixed
- `contentText` included structural keys such as `type` in the text it scanned.
## [2.0.0-beta.1] - v2.0 WS-D governance

### Added
- Consent and notice (items 76 to 78): notice generated from the active configuration, full-window first-run screen on managed devices, signed append-only consent records, withdrawal in Settings > Privacy (desktop only), restricted mode, `cortextrace consent accept` for headless engines.
- Escalation (item 79): routing, fair-process messages, acknowledgement SLA, exceptions, grouping of system-caused failures.
- Encrypted backups, off-device replica, restore drills, legal holds and signed audit retention cuts (item 81).
- Read routes `/api/v2/consents`, `/escalations`, `/backups`, `/legal-holds`, `/audit`, `/consent/notice`, `/consent/history`; Consent and Escalations pages; Settings > Backups. See [docs/GOVERNANCE.md](docs/GOVERNANCE.md).
## [2.0.0-beta.1] - WS-C Fleet server

### Added
- Web console (`console/`, React 19, Vite, `@cortextrace/ui`): sign-in through the existing OIDC and SAML flows, Home with the posture score, devices and device detail with lock, wipe, isolate, release, uninstall token and revoke, enrolment tokens, policies with dry run, promote, signed bundles and staged rollout, the approvals inbox (keyboard and mobile), events and alerts, users, groups, roles and tenants with a tenant switcher, audit log with chain verification, the setup checklist, role-based views, and a "not available on this server yet" state for routes this build does not serve. Served by the fleet server under `/console/` with a strict CSP (`console:` config, `npm run build:console`, WSC-23 to WSC-27, `docs/CONSOLE.md`).
- Tests: `tests/wsc-console.test.ts` (static serving, CSP, auth guard), `tests/console-vm.test.ts` (view models and guards), `npm run e2e:console` (Electron over every screen, in-page accessibility and contrast check).
- Self-hosted fleet server (`server/`): mutual TLS 1.3 only, internal root and issuing CA, 30-day device certificates renewed from day 20, hashed enrolment tokens, per-device revocation that bites within the 15 s auth cache.
- Postgres schema with forced row-level security on every tenant table (tested on PGlite), per-tenant data and signing keys, crypto-shredding, MSP child tenants audited on both sides, reversible migrations.
- Routes for devices, enrolment, policies, signed policy bundles (staged rollout, automatic rollback), fleet commands (kill, lock, wipe, isolate, release with second approver and typed confirmation), ingest (gzip and zstd, de-duplication, quotas), a query API with a cost guard, audit verify and export, the approvals inbox, API keys, role bindings and OIDC sign-in.
- Endpoint client and agent (`src/fleet/`): `cortextrace engine --enrol`, signed bundle and command verification with rollback and replay protection, event shipping; `cortextrace verify <file>`; config keys `fleet.*`, `kill.fleet_requires_second_approver`, `self_protect.level`.
- Uninstall tokens and silent-device detection (item 31).
- Contract additions (decisions WSC-17 to WSC-19, all additive): uninstall-token routes (item 31), bundle long-poll for devices (`?wait=`, `have`, `version`), custom and deny role routes with a last-administrator guard (item 19).
- SAML 2.0 single sign-on (item 19, WSC-20): SP-initiated, HTTP-POST binding, signed assertion required; unsigned, wrong audience, expired, replayed and signature-wrapped assertions are refused. Uses `@node-saml/node-saml` (devDependency).
- ClickHouse `EventStore` adapter and `storage.events` backend switch (item 21, WSC-21): daily partitions, TTL from retention, batched inserts, cursor pages, typed query parameters; tested against an in-process fake and, with `CLICKHOUSE_URL`, a real server.
- Signing keys outside the server (items 18 and 32, WSC-22): `Signer` with local, external-command and AWS KMS (SigV4 over fetch, no SDK) providers; `signing:` config; `signing_keys.provider`/`key_ref` (migration C).
## [2.0.0-beta.1] - v2.0 WS-E Integrations (M5)

### Added
- SIEM export in OCSF 1.3 with Splunk HEC, Sentinel, Elastic, syslog over TLS and signed webhook destinations, at-least-once delivery, dead letters and lag alerts.
- ATT&CK, ATLAS and OWASP tags on every built-in rule, Sigma import (safe subset, unsupported modifiers reported) and export, and a coverage matrix.
- Identity correlation with Okta, Microsoft Entra ID and Google Workspace; risky sign-in plus cloud credential use detection; audited session revocation.
- Account-based policies: sessions bound to a person and an agent account type; `group:` and `account:` policy scopes; personal account in a company repository finding.
- Ticketing and chat alerting (Jira, ServiceNow, PagerDuty, Opsgenie, Slack, Teams, Google Chat, SMTP) with routing, digest, quiet hours, rate limits, two-way ticket sync and chat approvals.
- Organisation posture score with versioned, bounded weights and history.
- Email-aware `email_exfil` detection and Microsoft 365 and Gmail connectors (metadata only); Purview and sidecar label reading with a mapping table and a public-LLM block.
- MDM connectors (Intune, Jamf, Kandji), deployment templates and managed settings that cannot be changed locally; AI inventory and shadow AI report.
- `cortextrace ci`, CI OIDC token exchange, Kubernetes admission review, Docker event parser and deployment assets.
- Integration screens (Posture, Rules and Coverage, Identity, AI Inventory, Notifications, SIEM Export, Connectors), read API routes and IPC channels.

Documentation: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md); decisions WSE-1 to WSE-21.

## [2.0.0-beta.1] - v2.0 STEP 1 Contracts

Frozen interfaces for the parallel v2 workstreams; see [docs/V2_CONTRACTS.md](docs/V2_CONTRACTS.md) and decisions C-1 to C-32 in [docs/V2_DECISIONS.md](docs/V2_DECISIONS.md).

### Added
- Payload contract per event type (`src/core/schema/payloads.ts`), detection detail schemas and sensor event subtypes. Three new event types: `integrity_failed`, `browser_action` and `removable_media`.
- `src/contracts/`, holding:
  - the gate result schema and SDK `guard()` contract;
  - the signed envelope and policy bundle (Ed25519);
  - the `EventStore`, `ConfigStore` and `BlobStore` interfaces, with local adapters and a user-only `FileBlobStore`;
  - the fleet server API: a route table with zod schemas, OpenAPI 3.1 in `docs/fleet-openapi.json`, and gRPC protos in `proto/cortextrace/fleet/v1`;
  - connector interfaces: vault, SIEM/OCSF 1.3, IdP, MDM, ticketing and chat, mail;
  - the sensor protocol: protobuf in `proto/cortextrace/sensor/v1`, with zod mirrors.
- `@cortextrace/ui` in `src/renderer/ui/`:
  - typed design tokens with light, dark and high-contrast themes and reduced motion;
  - severity colour + icon + label;
  - shared components and styles;
  - an i18n string catalogue;
  - prop contracts for the global UI rules.
- `npm run contracts:gen` to regenerate the generated artefacts. Contract tests in `tests/contracts/`, including a freeze guard on every contract schema.

### Changed
- `POST /api/v2/events` refuses the engine-only v2 event types with 422. v1 types are unchanged.
- Text colour tokens now meet WCAG 4.5:1 in every theme: muted text, severity text, the accent as text, and primary buttons.

## [2.0.0-beta.1] - v2.0 M2a Enforcement core (gate, policies, approvals, kill switch, egress)

Personal mode is unchanged by default: the gate starts in `observe` (nothing is held or blocked, hooks stay fail-open), and the egress proxy only applies to agents started with `cortextrace run`. First run and Settings › Gate recommend "Ask on risky actions" with a one-click switch.

### Added
- **Pre-execution gate (item 1)**:
  - Claude Code, Codex and Cursor pre-execution hooks wait for allow, deny or a held decision, and so does `POST /api/v2/gate/decide`.
  - Gate modes are `observe`, `ask_on_risky` and `enforce`, per agent.
  - "Allow always" caches per agent and session. Approval-fatigue detection, timeouts on the monotonic clock (default deny), and `abandoned` when the agent stops waiting.
  - Risky hooks fail closed (`|| exit 2`) in ask/enforce modes; read-only hooks fail open.
  - `gate_decisions` table and `gate_decision` events; read-only actions decide in well under 15 ms p99.
- **Held-action modal and Approvals page (items 1, 3)**:
  - The modal queues held actions with a counter, countdown, "Why held?", and Allow once, Allow always, Deny, and Deny and kill.
  - A reason is required to deny and to allow HIGH/CRITICAL. CRITICAL needs a second confirmation; "allow always" is not offered for HIGH or higher.
  - First write wins between approvers; bulk decisions only for identical low-risk requests; an OS notification when the window isn't focused.
  - Answers only over IPC.
- **Gate policies as code (item 2)**:
  - YAML `cortextrace.io/v2` policies with `eq neq in not_in glob regex gt lt contains exists any all`. Highest priority wins; ties go to the most restrictive decision.
  - RE2-subset regex safety, strict schema, a YAML alias cap, shadowed-rule warnings and a 7-day backtest.
  - Immutable versions with SHA-256 integrity checks: the last good version keeps applying. Dry run with would-decisions, promote, rollback, removal.
  - Weakening needs admin + reason; everything is audited. Gate Policies page with editor, test panel, dry-run report and history.
  - CLI: `policy lint|test|apply`.
- **Kill switch (item 4)**: kills the process tree (SIGTERM then SIGKILL, `taskkill /T` on Windows), marks the session killed, denies its further actions, revokes its proxy access and blocks the agent type for 15 minutes. Reason and confirmation required; audited. CLI: `sessions kill` (headless).
- **Egress control (item 15)**:
  - `cortextrace run` with a loopback proxy and per-session credentials. CONNECT is decided on the host, with no TLS interception.
  - Learning mode with a proposed allowlist and agent templates; enforce mode with host, wildcard, CIDR and port rules; DNS-aware raw-IP matching; DoH flagged and blocked.
  - Blocked connections get `egress_blocked` events and Request access; approving adds a rule.
  - Egress Control page.
- Settings › Gate; first-run recommendation; Gate Decisions page; `yaml` (ISC) dependency.
- Docs: GATE.md, EGRESS.md, V2_DECISIONS.md, V2_MANUAL_CHECKS.md, V2_PROGRESS.md, threat model T21–T27.

### Changed
- Hook commands carry `v=2` markers. Gated hooks wait up to `gate.timeout_s` (agent-side timeout = hold + 15 s). Installed hooks are upgraded automatically (backup, only Cortextrace entries, audited), including when the gate mode changes.
- Claude Code and Codex get two `PreToolUse` entries: read-only tools (fail open) and everything else (gated).
- `Engine.handleHook` is asynchronous; API route handlers may be asynchronous and are aborted when the client disconnects.

### Fixed
- **Security (red-team backport, item 33):** a gated action with a field over its limit (a command padded past 4096 characters, an oversized session id) failed validation and ran without a gate decision. Any gated action with an over-long field is now denied in ask/enforce mode (never decided on a truncated prefix) and raises a HIGH alert in every mode; truncation is used only for storage and display. An action that cannot be validated is denied (fail closed).
- **Security (red-team backport):** `bash -c "rm -rf ~/"` is detected; host names are canonicalised (case, trailing dot) for egress rules, the DoH list and gate network targets; every loopback spelling is refused by the proxy self-access check, also on the resolved address; agents (ingest, custom mappings) cannot submit engine-only v2 event types; adding an enforced allow that outranks a protective policy, narrowing or de-prioritising one, a new per-agent gate override below the default and demoting a v1 policy now count as weakenings; secret-looking key names (`db_password`, `AWS_SECRET_ACCESS_KEY`, `sessionToken`) are redacted; malformed OTLP fields no longer drop the whole batch and kvlist nesting is bounded; only the packaged renderer page is a trusted IPC sender.
- Quitting could show "A JavaScript error occurred in the main process: statement has been finalized" and hang: the final event flush scheduled a tray update that ran after the database closed (present since v0.1). Held gate actions are resolved before shutdown, the store refuses use after close, and shutdown of each listener is bounded at 5 s as a safety net.

## [2.0.0-beta.1] - v2.0 M1 Foundations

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
