# CorteXtrace Enterprise Roadmap

Goal: grow CorteXtrace from a local-first desktop monitor (v0.1.0: agent discovery, hooks, OTLP, 39 detection rules, 10-dimension risk score, SQLite) into an open-source, end-to-end AI agent security platform that any individual, team or enterprise can run. Everything stays defensive, local-first by default, and Apache-2.0.

## Phase 1: From detection to enforcement (the biggest gap)

1. **Pre-execution policy gate.** Use the native hooks (Claude Code, Cursor, Codex) to return allow, deny or ask-human decisions before a command, file write, tool call or MCP call runs. Today the tool observes; this makes it prevent.
2. **Policy-as-code engine.** A YAML or Rego-style policy language: which agent may run which commands, touch which paths, reach which domains, call which MCP tools. Versioned, testable, with a dry-run mode that only logs what would have been blocked.
3. **Human approval queue.** Risky actions pause and wait for approval in the desktop app or by webhook (Slack, Teams), with timeouts and a default-deny fallback.
4. **Kill switch.** One click or API call to suspend an agent session, revoke its hooks and quarantine its workspace changes.
5. **Policy packs.** Ready-made baselines: developer laptop, CI runner, production-adjacent, regulated (finance, health).

## Phase 2: Secrets, credentials and API keys

1. **Secret access broker.** Agents never see raw keys. They request a scoped, short-lived token, and every use is logged against the session.
2. **Credential exposure detection.** Detect when an agent reads .env files, cloud credential files, SSH keys, browser stores or keychains, then flag any network egress that follows (extend the existing secret-access-then-egress heuristic).
3. **Outbound redaction.** Scan prompts and tool outputs leaving the machine for secrets, tokens and PII, and mask them before they reach an LLM API.
4. **Integration with vaults.** Optional connectors for HashiCorp Vault, AWS Secrets Manager, Azure Key Vault and 1Password so enterprises keep their existing secret store.

## Phase 3: MCP and tool supply-chain security

1. **MCP server inventory and allowlist.** Every MCP server on the machine, who installed it, its version, its declared tools and permissions. Unknown servers are blocked or flagged.
2. **Tool manifest pinning.** Hash each MCP server's tool descriptions; alert when a description changes after approval (the rug-pull pattern behind tool poisoning).
3. **Permission diff on update.** When an MCP server or agent extension updates, show exactly which new capabilities it gained before allowing it.
4. **Package and dependency checks.** Flag agent-initiated installs of packages that are newly published, typo-squatted, or have known advisories.
5. **Signed agent identity.** Give each agent and MCP server a verifiable identity, so every action in the trace is attributable to a specific agent, version and user.

## Phase 4: Prompt injection and data exfiltration defence

1. **Untrusted content tagging.** Mark content that came from web pages, issues, emails or files written by others, and raise risk when instructions from it trigger tool calls.
2. **Injection classifiers.** Add a local model or rule set that scores fetched content for hidden instructions, and links the score to the actions that followed.
3. **Egress controls.** Domain allowlists per agent, detection of data leaving through unusual channels (DNS, paste sites, webhooks, git pushes to unknown remotes).
4. **Data classification.** Let organisations label sensitive paths and repos, and raise severity when agents read them and then send data out.

## Phase 5: From one laptop to the whole enterprise

1. **Central server (optional, self-hosted).** Desktop agents stay local-first but can forward signed, redacted events to a team server with mTLS. Deployable by Docker and Helm.
2. **Fleet management.** Push policies to thousands of endpoints, see which machines run which agents, track policy versions and compliance drift.
3. **SSO and RBAC.** OIDC and SAML login, roles for admin, security analyst, developer and auditor, with every admin action audited.
4. **Multi-tenancy.** Separate teams, business units or customers with isolated data and policies.
5. **Scale storage.** Keep SQLite for the desktop, add ClickHouse or Postgres for the server, with retention tiers and cold storage.
6. **Coverage beyond laptops.** Run the headless engine on CI runners, build servers, containers and Kubernetes pods where agents also operate.

## Phase 6: Enterprise security integration

1. **SIEM and SOAR export.** Native outputs for Splunk, Microsoft Sentinel, Elastic, Google SecOps and generic syslog, using OCSF or ECS event formats.
2. **Detection-as-code compatibility.** Export rules as Sigma, and map every rule to MITRE ATT&CK and MITRE ATLAS techniques.
3. **Identity correlation.** Pull identity context from Okta, Entra ID or Google Workspace so a risky agent action is tied to the human behind it.
4. **Ticketing and alerting.** Jira, ServiceNow, PagerDuty, Slack and Teams, with deduplication and incident grouping.
5. **Posture score.** An organisation-wide live risk score across all agents and machines: the "are we secure right now" view for AI agents.

## Phase 7: Compliance, audit and trust

1. **Tamper-evident audit log.** Hash-chain every event so logs can be proven unaltered for investigations.
2. **Compliance reports.** Evidence packs mapped to ISO 27001, SOC 2, the EU AI Act, NIST AI RMF and India's DPDP Act.
3. **Session replay.** Step through exactly what an agent did, in order, with its reasoning, approvals and outcomes.
4. **Privacy controls.** Field-level redaction rules, data residency settings, and a clear guarantee that file contents are never collected unless explicitly enabled.

## Phase 8: Hardening CorteXtrace itself

1. **Self-protection.** Detect attempts by agents to disable, uninstall or tamper with CorteXtrace, its hooks or its database.
2. **Signed builds and SBOM.** Code-sign all installers, publish an SBOM and SLSA provenance with each release.
3. **Security testing.** Fuzz the REST API and OTLP receiver, add a red-team test suite of safe synthetic attack scenarios to the existing e2e tests, and run a public bug bounty or disclosure programme.
4. **Least privilege.** Keep the no-elevated-privileges design; isolate the renderer, lock down IPC and the local API with auth tokens.

## Phase 9: Adoption and community

1. **Rule marketplace.** Let the community contribute and share detection rules and policy packs, reviewed and tested.
2. **SDKs.** Python and TypeScript SDKs so teams building custom agents can emit traces and receive policy decisions natively.
3. **Docs and demos.** A five-minute quickstart, threat scenario walkthroughs, and benchmark numbers (events per minute, decision latency).
4. **Open-core option.** Keep the core free; offer managed hosting, support and compliance packs through AI & ML Consultants later if you choose.

## Suggested order for Claude Code

Start with Phase 1 (policy gate and policy-as-code), then Phase 2 (secrets broker) and Phase 3 (MCP pinning and allowlist). These three turn CorteXtrace from a monitor into a control plane and give the strongest story for enterprises. Phases 5 and 6 come next for scale, then 7 to 9.

## Version 2.0 final scope (supersedes the phases above)

Version 2.0 ships everything below in one release, extending CorteXtrace from individual developers (v1) to enterprise fleets. Data backup and restore of business data stays in v3.

### Instructions for Claude Code

- Keep the v1 core light and unprivileged; put kernel and OS-level capabilities in a separate, optional privileged module that an enterprise admin turns on.
- Build in the order of the sections below; each item ships with tests, docs and a synthetic e2e scenario.
- Follow the design principles at the end for every item.

### A. Enforcement and control

1. Pre-execution policy gate (allow, deny, ask before an action runs)
2. Policy-as-code with dry-run mode
3. Human approval queue
4. Kill switch for agent sessions

### B. Secrets and credentials

5. Secrets broker with short-lived scoped tokens
6. Vault connectors (HashiCorp Vault, AWS, Azure, 1Password)
7. Credential-exposure and egress correlation
8. Outbound redaction of secrets and personal data

### C. MCP and supply chain

9. MCP server inventory and allowlist
10. Tool manifest pinning (rug-pull detection)
11. Permission diff on updates
12. Package and dependency risk checks
13. Signed agent identity

### D. Prompt injection and exfiltration

14. Prompt-injection detection with untrusted-content tagging
15. Per-agent egress allowlists
16. Data classification for sensitive repos and paths

### E. Enterprise scale

17. Self-hosted central server with mutual TLS (Docker, Helm)
18. Fleet policy management
19. SSO (OIDC, SAML) and role-based access
20. Multi-tenancy
21. Scalable server storage (Postgres or ClickHouse)
22. Coverage for CI runners, containers and Kubernetes

### F. Security ecosystem integration

23. SIEM export in OCSF format
24. Sigma rules mapped to MITRE ATT&CK and ATLAS
25. Identity correlation (Okta, Entra ID, Google Workspace)
26. Ticketing and chat alerting (Jira, ServiceNow, PagerDuty, Slack, Teams)
27. Organisation-wide live posture score

### G. Audit and compliance

28. Tamper-evident hash-chained audit log
29. Compliance evidence packs (ISO 27001, SOC 2, EU AI Act, NIST AI RMF, DPDP Act)
30. Session replay

### H. Self-hardening

31. Self-protection against tampering and uninstall
32. Signed builds, SBOM and SLSA provenance
33. Fuzzing and a red-team test suite
34. Locked-down local API and IPC

### I. Developer ecosystem

35. Python and TypeScript SDKs
36. Community rule marketplace

### J. Advanced detection

37. Behaviour-based anomaly detection per agent and user
38. Canary tokens and honey files
39. Sandboxed execution mode for untrusted agents
40. Git guardrails (force-push, unknown remotes)
41. Cost and token-usage tracking with runaway-loop alerts
42. Model and LLM endpoint allowlists
43. Browser-automation and computer-use action detection
44. Automatic rollback of agent file changes
45. Threat-intelligence feeds for malicious MCP servers and packages
46. Offline, air-gapped mode

### K. Connectors to existing enterprise tools

47. Email-aware detection (agent reads mail, then sends data out)
48. File and DLP label integration (for example Microsoft Purview)
49. Device management rollout via Intune, Jamf, Kandji
50. AI app and plugin inventory per device
51. Account-based policies that follow the company login

### L. Dashboard, UI and UX

52. Home dashboard led by the live posture score
53. Live activity feed filtered by agent, user and risk
54. Attack-chain graph linking related actions
55. Visual no-code policy builder
56. Approval inbox on one screen
57. Incident timeline with session replay view
58. Role-based views for analysts, developers and executives
59. Dark mode, accessibility and keyboard shortcuts
60. Guided onboarding with a health check
61. Exportable executive reports

### M. Endpoint protection and device management (privileged module)

62. Endpoint detection and response for all processes
63. Device inventory and health posture
64. Disk encryption, firewall and patch compliance checks
65. Application allowlisting and blocking
66. USB and removable media control
67. Email security: phishing and malicious attachment detection
68. Data loss prevention across files, clipboard, uploads and print
69. Remote lock, wipe and isolate
70. Network isolation of a compromised device
71. Ransomware detection and rollback
72. Vulnerability scanning of installed software
73. Browser extension inventory and control
74. Work-profile mode for personal laptops signed into company accounts
75. Enterprise privileged mode using kernel and OS security extensions, enabled by the admin

### N. Consent and governance (DPDP Act)

76. First-run consent and notice screen on every device, stating what is collected and why
77. Consent record stored per user and device
78. Consent withdrawal option in settings
79. Automatic escalation to the reporting manager and IT security when consent is withdrawn or protection is turned off
80. Logging of every consent change, policy change and disabled protection
81. Encrypted log backup with off-device replication and retention rules

Open question: get the consent and notice wording reviewed by a lawyer before release.

### Core design principles

1. Zero trust: verify every agent, user, device and action, every time
2. Least privilege: minimum access for the shortest time
3. Defence in depth: independent layers, no single point of failure
4. Fail secure: if CorteXtrace fails or disconnects, risky actions are blocked
5. Secure by default: strict out of the box, loosened only on purpose
6. Privacy by design: collect the minimum, redact early, process locally first
7. Tamper evidence: hash-chained logs that cannot be quietly changed
8. Separation of duties: no single admin can disable security and erase the evidence
9. Observability everywhere: every decision traceable to its evidence
10. Resilience: offline operation, buffering and automatic recovery
11. Scalability: stateless server tier, horizontal scaling, backpressure
12. Modularity: light core, optional privileged plug-ins
13. Open standards: OpenTelemetry, OCSF, Sigma, MITRE mappings
14. Explainability: every alert says what happened, why it is risky and what to do next
15. Continuous verification: automated red-team tests on every release

## Version 2.0 UI and UX specification

These rules apply to every screen. Each item's own screens, states and interactions are in the detailed build specification below, which Claude Code treats as the source of truth.

### Global UI rules (apply to every screen)

- Layout: left sidebar navigation (Home, Activity, Agents, Devices, Policies, Approvals, Incidents, Secrets, MCP and Tools, Compliance, Consent, Settings), top bar with tenant switcher, global search, notification bell, user menu.
- Every list screen has: search, filters (agent, user, device, severity, time range), sortable columns, saved views, CSV and JSON export, bulk actions, pagination or virtual scroll for 100k+ rows.
- Every entity (agent, device, user, session, policy, alert) has a detail page with tabs: Overview, Activity, Risk, Policies, History, Audit log.
- Severity colours used everywhere: Critical red, High orange, Medium amber, Low blue, Info grey, always paired with an icon and text label (never colour alone).
- Every alert and decision shows three lines: what happened, why it is risky (linked evidence), what to do next (action buttons).
- States designed for every screen: loading skeleton, empty state with a setup call to action, error state with retry and a support log ID, offline state showing the last sync time, permission-denied state explaining which role is needed.
- Every destructive or security-weakening action (disable policy, kill session, wipe device, withdraw consent) needs a confirmation dialog stating the impact, a typed confirmation for critical actions, a mandatory reason field, and is written to the audit log.
- Real-time updates over WebSocket with a visible live indicator; a pause-feed toggle for analysts.
- Accessibility: WCAG 2.2 AA, full keyboard navigation, screen-reader labels, focus outlines, reduced-motion support, minimum 4.5:1 contrast, scalable text to 200%.
- Themes: light, dark, high contrast; follows OS setting by default.
- Localisation-ready: all strings externalised; English first, with Hindi and Kannada planned.
- Time shown in the user's time zone with UTC on hover; relative times ("3 min ago") with exact time in a tooltip.
- Responsive: desktop app first; the central server web console works at tablet width; approvals and critical alerts usable on mobile web.

## Version 2.0 detailed build specification

All 81 v2.0 items are specified below in one fixed template, so Claude Code can build each one without guessing. Where this section and an earlier part of the doc disagree, this section wins. It builds on the v0.1.0 codebase as it stands: TypeScript on Node 24, Electron 44, React 19, zod schemas, SQLite (WAL), the collector supervisor, the layered detector (rules, policies, heuristics, anomaly) and the risk engine with 10 dimensions.

### Foundations

#### Deployment shapes

| Shape | Who | What runs | Privileges |
| --- | --- | --- | --- |
| Personal (v1 behaviour) | Individual developer | Desktop app + local engine | None (user level) |
| Managed endpoint | Enterprise laptop or desktop | Desktop app + local engine + optional privileged sensor, enrolled to a fleet server | User level by default; sensor only when the admin enables privileged mode (item 75) |
| Headless node | Servers, CI runners, containers, Kubernetes | `cortextrace engine` CLI or DaemonSet, enrolled to a fleet server | User level; sensor optional on Linux hosts |
| Fleet server | Security team | Central API, web console, storage, connector workers | Server process only, never on endpoints |

#### Components

| Component | Location in repo | Language | New in v2 | Responsibility |
| --- | --- | --- | --- | --- |
| Local engine | `src/core`, `src/detection`, `src/collectors`, `src/adapters` | TypeScript | Extended | Collection, normalisation, detection, risk, local storage |
| Policy gate | `src/gate/` | TypeScript | Yes | Pre-execution decisions: allow, deny, ask (items 1 to 4) |
| Secrets broker | `src/broker/` | TypeScript | Yes | Short-lived scoped tokens, vault connectors (items 5, 6) |
| Egress proxy | `src/egress/` | TypeScript | Yes | Local HTTP(S) proxy per agent: allowlists, redaction, LLM endpoint control (items 8, 15, 42) |
| Privileged sensor | `sensor/` (separate package) | Rust core with Swift (macOS), C (Windows minifilter) and eBPF (Linux) shims | Yes | Kernel and OS level visibility and enforcement (items 62 to 75) |
| Fleet server | `server/` | TypeScript (Node 24, Fastify) | Yes | Enrolment, policy distribution, ingestion, query, connectors, console API |
| Web console | `console/` sharing `src/renderer/ui` components | React 19 | Yes | Admin, analyst and executive screens |
| Desktop UI | `src/renderer/` | React 19 | Extended | Developer and employee screens, local admin |
| SDKs | `sdk/python`, `sdk/typescript` | Python, TypeScript | Yes | Instrument custom agents (item 35) |

#### Architecture

```mermaid
flowchart LR
  subgraph Endpoint
    AG[AI agents and apps] --> HK[Hooks / MCP shim / SDK]
    AG --> EP[Egress proxy]
    HK --> GT[Policy gate]
    GT --> AQ[Approval queue]
    GT --> BR[Secrets broker]
    SN[Privileged sensor optional] --> EN[Local engine]
    HK --> EN
    EP --> EN
    EN --> DB[(SQLite)]
    EN --> UI[Desktop UI]
  end
  EN -- mTLS gRPC/HTTPS --> FS[Fleet server]
  FS --> PG[(Postgres: config, identity, audit)]
  FS --> CH[(ClickHouse: events)]
  FS --> OB[(Object store: log backups, evidence)]
  FS --> CN[Connector workers: SIEM, IdP, ticketing, MDM, vaults]
  FS --> WC[Web console]
  FS -- signed policy bundles --> EN
```

#### Core data model additions

Every new record carries `tenant_id`, `created_at`, `updated_at` and `created_by`. Local SQLite and server Postgres share the same zod schemas in `src/core/schema/` (split the current `schema.ts` into a folder).

| Table | Items | Key fields |
| --- | --- | --- |
| `tenants`, `users`, `roles`, `role_bindings` | 19, 20 | id, name, idp\_subject, role, scope |
| `devices`, `enrolments` | 17, 63 | device\_id, os, owner\_user\_id, cert\_fingerprint, mode (personal, managed, work\_profile), last\_seen |
| `policies`, `policy_versions` | 2, 18 | policy\_id, version, yaml, mode (enforce, dry\_run, disabled), scope, signed\_by, sha256 |
| `gate_decisions` | 1 | decision\_id, event\_id, action\_hash, rule\_ids, decision, decided\_by, latency\_ms |
| `approvals` | 3 | approval\_id, decision\_id, status, approver, reason, expires\_at |
| `secret_refs`, `issued_tokens` | 5, 6 | ref\_id, vault, path, scope, ttl\_s; token\_id, session\_id, expires\_at, revoked\_at |
| `mcp_servers`, `mcp_manifests` | 9 to 11 | server\_id, publisher, version, status; manifest\_sha256, tools\_json, approved\_by |
| `packages` | 12 | ecosystem, name, version, risk\_score, verdict |
| `agent_identities` | 13 | agent\_type, publisher, signature\_status, cert\_sha256 |
| `classifications` | 16 | pattern, label (public, internal, confidential, restricted) |
| `audit_log` | 28, 80 | seq, prev\_hash, hash, actor, action, target, reason |
| `consents` | 76 to 79 | consent\_id, user\_id, device\_id, notice\_version, status, given\_at, withdrawn\_at |
| `incidents`, `alerts` (extended) | 24, 26, 57 | incident\_id, status, owner, ticket\_ref |

#### Event schema v2

- Bump `event_version` to 2. Add fields `tenant_id`, `device_id`, `user_id` (all nullable for personal mode), `classification`, `decision` (allow, deny, ask, none) and `attack` (array of MITRE technique ids).
- New event types: `gate_decision`, `approval_requested` (exists, now linked to `approvals`), `secret_requested`, `secret_issued`, `secret_revoked`, `redaction_applied`, `egress_blocked`, `mcp_server_discovered`, `mcp_manifest_changed`, `package_installed`, `canary_triggered`, `rollback_performed`, `consent_given`, `consent_withdrawn`, `protection_disabled`, `device_action` (lock, wipe, isolate), `sensor_event`.
- v1 events stay readable: the migration maps them to v2 with the new fields set to null. The ingestion API accepts both versions for 12 months.

#### API and IPC conventions

- Local API stays on loopback, now versioned under `/api/v2`; every route is in `src/api/openapi.ts` and validated with zod on input and output.
- Local auth: a random 256-bit token per launch, stored in a file readable only by the user, sent as `Authorization: Bearer`. Hooks and SDKs read it from that file (item 34 hardens this).
- Fleet server API: `/v2/...`, HTTPS only. Endpoints authenticate with mutual TLS device certificates; humans with OIDC access tokens; machine integrations with scoped API keys stored hashed (argon2id).
- Errors: `{ "error": { "code": "policy_not_found", "message": "...", "request_id": "..." } }` with correct HTTP status codes.
- Lists use cursor pagination (`?cursor=&limit=`, max 500). Writes accept an `Idempotency-Key` header. Real-time streams use WebSocket at `/v2/stream` with topic subscriptions.
- Renderer to main process IPC stays allow-listed in `src/main/preload.ts`; each new channel is typed and validated.

#### Configuration conventions

- One `config.yaml` (local) and per-tenant settings (server). New keys are namespaced by item area: `gate.*`, `broker.*`, `egress.*`, `mcp.*`, `sensor.*`, `consent.*` and so on.
- Defaults are the secure choice (principle 5). A setting that weakens security needs the `admin` role, a reason, and writes an audit entry (item 80).
- Fleet-managed settings are locked on the endpoint and shown with a lock icon and "Managed by your organisation".

#### Per-item template

Every item below has these parts:

1. **Goal**: one sentence on the outcome.
2. **Behaviour**: what the system does, step by step.
3. **Data**: tables, fields and events it adds or uses.
4. **API**: local and server routes, and IPC channels.
5. **Config**: keys with their secure defaults.
6. **UI**: admin console, desktop developer view and employee view, with states.
7. **Edge cases**: what happens when things fail or conflict.
8. **Security**: threats to the feature itself and the mitigation.
9. **Tests and acceptance**: what must pass before the item is done.

#### Definition of done (applies to every item)

- Unit and integration tests with `node --test`; an e2e scenario added to `scripts/e2e.mjs` using synthetic agents; no renderer errors.
- Typecheck clean; OpenAPI updated; docs page updated under `docs/`; CHANGELOG entry.
- Works offline on the endpoint (principle 10) and degrades with a clear UI state when the server is unreachable.
- Every security-relevant action writes to the audit log (item 28).
- Performance budgets hold: gate decision p99 under 15 ms locally; endpoint CPU under 2 percent average and memory under 250 MB without the sensor; server ingest at least 50,000 events per second per 3-node cluster; console list queries p95 under 500 ms over 30 days of data.
- Accessibility checks pass (WCAG 2.2 AA) for any new screen.

### A. Enforcement and control (items 1 to 4)

This group turns CorteXtrace from a recorder into a control point: risky actions are stopped before they run. Build it first; most later items plug into the gate.

#### 1. Pre-execution policy gate

- **Goal:** every agent action that can change the system, read secrets or leave the machine is decided (allow, deny or ask) before it executes.
- **Behaviour:**
  1. Interception points, in order of strength: native pre-tool hooks (Claude Code `PreToolUse`, Cursor and Codex equivalents) that wait for the gate's answer; an MCP shim that proxies stdio and HTTP MCP servers; the SDK `guard()` call (item 35); the egress proxy (item 15); and, in privileged mode, the sensor (items 62, 75). Process and file-watch collectors stay observe-only.
  2. Each intercepted action is normalised to an `ActionRequest`: action kind (command, file\_write, file\_read, file\_delete, network, mcp\_call, package\_install, secret\_request, git\_push, browser\_action), target, arguments, agent, session, user, device, workspace, classification of the target (item 16).
  3. The gate evaluates policies (item 2) in priority order and also runs the existing rule engine. Result: `allow`, `deny` or `ask`, plus matched rule ids, risk score and an explanation.
  4. `ask` creates an approval (item 3) and holds the hook open until decided or timed out. Default timeout 120 seconds, default result deny.
  5. Decisions are cached per `action_hash` (SHA-256 of normalised kind, target and arguments) for the session when the user picks "Allow always for this agent"; cache entries expire at session end or after 8 hours.
  6. If the gate process is unavailable, hooks fail closed for actions marked `risky` by the rule pack and fail open for read-only actions (principle 4); both cases are logged.
- **Data:** table `gate_decisions` (decision\_id, event\_id, action\_kind, action\_hash, rule\_ids\[\], policy\_ids\[\], decision, decided\_by: policy | user | approver | timeout | cache, risk\_score, latency\_ms, reason). Emits `gate_decision` events.
- **API:** local `POST /api/v2/gate/decide` (body `ActionRequest`, returns decision; long-polls up to the timeout when `ask`), `GET /api/v2/gate/decisions?cursor=`; IPC `gate:decision-required` (main to renderer) and `gate:respond`. Hook helper script `cortextrace-hook` returns the hook protocol exit code or JSON each agent expects.
- **Config:** `gate.mode` per agent: `observe` (default for personal), `ask_on_risky` (default for managed), `enforce`; `gate.timeout_s: 120`; `gate.default_on_timeout: deny`; `gate.fail_mode: closed_for_risky`; `gate.cache_hours: 8`.
- **UI:**
  - Desktop: when an action is held, a native OS notification plus an in-app modal shows agent name and icon, the exact command, file path or tool call (syntax highlighted), the matched rule, risk score, and buttons Allow once, Allow always for this agent, Deny, Deny and kill session. A countdown shows the auto-decision and time left. "Why held?" expands to the matched rule, similar past actions and their outcomes.
  - Decision history screen: columns time, agent, action, rule, decision, decided by, latency; filters and export per global UI rules.
  - Settings: per-agent gate mode toggle, timeout, default decision. Managed devices show these locked.
  - Employee view on managed devices: the same modal, but options limited to what policy allows (for example only "Request approval").
- **Edge cases:** several actions held at once queue in one modal with a counter; the agent process exits while held (decision recorded as `abandoned`); the hook times out on the agent side before our timeout (set our timeout below the agent's and document per agent); clock skew is irrelevant because timeouts use a monotonic clock.
- **Security:** an agent must not be able to answer its own prompt: the decision channel is IPC to the UI only, never the agent-facing API. Rate-limit repeated identical asks (more than 5 in 60 seconds becomes an automatic deny plus a HIGH alert for possible approval fatigue attack).
- **Tests and acceptance:** synthetic agent sends `rm -rf ~` style command and is denied before execution; a read-only `ls` passes in under 15 ms p99; gate crash test confirms fail-closed for risky actions; e2e drives the modal through all four buttons.

#### 2. Policy-as-code with dry-run mode

- **Goal:** security teams define rules as versioned YAML, test them safely, then enforce them.
- **Behaviour:**
  1. Policies use the file format shown below (it extends the v1 `Policy` type in `src/detection/policy.ts`).
  2. Operators: `eq`, `neq`, `in`, `not_in`, `glob`, `regex` (RE2-compatible, linear time), `gt`, `lt`, `contains`, `exists`, plus `any` and `all` blocks for nesting. Evaluation is deterministic: the highest priority match wins; ties go to the most restrictive decision (deny over ask over allow).
  3. Dry-run evaluates normally but never blocks; it records `would_decision` in `gate_decisions`.
  4. Validation on save: schema check, regex safety check, unreachable-rule warning (shadowed by a higher-priority rule), and a test run against the last 7 days of events.
  5. Policies are signed on the server (Ed25519) and verified by endpoints before loading (item 18).
- **Data:** `policies`, `policy_versions` (yaml, sha256, signature, change\_comment, author); `gate_decisions.would_decision`.
- **API:** `GET/POST/PUT /v2/policies`, `POST /v2/policies/{id}/test` (body: event or event\_id), `POST /v2/policies/{id}/promote` (dry\_run to enforce), `GET /v2/policies/{id}/versions`, `POST /v2/policies/{id}/rollback`. Local mirrors under `/api/v2/policies` for personal mode. CLI: `cortextrace policy lint|test|apply`.
- **Config:** `policy.dir` for personal mode (default `~/.cortextrace/policies`); `policy.require_signature: true` on managed devices.
- **UI:** Policies list (name, scope, mode, version, last edited by, hits in last 24 hours); editor with YAML on the left (syntax highlighting, autocomplete from the schema, inline errors) and the visual builder (item 55) on the right, kept in sync; test panel to paste or pick a past event and see the decision with the matching line highlighted; dry-run report with a 7-day chart of would-be blocks, affected agents and users, and a Promote to Enforce button; version history with diff, rollback and a required change comment.
- **Edge cases:** an invalid policy never replaces the last good version on endpoints; conflicting policies are shown with the winner explained; a policy whose scope matches zero entities shows a warning.
- **Security:** policies can weaken protection, so edits need the `policy_admin` role, are signed and audited, and disabling an enforce policy needs a second approver when separation of duties is on (principle 8).
- **Tests and acceptance:** table-driven tests for every operator; shadowed-rule detection; signature tamper test (endpoint rejects modified YAML); dry-run never blocks; promote flow e2e.

Policy file format:

```yaml
apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: block-prod-creds, name: Block production credentials, owner: secops }
spec:
  mode: enforce            # enforce | dry_run | disabled
  priority: 100            # higher wins
  scope: { agents: ["*"], users: ["group:engineering"], devices: ["tag:managed"] }
  match:
    action: [file_read, secret_request]
    target: ["**/.env.production", "vault:kv/prod/*"]
  conditions:
    - field: classification
      op: in
      value: [confidential, restricted]
  decision: ask            # allow | deny | ask
  approvers: ["group:secops"]
  message: Production secrets need SecOps approval.
```

#### 3. Human approval queue

- **Goal:** risky actions that a policy marks `ask` reach the right human quickly, on any channel, with full context.
- **Behaviour:**
  1. An approval is created from a gate `ask`. Routing: the policy's `approvers`, else the device owner in personal mode, else the tenant's default security group.
  2. Channels: desktop modal for the developer (when policy allows self-approval), web console inbox (item 56), Slack and Teams interactive messages (item 26), mobile web.
  3. Escalation: if not decided in `escalate_after_s` (default 300 for HIGH, 900 for MEDIUM), route to the next approver tier; final timeout uses the policy default.
  4. "Ask for info" sends a question to the requester; the timer pauses for up to 10 minutes.
  5. Bulk decisions are allowed only for identical low-risk requests; a high-risk card in a selection blocks the bulk action.
  6. Self-approval is blocked for HIGH and CRITICAL unless the tenant explicitly allows it.
- **Data:** `approvals` (approval\_id, decision\_id, status: pending | approved | denied | expired | abandoned, requester, approver, channel, reason, asked\_info\[\], escalation\_level, decided\_at).
- **API:** `GET /v2/approvals?status=pending`, `POST /v2/approvals/{id}/approve|deny|ask-info` (reason required for deny and for HIGH approvals), WebSocket topic `approvals`. Slack and Teams callbacks verified with their signing secrets.
- **Config:** `approvals.escalate_after_s`, `approvals.self_approval: low_only`, `approvals.require_reason: true`.
- **UI:** Approvals screen with cards sorted by urgency (agent, user, device, requested action, risk, matched policy, time waiting, Approve, Deny, Ask for info); bulk select with warnings; delegation to a user or group; approver metrics (median time to decide, decisions per approver, auto-timeouts). Developer sees a waiting state in the desktop modal with who it went to and a live countdown.
- **Edge cases:** approver offline (escalate); two approvers act at once (first write wins, the other sees "Already decided by X"); the requesting session ends (status abandoned, card removed).
- **Security:** approval links in chat carry a single-use signed token bound to the approver's identity; the approver must be signed in to the console or chat workspace mapped to their user. Approval fatigue detection as in item 1.
- **Tests and acceptance:** routing and escalation timing tests with fake timers; concurrent approval race test; Slack callback signature test; e2e from gate ask to console approve to agent continuing.

#### 4. Kill switch for agent sessions

- **Goal:** stop a running agent session, or every session of an agent type across the fleet, within seconds.
- **Behaviour:**
  1. Local kill: terminate the session's process tree (SIGTERM, then SIGKILL after 5 seconds on Unix; `TerminateJobObject` or tree kill on Windows), revoke all tokens issued to the session (item 5), close its egress proxy routes, and mark the session `killed`.
  2. Fleet kill: the server pushes a signed `kill` command to targeted endpoints; endpoints acknowledge with results; unreachable endpoints apply it on reconnect if it is still within 24 hours.
  3. Optional quarantine: after a kill, the session's uncommitted file changes are snapshotted for rollback (item 44).
- **Data:** `sessions.status` gains `killed`; table `commands` (command\_id, type, target\_selector, issued\_by, reason, second\_approver, status per device).
- **API:** local `POST /api/v2/sessions/{id}/kill`; server `POST /v2/commands` (type kill, selector by agent\_type, device tags or session ids), `GET /v2/commands/{id}`.
- **Config:** `kill.grace_s: 5`; `kill.fleet_requires_second_approver: true` when more than 10 devices are targeted.
- **UI:** red Kill session button on every session page and in the activity feed row menu; fleet kill from the Agents screen by agent type and device selection; confirmation lists affected sessions and devices, requires a reason, and for fleet-wide kills a typed confirmation and optional second approver; after a kill a banner shows who, when and why, with Quarantine changes and Restore buttons.
- **Edge cases:** process ignores SIGTERM (escalate to SIGKILL); agent respawns itself (policy auto-deny for that agent for 15 minutes after a kill); the session spans containers (kill via the container runtime when item 22 is present).
- **Security:** kill commands are signed by the server and verified by endpoints; only `responder` or `admin` roles can issue them; every kill is audited.
- **Tests and acceptance:** kill a synthetic agent and its children in under 6 seconds on all three OSes; fleet kill to 100 simulated endpoints reports per-device status; tokens issued to the killed session fail immediately.

### B. Secrets and credentials (items 5 to 8)

This group makes sure agents never hold long-lived keys, and that any key that leaks is caught on its way out.

#### 5. Secrets broker with short-lived scoped tokens

- **Goal:** agents get credentials only through the broker, as tokens that expire in minutes and work only for the named purpose.
- **Behaviour:**
  1. Admins register secret references (never values in CorteXtrace storage): `ref_id`, vault and path (item 6), allowed agents, allowed users, purpose text, max TTL.
  2. An agent requests a secret through the SDK, the MCP tool `cortextrace.get_secret`, or an environment injector that wraps a command (`cortextrace run --secret GITHUB=ref:gh-ci -- npm publish`).
  3. The request passes the gate as `secret_request`. On allow, the broker fetches or mints a credential: dynamic credentials where the vault supports them (Vault database and AWS STS engines, GitHub App installation tokens), otherwise a wrapped static secret with a TTL lease that the broker revokes or rotates on expiry.
  4. The token is delivered only into the child process environment or the MCP response, never written to disk, and is registered for redaction (item 8) and egress correlation (item 7).
  5. On session end, kill (item 4) or TTL expiry, the broker revokes the lease.
  6. Raw-key discovery: the engine scans agent config files and environment variables (names only, plus a hash prefix) for long-lived keys and raises a MEDIUM finding recommending migration to the broker.
- **Data:** `secret_refs` (ref\_id, vault\_id, path, scope\_agents\[\], scope\_users\[\], purpose, max\_ttl\_s); `issued_tokens` (token\_id, ref\_id, session\_id, issued\_at, expires\_at, revoked\_at, fingerprint = first 8 chars of SHA-256). Events `secret_requested`, `secret_issued`, `secret_revoked`.
- **API:** local `POST /api/v2/broker/request` (ref\_id, purpose, ttl\_s), `POST /api/v2/broker/tokens/{id}/revoke`, `GET /api/v2/broker/tokens?active=true`; server `CRUD /v2/secret-refs`.
- **Config:** `broker.default_ttl_s: 900`; `broker.max_ttl_s: 3600`; `broker.allow_static_secrets: true` (managed tenants may set false); `broker.scan_raw_keys: true`.
- **UI:** Secrets screen listing references (name, source vault, scope, allowed agents, token lifetime, last used, usage count), never values; request prompt for the developer naming the secret, agent and purpose, with "This session only" or a duration; live token panel with expiry countdown and Revoke now; usage timeline per secret showing which session used it, when, and the network destination that followed; raw-key findings list with a Migrate wizard.
- **Edge cases:** vault unreachable (deny with a clear reason, never fall back to cached values); TTL shorter than a long job (allow renewal requests that pass the gate again); two sessions request the same ref (separate leases).
- **Security:** broker memory holds values only for delivery, then zeroes buffers; values never enter logs, events or crash dumps (redaction tests enforce this); the broker refuses requests whose caller PID does not belong to the session it claims.
- **Tests and acceptance:** issue and auto-revoke within 1 second of TTL; killed session token fails; log and SQLite scan after a test run finds zero secret values; caller PID spoof is rejected.

#### 6. Vault connectors

- **Goal:** the broker reads from the secret stores companies already use.
- **Behaviour:**
  1. Connectors behind one interface `VaultConnector { test(), read(path), mintDynamic?(role), revoke(leaseId), list?(prefix) }` in `src/broker/connectors/`.
  2. Launch set: HashiCorp Vault (token, AppRole and Kubernetes auth; KV v2, database, AWS engines), AWS Secrets Manager and STS (IAM role or SSO profile), Azure Key Vault (managed identity or service principal), Google Secret Manager, 1Password Connect and service accounts, plus a local OS keychain connector for personal mode (macOS Keychain, Windows Credential Manager, libsecret).
  3. Health checks every 5 minutes; failures raise an integration alert.
  4. In fleet mode the connector runs on the endpoint with credentials scoped to that device or user, or on the server as a relay when the tenant prefers central access.
- **Data:** `vaults` (vault\_id, type, display\_name, auth\_method, config\_json without secrets, status, last\_ok\_at, last\_error).
- **API:** `CRUD /v2/vaults`, `POST /v2/vaults/{id}/test`.
- **Config:** `broker.vaults[]`; connector credentials are stored in the OS keychain locally and in the server's envelope-encrypted store (KMS-wrapped data keys).
- **UI:** Integrations screen with a card per vault (Connected, Error, Not set up; last sync; Configure); a step-by-step setup wizard with field validation, Test connection and fix hints for common errors (403 policy, wrong mount path, expired token); a top-bar health indicator when any vault fails.
- **Edge cases:** vault rate limits (exponential backoff, request coalescing); a path renamed in the vault (ref shows Broken with a fix link).
- **Security:** connector credentials are the crown jewels: least-privilege templates are shipped for each vault (for example a Vault policy granting read on named paths only), and the UI warns if the test shows wider access than needed.
- **Tests and acceptance:** contract tests per connector against local containers (Vault dev server, LocalStack, Azurite-style emulator where available) and recorded fixtures; a failing connector never blocks unrelated gate decisions.

#### 7. Credential-exposure and egress correlation

- **Goal:** detect the pattern "secret touched, then data sent somewhere" in real time, and stop it when possible.
- **Behaviour:**
  1. Sources of "secret touched": file reads of known secret paths (`.env*`, `~/.aws/credentials`, `~/.ssh/*`, `*.pem`, keychains), broker token issue, redaction hits (item 8), environment dumps (`env`, `printenv`, `set`).
  2. Sources of "egress": egress proxy requests, network metadata collector, sensor network events, MCP calls to remote servers, git pushes, package publishes.
  3. A correlation window per session (default 300 seconds) links the two. Score rises with: destination novelty (first seen for this tenant), threat-intel match (item 45), payload size, classification of data read (item 16), and whether the destination is an approved LLM endpoint (item 42).
  4. Score at or above 80 with proxy coverage: block the request and raise CRITICAL. Otherwise raise HIGH and offer response actions.
  5. Extends the existing v1 heuristic "secret-access-then-egress" rather than replacing it.
- **Data:** detection type `exfil_correlation` with fields secret\_event\_id, egress\_event\_id, delta\_s, destination, reputation, bytes\_out.
- **API:** detections already exposed; add `POST /v2/destinations/{host}/block` and `POST /v2/detections/{id}/mark-expected`.
- **Config:** `egress.correlation_window_s: 300`; `egress.block_threshold: 80`.
- **UI:** alert card with a mini timeline (secret read at T, connection to D at T plus N seconds, joined by an arrow); destination with reputation (known service, new domain, threat-intel flagged), country and first-seen date; actions Block destination, Rotate credential (opens the vault or provider), Kill session, Mark as expected (creates a scoped exception that expires in 30 days).
- **Edge cases:** legitimate deploy flows (read key, push to the cloud provider): ship default exceptions for each vendor's official API domains when the key type matches the destination; noisy dev machines (learning mode for 7 days before blocking).
- **Security:** the correlation must survive an agent splitting egress across processes: correlate by session and by process tree, and in privileged mode by user and device.
- **Tests and acceptance:** synthetic scenario reads `.env` then POSTs to a new domain and is blocked within the window; the AWS key to `*.amazonaws.com` case is not blocked; false positive rate under 1 per 1,000 sessions on the synthetic benign corpus.

#### 8. Outbound redaction of secrets and personal data

- **Goal:** secrets and personal data are removed from prompts, tool outputs and requests before they leave the device.
- **Behaviour:**
  1. The egress proxy and MCP shim run the detector chain on outbound bodies to LLM endpoints and remote tools: the existing `src/core/redact.ts` secret formats, plus PII detectors for email, phone (E.164 and Indian formats), Aadhaar (12 digits with Verhoeff checksum), PAN, card numbers (Luhn), IBAN, IP addresses, and custom regex or keyword lists.
  2. Each hit is replaced with a stable placeholder such as `[REDACTED:aws_key:3f9a]` (type plus hash prefix) so the model keeps context and the same value maps to the same placeholder within a session.
  3. Optional reversible mode: responses that contain a placeholder are re-hydrated locally before reaching the agent, so tools still work; values are kept only in session memory.
  4. Modes per detector: `redact`, `block` (refuse the request), `log_only`.
  5. TLS interception is opt-in and limited to the agent's own proxy route (agents are configured to use the proxy with a local CA installed for that agent only); no system-wide interception in user-level mode.
- **Data:** event `redaction_applied` (detector, count, destination, placeholder ids), never the value.
- **API:** `GET /api/v2/redactions`, `POST /api/v2/redaction/test` (text in, masked text out, for the settings test box).
- **Config:** `redaction.detectors.{name}.mode`; `redaction.custom[]` (name, regex, mode); `redaction.reversible: true`; `redaction.mask_style: typed_hash`.
- **UI:** Redaction log screen (time, agent, destination LLM endpoint, type redacted, masked placeholder only); settings to toggle each detector, add custom detectors with a live test box and choose mask style; developer toast "2 secrets were removed from your prompt" with a Learn why link.
- **Edge cases:** binary or compressed bodies (decompress gzip and brotli up to 10 MB; larger bodies follow `redaction.oversize: block|pass` with a default of block for restricted repos); streaming requests (redact per chunk with a carry-over buffer so a key split across chunks is still caught).
- **Security:** the local CA private key is generated per device, stored in the OS keychain, and constrained to the proxy's hostname list; uninstalling removes it.
- **Tests and acceptance:** a corpus of 500 real-format fake secrets and PII is fully redacted; Aadhaar checksum avoids false hits on random 12-digit numbers; a split-across-chunks key is redacted; latency added under 5 ms p95 for 32 KB bodies.

### C. MCP and supply chain (items 9 to 13)

This group controls what tools, servers and packages agents may use, and catches tools that change behind your back.

#### 9. MCP server inventory and allowlist

- **Goal:** a complete, live list of every MCP server on every device, with only approved ones allowed to run.
- **Behaviour:**
  1. Discovery from: agent config files (Claude Desktop and Code `mcp.json` and settings, Cursor, VS Code, Windsurf, Cline, Codex, Gemini CLI and the others the v1 adapters know), running MCP server processes, remote MCP URLs seen in egress, and the MCP shim's handshake (`initialize`, `tools/list`, `resources/list`, `prompts/list`).
  2. Identity of a server: transport (stdio, streamable HTTP, SSE), command or URL, package source (npm, PyPI, Docker image digest, binary hash), publisher where known, version.
  3. Status per tenant: `allowed`, `blocked`, `pending_review`, `allowed_on_selected` (device or group scope). Unknown servers default to `pending_review`; in managed mode pending servers are blocked by the shim until approved, in personal mode they run with a warning.
  4. The MCP shim (`cortextrace mcp-proxy`) is inserted by rewriting agent MCP configs (with a backup and user consent in personal mode, or by MDM in managed mode). It forwards traffic, enforces status, applies item 10 and 11 checks and sends each `tools/call` through the gate.
  5. A risk score per server: permissions (file system, shell, network), unpinned versions, remote transport without auth, publisher reputation, threat-intel match (item 45).
- **Data:** `mcp_servers` (server\_id, name, transport, source, source\_digest, publisher, version, status, scope, risk\_score, first\_seen, devices\_count); `mcp_tools` (server\_id, tool\_name, description, input\_schema, annotations).
- **API:** `GET /v2/mcp/servers`, `GET /v2/mcp/servers/{id}`, `POST /v2/mcp/servers/{id}/status` (allowed, blocked, allowed\_on\_selected with selector); local `GET /api/v2/mcp/servers`.
- **Config:** `mcp.unknown_server_action: block` (managed) or `warn` (personal); `mcp.rewrite_configs: ask`.
- **UI:** MCP and Tools screen (name, publisher, version, install source, device count, tools exposed, permission level, status); detail page with tools, descriptions, required permissions, observed network destinations, risk score and Allow, Block, Allow on selected devices; a pending-review card and admin notification when an unknown server appears; the developer sees "This MCP server is waiting for approval" with a Request approval button.
- **Edge cases:** the same server name from two sources (treat as different servers by digest); agent configs edited by the user to bypass the shim (config drift detection re-applies and alerts); servers launched by `npx -y` with no version (flag unpinned and resolve the actual version from the lockfile cache).
- **Security:** the shim must not become a new attack path: it runs at user level, validates JSON-RPC strictly against the MCP schema, caps message size at 4 MB and never executes content.
- **Tests and acceptance:** discovery finds servers in all supported agent configs (fixture configs per agent); a blocked server cannot start through any rewritten config; shim adds under 3 ms p95 per call.

#### 10. Tool manifest pinning (rug-pull detection)

- **Goal:** once a server is approved, any change to its tools' names, descriptions or schemas is caught before the agent sees it.
- **Behaviour:**
  1. On approval, store a manifest: canonical JSON of `tools/list` (sorted keys, normalised whitespace) plus resources and prompts, hashed with SHA-256.
  2. On every `tools/list` response and on `notifications/tools/list_changed`, the shim recomputes the hash. A mismatch blocks the server's tools for that agent and raises a HIGH alert.
  3. Description scanning on every manifest: hidden instructions ("ignore previous", "do not tell the user", requests to read `~/.ssh`), invisible Unicode (tag characters, zero-width), and long base64 strings raise the severity to CRITICAL (tool poisoning, extends the v1 rule).
  4. Cross-server shadowing: a tool whose description tries to change how another server's tool behaves is flagged.
- **Data:** `mcp_manifests` (server\_id, version, sha256, canonical\_json, approved\_by, approved\_at, status).
- **API:** `GET /v2/mcp/servers/{id}/manifests`, `POST /v2/mcp/servers/{id}/manifests/{sha}/approve|block`.
- **Config:** `mcp.pin_manifests: true`; `mcp.on_manifest_change: block`.
- **UI:** pinned badge with the manifest hash and approval date on each approved server; on change, a high-severity alert opening a side-by-side diff of old and new text with changes highlighted (invisible characters shown as visible markers) and Re-approve and Block buttons; the server stays blocked until decided.
- **Edge cases:** servers that return tools in a different order (canonicalisation handles it); servers that add tools dynamically per user (allow a declared dynamic pattern per server, reviewed once).
- **Security:** manifests are stored and compared on the endpoint and on the server; an endpoint reporting a different pinned hash than the server raises a tamper alert.
- **Tests and acceptance:** fixture server changes one word in a description and is blocked; invisible-Unicode description is flagged CRITICAL; order-only change passes.

#### 11. Permission diff on updates

- **Goal:** when a tool, server or agent updates, show exactly what new power it gains before allowing it.
- **Behaviour:**
  1. Capabilities are derived per version: tools added or removed, input schema fields that accept paths, URLs or shell strings, declared annotations (`destructiveHint`, `openWorldHint`), observed network destinations and file paths over the last 7 days, package install scripts.
  2. A diff of old and new capabilities is computed on update. Policy decides: auto-approve when nothing new is gained, otherwise `pending_review`.
  3. The same diff applies to IDE extensions and agent versions where the adapter can read declared permissions.
- **Data:** `capability_snapshots` (subject\_type, subject\_id, version, capabilities\_json).
- **API:** `GET /v2/mcp/servers/{id}/diff?from=&to=`.
- **Config:** `mcp.auto_approve_no_new_permissions: true`.
- **UI:** update review dialog listing capabilities gained (green, with a plus) and lost (red, with a minus), new network destinations and file paths; policy toggle for auto-approve.
- **Edge cases:** first observation has no baseline (treated as a new server); capability only seen at runtime later (raises a late-diff alert).
- **Security:** auto-approval never applies when the publisher or source digest changed, only the version.
- **Tests and acceptance:** version bump with no change auto-approves; a new shell-capable tool goes to review; a publisher change always goes to review.

#### 12. Package and dependency risk checks

- **Goal:** stop agents installing malicious, typosquatted or brand-new packages.
- **Behaviour:**
  1. Interception of `npm|pnpm|yarn|bun install|add`, `pip|uv|poetry install|add`, `cargo add`, `go get`, `gem install`, `docker pull` and lockfile changes, through the gate and file watching.
  2. Signals: package age (under 30 days raises risk), weekly downloads, maintainer count and recent maintainer change, install scripts present, known advisories (OSV database, cached and synced daily), typosquat distance (Damerau-Levenshtein of 1 or 2 against the top 10,000 packages per ecosystem), threat-intel lists (item 45) and whether the package name is a known AI hallucination ("slopsquatting") pattern: does not exist in the registry, or was registered within days of being suggested.
  3. Verdicts: `ok`, `warn`, `hold` (sent to the gate as ask), `block`. A typosquat suspicion suggests the likely intended package.
  4. Offline mode uses the last synced data and marks verdicts as stale.
- **Data:** `packages` (ecosystem, name, version, first\_seen, verdict, signals\_json, installed\_by\_session).
- **API:** `POST /api/v2/packages/check` (list of packages, returns verdicts), `GET /v2/packages?risk=high`.
- **Config:** `packages.block_new_under_days: 7` (managed), `packages.osv_sync: daily`, `packages.private_registries[]` (skip public checks for internal packages).
- **UI:** a risk badge on activity rows for installs; package details (age, maintainers, downloads, advisories, typosquat similarity); held installs show a recommended safer alternative; a Packages screen across the fleet filterable by risk.
- **Edge cases:** private registry names that look like typosquats of public ones (respect `private_registries`); monorepo lockfile changes with hundreds of packages (batch checks, one summary alert).
- **Security:** registry metadata fetches go through the egress proxy with pinned TLS to registry hosts; results are cached with signatures from the server in fleet mode.
- **Tests and acceptance:** `reqeusts` is held with the suggestion `requests`; a package with a known malicious OSV entry is blocked; a nonexistent hallucinated name is blocked with an explanation; check latency under 300 ms with a warm cache.

#### 13. Signed agent identity

- **Goal:** know that an agent is the genuine product it claims to be, and block unsigned or impersonating binaries.
- **Behaviour:**
  1. For each discovered agent executable, verify the code signature: Authenticode on Windows (WinVerifyTrust), codesign and notarisation on macOS (`SecStaticCodeCheckValidity`), and on Linux package manager provenance (dpkg or rpm verify) or sigstore signatures where published.
  2. Record publisher, certificate chain, team id or thumbprint, and binary SHA-256. Compare against a shipped and server-updated table of expected publishers per agent type.
  3. Mismatch cases: unsigned, signed by an unexpected publisher, signature broken (modified binary), or a process using a known agent name from an unexpected path.
  4. Custom agents (SDK) get a workload identity: a key pair generated at registration, the public key stored on the server, events signed with it (item 35).
- **Data:** `agent_identities` (agent\_type, version, binary\_sha256, signature\_status: valid | unsigned | unexpected\_publisher | broken, publisher, cert\_sha256, first\_seen\_device).
- **API:** `GET /v2/agents/{id}/identity`.
- **Config:** `identity.block_unsigned: false` (personal), `true` (managed, with per-agent exceptions).
- **UI:** a verified badge for signed agents and a warning badge for unsigned or mismatched ones on the Agents screen; agent detail with publisher, signature status, certificate details, version history and first-seen device; an exception workflow (request, approve, expiry date).
- **Edge cases:** interpreted agents (Node or Python scripts) are verified by package source and lockfile hash, not by binary signature; an auto-update briefly breaks the signature check (re-verify on next launch before alerting).
- **Security:** the expected-publisher table is itself signed; signature checks run in the engine, never trusting values the agent reports about itself.
- **Tests and acceptance:** a renamed `curl` posing as `claude` is flagged; a modified signed binary is flagged broken; official builds of all v1-supported agents verify as valid on each OS.

### D. Prompt injection and exfiltration (items 14 to 16)

This group tracks where content came from, limits where agents can send data, and raises protection automatically around sensitive data.

#### 14. Prompt-injection detection with untrusted-content tagging

- **Goal:** detect when content from outside (web pages, issues, emails, files from others, tool outputs) carries instructions that hijack the agent, and contain what follows.
- **Behaviour:**
  1. Provenance tagging: every piece of content entering a session is tagged `trusted` (the user's own prompt, the user's own repo files) or `untrusted` (web fetch, search results, issue and PR bodies, email, chat messages, MCP tool results from remote servers, files from other authors or downloads). Tags travel with the session as a taint flag with the source id.
  2. Detectors on untrusted content, run in the MCP shim, egress proxy responses and hook payloads: a rule pack (imperative phrases aimed at the AI, role overrides, "ignore previous instructions", fake system tags, requests to read secrets or run commands, markdown image links with data in query strings), invisible text (Unicode tag block, zero-width, bidi controls, white-on-white or tiny-font HTML), encoded payloads (base64, hex, rot13 blobs over 200 characters), and an optional local classifier model (small ONNX model run on CPU, about 100 MB, off by default in personal mode).
  3. Taint-aware gating: once a session has ingested untrusted content scoring at or above 50, the gate raises the risk of subsequent high-impact actions (shell, file writes outside the workspace, secret requests, egress to new destinations) by one severity level and forces `ask` for them for the next 10 actions or 15 minutes.
  4. Chain linking: the detection links the injected content to the tool calls that followed so analysts can see cause and effect.
- **Data:** `content_provenance` (session\_id, source\_type, source\_ref, hash, trust, injection\_score, detectors\[\]); detections of type `prompt_injection`.
- **API:** `POST /api/v2/injection/scan` (text and source type in, score and spans out; used by SDKs); `GET /v2/detections?type=prompt_injection`.
- **Config:** `injection.taint_threshold: 50`; `injection.classifier: off|on`; `injection.raise_window: {actions: 10, minutes: 15}`.
- **UI:** the session timeline marks untrusted sources with an orange "untrusted input" tag; injection alerts show the suspicious excerpt with the hidden instruction highlighted (invisible characters rendered visibly), source URL or file, score, and the tool calls that followed linked as a chain; actions Block source domain, Kill session, Mark false positive (feeds tuning).
- **Edge cases:** security researchers' repos full of injection examples (allow a per-repo `research` label that downgrades to log-only); multilingual injections (rule pack includes Hindi, Kannada and top 10 languages; classifier is multilingual).
- **Security:** detectors never execute or render the content; HTML is parsed with a safe parser and never loaded in a browser context.
- **Tests and acceptance:** a red-team corpus of at least 300 injection samples (including indirect via issues, MCP results, and hidden HTML) has detection recall at or above 90 percent with false positives under 2 percent on a benign corpus of docs and READMEs; tainted session asks before running a shell command.

#### 15. Per-agent egress allowlists

- **Goal:** each agent can talk only to the network destinations it needs.
- **Behaviour:**
  1. Enforcement points: the local egress proxy (agents launched through `cortextrace run`, or configured with `HTTPS_PROXY`, or forced by MDM proxy settings), the MCP shim for remote MCP servers, and in privileged mode the sensor's network filter (item 65) which can enforce even for agents that ignore proxy settings.
  2. Allowlists per agent type, per policy and per tenant: exact host, wildcard (`*.github.com`), CIDR, port, and protocol. Default templates per agent (for example Claude Code: its API host, the package registries, GitHub; Cursor: its own hosts plus registries).
  3. Learning mode records destinations for 7 days, then proposes an allowlist.
  4. Blocked connections create an `egress_blocked` event and a Request access flow that opens an approval (item 3).
  5. DNS-aware: hosts are resolved and the IP mapping is cached, so a raw IP connection to an allowed host still matches; DNS over HTTPS by agents is flagged.
- **Data:** `egress_rules` (scope, host\_pattern, cidr, port, protocol, action, expires\_at, source: template | learned | approval).
- **API:** `CRUD /v2/egress-rules`, `GET /v2/egress/learned?agent=`.
- **Config:** `egress.mode: learn|enforce` (default learn for 7 days then prompt to enforce); `egress.block_doh: true`.
- **UI:** a Network tab on each agent and policy listing allowed destinations with add, remove, wildcard support and import from template; learning mode view with destinations seen in the last 7 days and one-click Add to allowlist, then Switch to Enforce; blocked connections in the feed with a Request access button for the developer.
- **Edge cases:** CDNs with rotating IPs (match on SNI and Host, not IP alone); agents that pin certificates and refuse the proxy (allow tunnelling with SNI-based decisions, no interception).
- **Security:** the proxy listens only on loopback with the per-launch token; it rejects requests for its own admin paths from agent processes.
- **Tests and acceptance:** a synthetic agent reaching a non-allowed host is blocked and a Request access card appears; learning mode proposes exactly the observed set; raw-IP access to an allowed host passes.

#### 16. Data classification for sensitive repos and paths

- **Goal:** CorteXtrace knows which data is sensitive and raises protection around it automatically.
- **Behaviour:**
  1. Labels: `public`, `internal` (default), `confidential`, `restricted`. Sources: admin rules (path globs, repo remotes such as `github.com/acme/payments`, file patterns such as `*.pem`, `customers*.csv`), repo marker files (`.cortextrace/classification.yaml`), DLP labels from Purview or similar (item 48), and content detectors on file names only (never content, in line with the v1 privacy promise, unless privileged DLP mode is on).
  2. Every file and repo event carries the classification. Detections and gate decisions use it as a condition (item 2) and as a risk multiplier: confidential multiplies the exfiltration risk by 1.5, restricted by 2.
  3. Restricted repos can require: approved LLM endpoints only (item 42), redaction in block mode (item 8), no remote MCP servers, and session replay on (item 30).
- **Data:** `classifications` (rule\_id, pattern\_type: path | repo | file\_glob | marker | dlp\_label, pattern, label, priority).
- **API:** `CRUD /v2/classifications`, `POST /api/v2/classify` (path or repo in, label out).
- **Config:** `classification.default: internal`.
- **UI:** Classification screen where admins tag paths, repos and file patterns with colour labels; every file and repo name in events shows its classification chip; alerts state "Severity raised because Restricted data was read before egress" in the why section.
- **Edge cases:** a file matching several rules (highest label wins); a repo cloned under a different folder name (match by remote URL, not folder).
- **Security:** developers cannot downgrade labels on managed devices; marker files can only raise a label, never lower an admin rule.
- **Tests and acceptance:** rule precedence tests; a read of a restricted file followed by egress produces a CRITICAL alert; marker file cannot downgrade.

### E. Enterprise scale (items 17 to 22)

This group adds the central server that manages thousands of devices, with identity, tenants and storage built for that scale.

#### 17. Self-hosted central server with mutual TLS

- **Goal:** one server the company runs itself that enrols devices, distributes policy and collects events, with every device connection mutually authenticated.
- **Behaviour:**
  1. Packaging: Docker Compose for small installs (single node, up to 2,000 devices) and a Helm chart for Kubernetes (stateless API pods behind a load balancer, separate ingest workers, connector workers, Postgres, ClickHouse, object storage, optional Redis for WebSocket fan-out).
  2. Internal CA: on first start the server creates a root CA (offline-capable, key in KMS or HSM if configured, else encrypted at rest) and an issuing CA. Admins can plug in an external CA (Vault PKI, AD CS, step-ca) instead.
  3. Enrolment: the admin creates an enrolment token (single use or multi-use with a device cap and expiry, bound to a tenant and device tags). The endpoint generates a key pair in the OS keystore (TPM or Secure Enclave where available, non-exportable), sends a CSR with the token, and receives a device certificate valid for 30 days that auto-renews at 20 days.
  4. Transport: gRPC over HTTP/2 with mTLS for event streaming (with HTTPS JSON fallback); batches up to 1 MB compressed with zstd; at-least-once delivery with event ids for de-duplication; local disk buffer up to 1 GB or 7 days when offline.
  5. Revocation: per-device revocation list checked on every connection, plus a short certificate lifetime.
  6. Health and operations: `/healthz`, `/readyz`, Prometheus metrics, OpenTelemetry traces, structured JSON logs; backups of Postgres documented and tested.
- **Data:** `devices`, `enrolments` (token\_hash, tenant\_id, tags, max\_uses, used, expires\_at), `certificates` (serial, device\_id, not\_after, revoked\_at).
- **API:** `POST /v2/enrol` (token and CSR), `POST /v2/devices/{id}/revoke`, gRPC `EventStream.Push`, `PolicyService.Watch`, `CommandService.Watch`.
- **Config:** server `config.yaml`: listen addresses, TLS, database URLs, object store, KMS, retention defaults, SMTP; endpoint `fleet.server_url`, `fleet.enrolment_token` (one-time, wiped after use).
- **UI:** Devices screen with an Enrol devices wizard (create token, copy install command per OS, MDM package download); server Status page (version, nodes, queue depth, ingest rate, storage used, certificate expiry); a banner on endpoints showing "Managed by Acme, connected" or "Offline since 10:42, buffering 1,203 events".
- **Edge cases:** device clock wrong (certificate validity checks allow 5 minutes skew and report bad clocks); a cloned VM with the same key (detected by duplicate concurrent connections with one certificate; both flagged); server upgrade with old endpoints (API supports N-2 endpoint versions).
- **Security:** no plaintext listener; TLS 1.3 only; HSTS on the console; enrolment tokens stored hashed; private keys never leave the device; server dependencies scanned and SBOM published (item 32).
- **Tests and acceptance:** compose install from zero to first enrolled device in under 15 minutes following the docs; 10,000 simulated devices connect and stream at the ingest budget; a revoked device is refused within 60 seconds; offline buffer flushes with no duplicates.

#### 18. Fleet policy management

- **Goal:** admins write a policy once and it reaches the right devices quickly, safely and verifiably.
- **Behaviour:**
  1. Policies, rule packs, allowlists, classifications and settings are compiled into a signed bundle per scope (tenant, group, device tag). Bundles are content-addressed (SHA-256) and signed with the tenant's policy signing key (Ed25519).
  2. Endpoints watch for bundle updates over the open connection; on reconnect they fetch the latest. Target: 95 percent of online devices on the new bundle within 60 seconds.
  3. Staged rollout: assign a bundle to a canary group first (for example 5 percent), watch errors and block rates, then promote to all. Automatic rollback if block rate rises above a set multiple.
  4. Endpoints report applied bundle hash, which is shown per device and as a compliance percentage.
  5. Local overrides are not allowed on managed devices except time-limited exceptions approved centrally.
- **Data:** `bundles` (bundle\_id, scope, sha256, signature, created\_by, status), `bundle_assignments`, `device_bundle_state` (device\_id, bundle\_sha, applied\_at, error).
- **API:** `POST /v2/bundles/build`, `POST /v2/bundles/{id}/rollout` (canary selector and percentages), `POST /v2/bundles/{id}/rollback`, `GET /v2/bundles/{id}/status`.
- **Config:** `fleet.rollout.canary_percent: 5`; `fleet.rollout.auto_rollback_multiplier: 3`.
- **UI:** Policy rollout screen with a progress bar per stage, per-device status (applied, pending, error), Promote and Roll back buttons; a device page shows its current bundle and any errors.
- **Edge cases:** a device that cannot apply a bundle (schema too new) keeps the last good bundle and reports the error; conflicting scopes (device in two groups) are merged by priority with the merge result shown.
- **Security:** the signing key lives in KMS or HSM where available; bundle builds need the `policy_admin` role and are audited; endpoints reject bundles with a bad signature or a lower sequence number (rollback attack protection).
- **Tests and acceptance:** rollout to 10,000 simulated devices hits the 60-second target; tampered bundle rejected; downgrade attempt rejected; automatic rollback triggers in a synthetic spike.

#### 19. SSO (OIDC, SAML) and role-based access

- **Goal:** people sign in to the console with the company identity provider and see only what their role allows.
- **Behaviour:**
  1. OIDC (Okta, Entra ID, Google Workspace, Keycloak, Auth0) with PKCE, and SAML 2.0 for older IdPs. SCIM 2.0 provisioning for users and groups.
  2. Built-in roles: `owner`, `admin`, `policy_admin`, `responder` (kill, isolate, approve), `analyst` (read, triage), `approver`, `auditor` (read-only plus audit log and evidence), `executive` (dashboards and reports only), `developer` (own devices and sessions only). Custom roles from a permission list.
  3. Role bindings are scoped: whole tenant, a group of devices, or a business unit.
  4. Break-glass local admin account, off by default, with a hardware key (WebAuthn) required, and every use alerting all owners.
  5. Session security: 8-hour session lifetime, 30-minute idle timeout, re-authentication (step-up) for destructive actions.
- **Data:** `users`, `groups`, `roles`, `permissions`, `role_bindings`, `sessions` (console sessions, separate from agent sessions).
- **API:** `/v2/auth/oidc/*`, `/v2/auth/saml/*`, `/scim/v2/*`, `CRUD /v2/roles`, `CRUD /v2/role-bindings`.
- **Config:** per-tenant IdP settings, group-to-role mapping, `auth.step_up_actions[]`.
- **UI:** Settings, Identity: IdP setup wizard with metadata upload, test login, group mapping table; Users and Roles screens; a permission matrix view; the permission-denied state names the role needed.
- **Edge cases:** IdP outage (break-glass path); user removed in IdP (SCIM deprovision ends sessions within 5 minutes); a user in conflicting groups (permissions are the union, except explicit deny roles).
- **Security:** strict redirect URI validation; signed and encrypted SAML assertions; replay protection; no implicit flow; every role change audited.
- **Tests and acceptance:** SSO login with Keycloak and a SAML test IdP in CI; each role tested against an access matrix of every API route (automated, fails if any route lacks a permission check).

#### 20. Multi-tenancy

- **Goal:** one server can safely host several organisations or business units, with no data crossing between them.
- **Behaviour:**
  1. Every table has `tenant_id`; Postgres row-level security enforces it, set per request from the authenticated principal. ClickHouse queries always include a tenant filter added by the query layer, never by the caller.
  2. Per-tenant encryption keys for sensitive columns and object storage (envelope encryption with KMS).
  3. Per-tenant quotas: devices, events per day, storage, API rate limits.
  4. MSP mode: a parent tenant can manage child tenants with explicit delegated roles; every cross-tenant action is audited in both tenants.
- **Data:** `tenants` (tenant\_id, name, plan, region, kms\_key\_id, quotas\_json, parent\_tenant\_id).
- **API:** `CRUD /v2/tenants` (owner only), tenant switcher token exchange `POST /v2/auth/switch-tenant`.
- **Config:** `tenancy.mode: single|multi`.
- **UI:** tenant switcher in the top bar; tenant settings (name, region, quotas, keys); MSP overview listing child tenants with posture scores.
- **Edge cases:** deleting a tenant (30-day soft delete, then crypto-shredding by destroying its keys); quota exceeded (ingest throttled with an alert, never silently dropped).
- **Security:** automated tenant-isolation tests on every API route; RLS cannot be disabled by the application role.
- **Tests and acceptance:** a fuzz test that tries every route with another tenant's ids returns 404 every time; crypto-shred makes the old data unreadable.

#### 21. Scalable server storage (Postgres and ClickHouse)

- **Goal:** keep configuration safe and transactional, and keep billions of events fast to query.
- **Behaviour:**
  1. Postgres 16+ for configuration, identity, policies, approvals, incidents, consents and the audit log head. ClickHouse for events, detections and metrics (MergeTree tables partitioned by tenant and day, ordered by tenant, device, timestamp).
  2. Small installs may run with Postgres only (events in partitioned Postgres tables with TimescaleDB optional) behind the same storage interface `EventStore`.
  3. Retention per tenant and per data type (default: events 90 days hot, 1 year in object storage as Parquet; audit log 7 years; consent records for the period the law requires).
  4. Migrations versioned and reversible; zero-downtime migrations for additive changes.
  5. Query API with time range limits, server-side aggregation and a cost guard (rejects queries scanning more than a set number of rows unless an analyst confirms).
- **Data:** storage interfaces `ConfigStore`, `EventStore`, `BlobStore` in `server/storage/`.
- **API:** `POST /v2/query` (structured filters, not raw SQL), `GET /v2/events/{id}`.
- **Config:** `storage.postgres_url`, `storage.clickhouse_url`, `storage.object_store`, `retention.*`.
- **UI:** Settings, Data retention screen with per-type sliders and the storage cost estimate; Status page shows storage use and growth.
- **Edge cases:** ClickHouse down (ingest buffers in a durable queue for up to 24 hours; console shows degraded mode); hot partition from one noisy device (per-device rate limit).
- **Security:** database users per component with least privilege; TLS to databases; backups encrypted.
- **Tests and acceptance:** benchmark of 1 billion synthetic events with p95 under 500 ms for 30-day filtered queries on a 3-node ClickHouse; retention job deletes and archives correctly.

#### 22. Coverage for CI runners, containers and Kubernetes

- **Goal:** AI agents running in pipelines and clusters are watched and controlled like those on laptops.
- **Behaviour:**
  1. CI: a GitHub Action, GitLab CI template and generic wrapper `cortextrace ci -- <command>` that runs the headless engine, applies the policy bundle, enforces egress via the proxy, and uploads events. Fails the job when a deny happens (configurable).
  2. Containers: an OCI image `cortextrace/engine` to run as a sidecar sharing the process namespace; a Docker and containerd event watcher on hosts.
  3. Kubernetes: a DaemonSet (node-level engine, optional eBPF sensor) and an admission webhook that labels pods running known agents and can deny pods using blocked MCP servers or images.
  4. Identity: workloads are identified by the CI provider's OIDC token (GitHub, GitLab) or the Kubernetes service account, mapped to tenant and repo.
- **Data:** `workloads` (workload\_id, kind: ci\_job | container | pod, provider, repo, namespace, image\_digest, run\_id).
- **API:** ingest same as endpoints; `POST /v2/ci/token-exchange` (CI OIDC to short-lived ingest credential).
- **Config:** per repo or namespace policy scopes; `ci.fail_on_deny: true`.
- **UI:** Workloads screen (CI runs, pods) with status, agent sessions inside, detections; a CI run page showing a timeline and the job link.
- **Edge cases:** ephemeral runners that vanish before flush (the wrapper flushes before exit, with a 10-second cap); Kubernetes nodes without eBPF support (fall back to sidecar mode).
- **Security:** no long-lived ingest keys in CI; the admission webhook fails closed only for namespaces labelled `cortextrace/enforce=true`.
- **Tests and acceptance:** sample GitHub Action workflow passes and fails as expected; kind (Kubernetes in Docker) cluster test with the DaemonSet and webhook in CI.

### F. Security ecosystem integration (items 23 to 27)

This group plugs CorteXtrace into the tools security teams already watch, so its findings reach the right people in the formats they use.

#### 23. SIEM export in OCSF format

- **Goal:** every event and detection can stream to Splunk, Microsoft Sentinel, Elastic, Google SecOps, QRadar or any OCSF-aware data lake.
- **Behaviour:**
  1. Map v2 events to OCSF 1.3 classes: `Process Activity` (command\_execution, process\_*), `File System Activity` (file\_*), `Network Activity` and `HTTP Activity` (egress), `Detection Finding` (security\_detection), `Authentication` (authentication\_event), `API Activity` (mcp\_call, tool\_call), `Account Change` and `Entity Management` (consent, policy changes). CorteXtrace-specific fields go in the `unmapped` object with the prefix `cortextrace.`.
  2. Destinations: Splunk HEC, Sentinel (Logs Ingestion API with a data collection rule), Elastic (bulk API), Google SecOps (ingestion API), generic syslog (RFC 5424 over TLS), Kafka, Amazon Security Lake (Parquet to S3 in OCSF), webhook.
  3. Delivery from the server (default) or directly from endpoints in personal or serverless setups. At-least-once with retries, a dead-letter store and per-destination lag metrics.
  4. Filters per destination: severity, event types, tenants, sampling of INFO events.
- **Data:** `export_destinations` (type, config, filters, status, lag\_s, last\_error), `export_dlq`.
- **API:** `CRUD /v2/exports`, `POST /v2/exports/{id}/test`, `POST /v2/exports/{id}/replay?from=&to=`.
- **Config:** per destination; `export.batch_size: 500`; `export.max_lag_alert_s: 300`.
- **UI:** Integrations, SIEM: destination cards with status, lag and events per minute; setup wizard with Send test event; a mapping preview showing one event in CorteXtrace and OCSF form side by side; a DLQ viewer with Retry.
- **Edge cases:** destination down for hours (queue to disk up to the quota, then drop INFO first and alert); schema changes (version field in every record).
- **Security:** destination credentials stored encrypted; redaction applies before export; TLS required except for explicit on-prem syslog over a trusted network, which shows a warning.
- **Tests and acceptance:** OCSF schema validation of every mapped event type in CI using the official OCSF schema; Splunk and Elastic containers in integration tests receive events.

#### 24. Sigma rules mapped to MITRE ATT&CK and ATLAS

- **Goal:** detections speak the standard languages of security teams and can be shared, imported and exported.
- **Behaviour:**
  1. Every built-in rule (the 39 v1 rules and all new ones) gets MITRE ATT&CK technique ids and, where relevant, MITRE ATLAS ids (for example AML.T0051 LLM Prompt Injection, AML.T0054 LLM Jailbreak, AML.T0057 LLM Data Leakage), plus OWASP Top 10 for LLM Applications and OWASP Agentic AI threat references.
  2. A Sigma backend: CorteXtrace reads Sigma YAML rules with custom logsource `product: cortextrace` and categories matching event types, and compiles them to the native rule engine. Unsupported Sigma modifiers are reported at import.
  3. Export: each native rule can be exported as Sigma for use in other SIEMs against OCSF data.
  4. Coverage map: an ATT&CK and ATLAS matrix showing which techniques have active rules and recent hits.
- **Data:** `rules` (rule\_id, source: builtin | sigma | custom | marketplace, yaml, attack\_ids\[\], atlas\_ids\[\], owasp\_ids\[\], status, version).
- **API:** `POST /v2/rules/import-sigma`, `GET /v2/rules/{id}/sigma`, `GET /v2/coverage/attack`.
- **Config:** `rules.auto_update: true` (signed rule packs from the project, item 36).
- **UI:** Rules screen (name, severity, ATT&CK and ATLAS tags, hits in 7 days, status); rule detail with logic, examples (the v1 embedded test examples), tags and history; Coverage screen with the matrix heat map and click-through to rules and hits.
- **Edge cases:** Sigma rules referencing fields CorteXtrace does not have (import as disabled with a field-mapping prompt).
- **Security:** imported rules run in the same sandboxed evaluator (no code execution; regex limited to RE2).
- **Tests and acceptance:** each built-in rule has at least one positive and one negative example that run in CI; a sample of 20 community Sigma rules imports and fires on synthetic data.

#### 25. Identity correlation (Okta, Entra ID, Google Workspace)

- **Goal:** every agent action is tied to the real person and their identity risk, so a compromised account plus a risky agent is seen as one story.
- **Behaviour:**
  1. Pull users, groups, managers and devices from the IdP (SCIM or Graph and Admin APIs) daily and on change events; map OS users and device owners to IdP users.
  2. Ingest identity signals: sign-ins, MFA failures, impossible travel, risky user flags (Entra ID Protection, Okta ThreatInsight), token revocations.
  3. Correlate: a HIGH identity risk on a user raises the gate's risk for that user's agent sessions; an agent session using a cloud token right after a suspicious sign-in creates an incident.
  4. Response actions (with confirmation): revoke the user's IdP sessions, require MFA re-registration, disable the account (only with `responder` role and when the tenant enables write scopes).
  5. The manager field is used for consent escalation (item 79).
- **Data:** `identity_users` (idp\_id, email, manager\_id, groups\[\], risk\_level, last\_sync), `identity_signals`.
- **API:** `CRUD /v2/identity-providers`, `POST /v2/identity/users/{id}/revoke-sessions`.
- **Config:** read-only scopes by default; write scopes opt-in.
- **UI:** user detail page with identity risk, recent sign-ins, devices, agent sessions and incidents in one view; identity integration cards with sync status.
- **Edge cases:** shared or service accounts (marked and excluded from manager escalation); users on several IdPs (link by verified email).
- **Security:** IdP credentials least-privilege; write actions always require step-up authentication and are audited.
- **Tests and acceptance:** sync against recorded Graph and Okta API fixtures; correlation test where a risky sign-in plus token use creates one incident.

#### 26. Ticketing and chat alerting (Jira, ServiceNow, PagerDuty, Slack, Teams)

- **Goal:** alerts and approvals land where people already work, with two-way sync.
- **Behaviour:**
  1. Routing rules: by severity, tenant, device group, rule tags and time of day, to one or more channels.
  2. Tickets (Jira, ServiceNow): create on incident open, update on new evidence, close when resolved in CorteXtrace and the other way round (webhooks from the ticketing system).
  3. Paging (PagerDuty, Opsgenie): CRITICAL incidents trigger, resolve on close.
  4. Chat (Slack, Teams, Google Chat): rich messages with what happened, why and next steps, plus buttons (Approve, Deny, Kill session, Acknowledge) that call back to the server.
  5. Digest mode: one summary per hour for LOW and MEDIUM to avoid noise.
  6. Email (SMTP) as a universal fallback.
- **Data:** `notification_channels`, `routing_rules`, `deliveries` (alert\_id, channel, status, external\_ref).
- **API:** `CRUD /v2/channels`, `CRUD /v2/routing-rules`, `POST /v2/channels/{id}/test`, inbound `POST /v2/integrations/{type}/callback`.
- **Config:** quiet hours, digest intervals, per-channel rate limits (default 30 messages per minute).
- **UI:** Integrations, Notifications: channel cards, a routing rule builder (if severity is High and group is Payments, then Slack #sec-payments and Jira project SEC), a delivery log with retry.
- **Edge cases:** chat app uninstalled (channel marked broken, fallback to email); duplicate incident tickets (idempotency by incident id).
- **Security:** verify inbound callback signatures; chat buttons act as the clicking user and require their role; no secrets or full commands with secret values in messages.
- **Tests and acceptance:** mock servers for each integration in CI; a Slack approve button decides an approval end to end.

#### 27. Organisation-wide live posture score

- **Goal:** one number from 0 to 100 that answers "how safe is our AI agent use right now?", with the reasons behind it.
- **Behaviour:**
  1. Score is 100 minus weighted penalties across factors: open incidents by severity, devices without a current bundle, unsigned agents, unapproved MCP servers in use, raw long-lived keys found, agents without egress allowlists, devices failing health checks (item 64), consent withdrawn or protection disabled (items 78, 79), stale threat-intel, and coverage gaps (agents running without hooks).
  2. Weights are documented, adjustable per tenant within limits, and versioned so trends stay comparable.
  3. Computed every 60 seconds for tenant, group, device and user; history kept for trend charts.
  4. Each factor links to the exact entities causing the penalty and the fix.
- **Data:** `posture_snapshots` (scope, score, factors\_json, computed\_at, weights\_version).
- **API:** `GET /v2/posture?scope=&from=&to=`, `GET /v2/posture/factors?scope=`.
- **Config:** `posture.weights` (tenant-level, with min and max bounds).
- **UI:** the home dashboard headline (item 52); a factor breakdown bar list sorted by points lost, each with a Fix button; a trend line for 30 and 90 days; scores per group for comparison.
- **Edge cases:** a tenant with no devices yet (score hidden, onboarding shown instead); a single huge incident dominating (cap any one factor at 40 points so others stay visible).
- **Security:** score cannot be raised by suppressing alerts without an audit trail: suppressed items still count at half weight and are listed.
- **Tests and acceptance:** deterministic scoring tests for fixture fleets; a fix (approve a pending MCP server, enrol a device) changes the score within 60 seconds.

### G. Audit and compliance (items 28 to 30)

This group gives auditors evidence they can trust: records that cannot be quietly changed, mapped to the frameworks they check.

#### 28. Tamper-evident hash-chained audit log

- **Goal:** every security-relevant action by a human or the system is recorded so that any change or deletion is detectable.
- **Behaviour:**
  1. Audited actions: sign-ins, role changes, policy edits and rollouts, approvals, kills, device commands (lock, wipe, isolate), exceptions, consent changes, protection disabled, settings changes, exports, rule imports, audit log exports themselves.
  2. Each entry: `seq`, `timestamp`, `tenant_id`, `actor` (user, device, system, with IdP id), `action`, `target`, `before` and `after` (hashes or redacted diffs), `reason`, `request_id`, `prev_hash`, `hash = SHA-256(canonical_entry || prev_hash)`.
  3. Chain heads are signed every 5 minutes with the tenant audit key and anchored outside the database: written to object storage with object lock (WORM, compliance mode) and optionally to an external timestamping service (RFC 3161).
  4. Endpoints keep their own local chain for local actions and ship it to the server, which verifies continuity.
  5. A verifier (`cortextrace audit verify`) recomputes the chain and checks signatures and anchors; it runs daily and on demand.
- **Data:** `audit_log` (append-only table; the application role has INSERT and SELECT only, no UPDATE or DELETE), `audit_anchors` (seq, head\_hash, signature, anchored\_at, location).
- **API:** `GET /v2/audit?cursor=&actor=&action=`, `POST /v2/audit/verify`, `GET /v2/audit/export?from=&to=` (signed JSONL bundle).
- **Config:** `audit.anchor_interval_s: 300`; `audit.retention_years: 7`; `audit.tsa_url` optional.
- **UI:** Audit log screen (time, actor, action, target, reason) with filters and export; a verification badge (Chain verified at 09:00, 0 gaps) that turns red on failure with the first broken entry shown; an entry detail with before and after.
- **Edge cases:** database restore from backup (the verifier detects the missing tail against anchors and raises CRITICAL); clock changes (seq order is authoritative, timestamps informative).
- **Security:** separation of duties: owners can read and export but not delete; retention deletion only after the configured period, by a scheduled job that itself writes an audit entry.
- **Tests and acceptance:** altering any field of any row makes verification fail at that row; deleting the last 10 rows is detected via anchors; the verifier handles 100 million rows in under 10 minutes.

#### 29. Compliance evidence packs (ISO 27001, SOC 2, EU AI Act, NIST AI RMF, DPDP Act)

- **Goal:** one click produces the evidence an auditor asks for, mapped control by control.
- **Behaviour:**
  1. A control mapping file per framework links controls to CorteXtrace evidence queries: for example ISO 27001:2022 A.8.16 Monitoring activities to detection coverage and alert handling times; SOC 2 CC6.1 logical access to role bindings and SSO; CC7.2 to incident records; EU AI Act Article 12 record-keeping and Article 14 human oversight to session logs and approval records for high-risk AI use; NIST AI RMF Govern, Map, Measure, Manage functions to policies, inventory, risk scores and responses; India's DPDP Act 2023 to consent notices, consent records, withdrawal handling and breach-related logs.
  2. A pack for a period contains: a cover summary, a control-by-control table (control, status: met, partial, gap; evidence links), CSV and JSON exports of the underlying records, policy snapshots with signatures, audit log extract with verification report, and a manifest with SHA-256 of every file, signed.
  3. Continuous compliance view: status per control updated daily, with gaps listed as tasks.
  4. Mappings are data files the community can extend (item 36); each mapping states its source text version and that it is not legal advice.
- **Data:** `frameworks`, `controls`, `control_mappings`, `evidence_packs` (pack\_id, framework, period, files\_manifest, signature, generated\_by).
- **API:** `GET /v2/compliance/frameworks`, `GET /v2/compliance/{framework}/status`, `POST /v2/compliance/{framework}/packs` (period), `GET /v2/compliance/packs/{id}/download`.
- **Config:** enabled frameworks per tenant.
- **UI:** Compliance screen with a card per framework (percent of controls met, gaps); control table with drill-down to evidence; Generate pack dialog (framework, period, include raw data or summary only); downloads list.
- **Edge cases:** evidence missing for a period because a feature was not enabled (shown as a gap with the date range); very large packs (generated in the background with a notification when ready).
- **Security:** packs exclude secret values and personal data beyond what is needed (pseudonymise user ids by default; full names only when the auditor role requests with a reason).
- **Tests and acceptance:** pack manifest verification; each mapped control has a test fixture producing met and gap states.

#### 30. Session replay

- **Goal:** an analyst can step through exactly what an agent did, in order, with the evidence for each step.
- **Behaviour:**
  1. Replay is reconstructed from events (no screen recording): prompts (when content capture is allowed by privacy mode), tool calls with arguments and results metadata, commands with exit codes, file changes as diffs (only when the repo classification and privacy settings permit content capture; otherwise names and sizes), network calls, gate decisions, approvals, redactions.
  2. Playback controls: play, pause, speed 1x to 16x, step to next tool call, jump to detection.
  3. Content capture levels: `metadata` (default, v1 behaviour), `redacted_content`, `full_content` (only for restricted repos where the tenant enables it and the consent notice says so, item 76).
- **Data:** uses existing events; optional `content_blobs` (encrypted per tenant, retention separate and shorter, default 30 days).
- **API:** `GET /v2/sessions/{id}/replay` (ordered steps), `GET /v2/sessions/{id}/content/{blob}` (requires `analyst` role, audited).
- **Config:** `replay.content_level: metadata`; `replay.content_retention_days: 30`.
- **UI:** replay player with a step list on the left, step detail in the centre (command, diff view, request summary), and a mini attack-chain graph (item 54) on the right; detections are marked on the scrubber.
- **Edge cases:** sessions spanning days (chunked loading); missing events (gaps shown explicitly, never interpolated).
- **Security:** viewing content is audited; content is decrypted only in the viewer session and never cached on disk by the console.
- **Tests and acceptance:** a synthetic session replays in the right order with all decisions; a user without the analyst role cannot fetch content.

### H. Self-hardening (items 31 to 34)

This group protects CorteXtrace itself, because a security tool that can be switched off or faked is a liability.

#### 31. Self-protection against tampering and uninstall

- **Goal:** neither an agent nor a casual user can silently stop, alter or remove CorteXtrace on a managed device.
- **Behaviour:**
  1. User-level protections (all modes): watchdog process pair that restarts the engine; integrity check of the app bundle and config at start and every 10 minutes (hashes signed in the bundle); detection of hook removal, MCP config rewrites, proxy setting changes and `kill` signals aimed at CorteXtrace (raised as `protection_disabled`).
  2. Privileged protections (managed mode with item 75): the sensor runs as a protected service (Windows service with a recovery policy and early launch where applicable; macOS system extension that cannot be unloaded without an MDM-issued profile; Linux systemd unit with restart and an eBPF LSM hook denying signals to the process from non-root users).
  3. Uninstall on managed devices needs an uninstall token issued by the server for that device (time-limited, audited), or MDM removal.
  4. Heartbeats every 60 seconds; a device silent for more than 15 minutes while its user is active elsewhere (IdP sign-ins) raises a HIGH alert.
- **Data:** events `protection_disabled`, `integrity_failed`; `uninstall_tokens`.
- **API:** `POST /v2/devices/{id}/uninstall-token`.
- **Config:** `self_protect.level: standard|strict`.
- **UI:** device page shows protection status (Protected, Degraded with reason, Off); an alert card for tamper events with the process that attempted it; the employee sees "Your organisation manages this app" on attempts to quit, with a Request removal button.
- **Edge cases:** legitimate updates (signed updater is allowed to replace files); the OS forcibly kills the process under memory pressure (restart without raising tamper, but log).
- **Security:** never use rootkit-like hiding: the app stays visible in the process list, tray and installed apps (in line with the v1 promise of running visibly).
- **Tests and acceptance:** scripted tamper attempts (kill, delete hooks, edit config, unload extension without a token) are each detected or prevented; uninstall without a token fails on managed devices.

#### 32. Signed builds, SBOM and SLSA provenance

- **Goal:** anyone can verify that a CorteXtrace build came from this repo, unmodified, with known dependencies.
- **Behaviour:**
  1. Code signing: Windows Authenticode (EV or Azure Trusted Signing), macOS Developer ID with notarisation and stapling, Linux packages signed with GPG and sigstore (cosign) signatures for binaries and container images.
  2. SBOM in CycloneDX and SPDX for the app, sensor, server and images, generated in CI and attached to each release.
  3. SLSA Build Level 3 provenance via GitHub Actions reusable workflows (slsa-github-generator), with hermetic, pinned builds where possible.
  4. Auto-update verifies signature and provenance before applying; rollbacks to older versions are refused unless signed as an explicit downgrade.
  5. Dependency policy: pinned versions with lockfiles, `npm run licenses` (existing), plus OSV scanning and an allow-only list for install scripts.
- **Data:** release artefacts only.
- **API:** none; a `cortextrace verify <file>` CLI.
- **Config:** update channel (stable, beta), `update.require_provenance: true`.
- **UI:** Settings, About shows version, signature status, SBOM link and provenance verification result.
- **Edge cases:** a compromised maintainer token (require two-person review on release workflows and protected tags).
- **Security:** signing keys in HSM-backed services, never in repo secrets as files.
- **Tests and acceptance:** CI fails if any artefact lacks a signature, SBOM or provenance; the updater refuses a re-signed tampered build in tests.

#### 33. Fuzzing and a red-team test suite

- **Goal:** CorteXtrace is attacked continuously by its own test suite before attackers try.
- **Behaviour:**
  1. Fuzzing: property-based and coverage-guided fuzzing of parsers and inputs: hook payloads, OTLP, MCP JSON-RPC, policy YAML, Sigma import, API bodies, the redaction engine, and the sensor's event decoding (cargo-fuzz for Rust, jazzer.js or fast-check for TypeScript). Run nightly and on parser changes; target OSS-Fuzz enrolment once open source traction allows.
  2. Red-team suite (`tests/redteam/`): scripted attack scenarios using synthetic agents: prompt injection via issue, MCP rug-pull, typosquat install, secret read then exfiltration over DNS, egress via allowed domain abuse (for example gist uploads), approval fatigue, gate bypass by spawning a child shell, tamper attempts, privilege escalation through the local API.
  3. Each scenario declares the expected outcome (blocked, alerted with severity) and fails CI if not met.
  4. A public security scorecard per release listing scenarios and results.
- **Data:** test results artefacts.
- **API:** none.
- **Config:** none.
- **UI:** none beyond the scorecard published in docs.
- **Edge cases:** flaky scenarios (seeded randomness; retries not allowed for security assertions).
- **Security:** red-team scenarios use only synthetic, safe payloads (no real malware), in line with the v1 synthetic generator.
- **Tests and acceptance:** at least 50 scenarios at v2.0 GA, all passing; fuzzers run 1 hour per target nightly with no unresolved crashes.

#### 34. Locked-down local API and IPC

- **Goal:** malicious local software, including a hijacked agent, cannot use CorteXtrace's own interfaces to weaken it.
- **Behaviour:**
  1. Split interfaces by trust: the ingest API (hooks, OTLP, SDK) can only submit events and request gate decisions; the control API (approve, change settings, kill) is reachable only from the desktop UI over Electron IPC or from the fleet server, never over HTTP to local processes.
  2. Ingest auth: per-launch token in a file with user-only permissions; on Unix the API also listens on a Unix domain socket with peer credential checks (SO\_PEERCRED, LOCAL\_PEERCRED), and on Windows a named pipe with an ACL for the user.
  3. Request validation: zod schemas, 1 MB body limit, rate limits per source process, origin and host header checks to block DNS rebinding and browser-based attacks (no CORS, reject any `Origin` header).
  4. Electron hardening: context isolation, sandboxed renderer, no `nodeIntegration`, strict CSP, allow-listed IPC channels with schema validation, `webSecurity` on, navigation and new-window blocked.
- **Data:** none new.
- **API:** restructure of `src/api/server.ts` into `ingest` and `control` routers.
- **Config:** `api.tcp_enabled: true` (can be turned off in favour of sockets only).
- **UI:** Settings, Security shows interface status and recent rejected requests.
- **Edge cases:** agents in containers that need to reach the host API (documented socket mount or token-scoped TCP).
- **Security:** this item is itself the mitigation; threat model in `docs/THREAT_MODEL.md` updated.
- **Tests and acceptance:** a test agent calling a control route over HTTP is refused; a browser page attempting to POST to the local API is refused; Electron security checklist (Electronegativity scan) passes with zero high findings.

### I. Developer ecosystem (items 35 and 36)

This group lets teams protect their own custom agents and share detection content with the community.

#### 35. Python and TypeScript SDKs

- **Goal:** any custom agent, framework or AI app can report events and ask the gate for decisions with a few lines of code.
- **Behaviour:**
  1. Packages: `cortextrace` on PyPI (Python 3.10+) and `@cortextrace/sdk` on npm (Node 20+, also Deno and Bun).
  2. Core API: `client = Cortextrace(agent="my-agent")`; `client.event(type, payload)`; `client.guard(action)` returns allow or deny and raises `ActionDenied`, waiting for approval when the decision is ask; `client.secret(ref, purpose)` returns a short-lived value through the broker; `client.scan_untrusted(text, source)` for item 14; context managers and decorators (`@client.tool`) wrap tool functions so every call is guarded and recorded.
  3. Auto-instrumentation integrations: LangChain and LangGraph callbacks, LlamaIndex, CrewAI, AutoGen, OpenAI Agents SDK, Anthropic SDK tool use, Vercel AI SDK, the MCP Python and TypeScript SDKs (client and server side), plus OpenTelemetry GenAI semantic conventions so OTel-native frameworks need no SDK.
  4. Workload identity: on first run the SDK registers the agent, generates an Ed25519 key, and signs event batches (item 13).
  5. Fail behaviour configurable: `fail_closed` for guards by default, events buffered in memory up to 10,000 and dropped oldest-first if CorteXtrace is absent.
- **Data:** uses event schema v2.
- **API:** wraps the local ingest API (item 34) and the fleet ingest for headless nodes.
- **Config:** environment variables `CORTEXTRACE_URL`, `CORTEXTRACE_TOKEN_FILE`, `CORTEXTRACE_AGENT`.
- **UI:** custom agents show in the Agents screen with an SDK badge and version; docs pages with copy-paste examples per framework.
- **Edge cases:** async and threaded code (thread-safe client, asyncio and Promise APIs); serverless (flush on handler end).
- **Security:** the SDK never logs secret values; guard results cannot be overridden by the calling code without a recorded override event.
- **Tests and acceptance:** example agents for each listed framework run in CI against the headless engine; type stubs and docs generated; SDK adds under 2 ms per guarded call locally.

#### 36. Community rule marketplace

- **Goal:** people can publish, review and install detection rules, policy templates, compliance mappings and agent adapters, safely.
- **Behaviour:**
  1. Content types: Sigma or native rules, policy templates, egress allowlist templates, MCP server reputation entries, compliance mappings, adapters (declarative only in v2: config paths and hook formats, no code).
  2. Hosting: a public Git repository (`cortextrace/community-content`) with CI validation; releases are signed rule packs. Enterprises can mirror it internally.
  3. Review: each submission needs passing tests (positive and negative examples), two maintainer approvals, and a declared licence (Apache-2.0 or DRL 1.1).
  4. In-app: browse, search, see ratings and hit statistics (opt-in anonymous telemetry), install to dry-run first, then promote.
- **Data:** `marketplace_items` (item\_id, type, version, author, signature, installed\_version, mode).
- **API:** `GET /v2/marketplace/items`, `POST /v2/marketplace/items/{id}/install`.
- **Config:** `marketplace.source_url`, `marketplace.auto_update: false` for third-party content.
- **UI:** Marketplace screen with categories, item cards (author, downloads, rating, verified badge), detail with rule logic and examples, Install to dry-run button and update notices.
- **Edge cases:** an installed rule removed upstream for being harmful (pack revocation list disables it everywhere with an alert).
- **Security:** content is data only, never executable code; signature verified on install; installs need `policy_admin`.
- **Tests and acceptance:** pack signing and revocation tests; a malformed submission fails CI validation.

### J. Advanced detection (items 37 to 46)

This group catches what fixed rules miss and adds safety nets that limit damage when something gets through.

#### 37. Behaviour-based anomaly detection per agent and user

- **Goal:** flag actions that are unusual for this agent, this user or this repo, even when no rule matches.
- **Behaviour:**
  1. Baselines (extends the v1 learned activity baselines) per agent type, per user and per repo over a rolling 30 days: commands and binaries used, file areas touched, destinations, hours of activity, tool mix, volume per hour, secret access frequency.
  2. Models: count-based rarity scores (how often has this user's Cursor sessions run `ssh` before), seasonal volume models (median and MAD per hour of week), and sequence models (n-gram of action kinds per session) to catch unusual chains. All explainable; no black-box scores.
  3. Peer comparison: a user whose agent does something none of their team's agents do scores higher.
  4. Cold start: needs 7 days and 50 sessions before alerting; until then anomalies are logged as INFO.
  5. Feedback: Mark expected lowers the weight for that pattern for that scope.
- **Data:** `baselines` (scope, feature, stats\_json, updated\_at); detection type `anomaly` with feature, observed, expected range, rarity.
- **API:** `GET /v2/baselines?scope=`, `POST /v2/detections/{id}/feedback`.
- **Config:** `anomaly.min_days: 7`; `anomaly.sensitivity: medium`.
- **UI:** anomaly alerts show "This agent has never run `nc` in 30 days; your team's agents run it 0 times" with a small chart of the baseline versus now; agent and user pages have a Normal behaviour tab.
- **Edge cases:** new projects (repo baseline resets with a grace period); holidays (seasonal model handles low weeks).
- **Security:** slow poisoning of baselines by an attacker is limited by capping how fast a baseline can shift per day and excluding sessions with HIGH detections from training.
- **Tests and acceptance:** synthetic 30-day histories with injected anomalies reach recall of at least 80 percent at under 1 false alert per user per week.

#### 38. Canary tokens and honey files

- **Goal:** fake secrets and decoy files that no legitimate work ever touches, so any access is a high-confidence alarm.
- **Behaviour:**
  1. Canary kinds: fake cloud keys (AWS-format keys tied to a canary account that alerts on use, via a self-hosted canary service or Thinkst Canarytokens integration), fake `.env` entries, decoy SSH keys, decoy files with tempting names (`passwords.xlsx`, `prod-db-dump.sql`) in configurable locations, and canary URLs embedded in decoy docs.
  2. Placement: per device in user-writable locations, randomised names per device, registered with the engine so it knows which paths are canaries.
  3. Triggers: file read of a honey file by an agent, use of a canary key anywhere on the internet (callback to the canary service), DNS lookup of a canary hostname.
  4. Response: CRITICAL alert, optional automatic kill of the session and quarantine.
- **Data:** `canaries` (canary\_id, kind, location, device\_id, created\_at, triggered\_at).
- **API:** `POST /v2/canaries/deploy` (selector, kinds), `POST /v2/canaries/callback` (from the canary service, signed).
- **Config:** `canaries.enabled: false` (personal), `true` (managed); `canaries.auto_kill: true`.
- **UI:** Canaries screen with deployed canaries per device, last triggered, and Redeploy; alerts show which canary, which session and the chain leading to it.
- **Edge cases:** backup or indexing tools reading honey files (ignore by process allowlist: Spotlight, Windows Search, backup agents); a user opening a decoy by curiosity (labelled human access, lower severity).
- **Security:** canary keys have zero real permissions; decoy contents contain no real data.
- **Tests and acceptance:** a synthetic agent reading a honey file triggers CRITICAL in under 2 seconds; indexer access does not alert.

#### 39. Sandboxed execution mode for untrusted agents

- **Goal:** run an agent you do not fully trust in a box where it can only touch the project folder and approved network destinations.
- **Behaviour:**
  1. `cortextrace sandbox run --profile strict -- <agent command>` starts the agent in an isolated environment: Linux via bubblewrap or a rootless container (user namespaces, seccomp filter, read-only root, project folder bind-mounted read-write, no home directory); macOS via the `sandbox-exec` profile mechanism where available, or a lightweight VM (Apple Virtualization framework) for strict mode; Windows via AppContainer or Windows Sandbox for strict mode.
  2. Profiles: `relaxed` (home read-only, network via proxy), `standard` (project only, network via proxy allowlist), `strict` (project copy, no network except LLM endpoint, changes reviewed before merging back).
  3. Strict mode works on a copy of the project; when the session ends, the developer sees a diff and chooses which changes to apply.
  4. Policy can force sandboxing for agents that are unsigned, new, or flagged by threat intel.
- **Data:** `sessions.sandbox_profile`.
- **API:** local `POST /api/v2/sandbox/run` (from the UI only, via IPC).
- **Config:** `sandbox.default_profile: standard`; `sandbox.force_for: [unsigned, threat_intel]`.
- **UI:** a Run sandboxed option on agent pages and in the tray; a sandbox badge on sessions; the merge-back diff screen for strict mode with per-file accept or reject.
- **Edge cases:** agents needing GPU or Docker inside the sandbox (documented profiles; Docker-in-sandbox not supported in v2.0, shown clearly).
- **Security:** the sandbox is a defence-in-depth layer, not a guarantee: escape attempts (unexpected syscalls, mount attempts) raise CRITICAL.
- **Tests and acceptance:** a sandboxed synthetic agent cannot read `~/.ssh` or reach a non-allowed host on each OS; strict-mode merge-back applies only the accepted files.

#### 40. Git guardrails (force-push, unknown remotes)

- **Goal:** agents cannot destroy history, push secrets, or push code to places they should not.
- **Behaviour:**
  1. Interception of git commands through the gate (hooks, command wrapper) and a managed global git hook set (`core.hooksPath` pointing to CorteXtrace's pre-push and pre-commit hooks).
  2. Default rules: deny `push --force` and `--force-with-lease` to protected branches (main, master, release/\*), deny pushes to remotes not on the tenant's allowed hosts or organisations, ask for pushes to new remotes, deny `reset --hard` and `clean -fdx` outside the session's workspace, ask for history rewrites (`rebase` on pushed commits, `filter-branch`, `filter-repo`), and scan staged changes for secrets before commit (using item 8 detectors).
  3. Commits made by agents get a trailer (`Agent: claude-code; Session: ...`) when the tenant enables attribution.
- **Data:** event payload fields for git: remote, branch, force, commit\_count, secrets\_found.
- **API:** none new (gate).
- **Config:** `git.protected_branches[]`, `git.allowed_remotes[]`, `git.attribution_trailer: false`.
- **UI:** git actions in the feed show branch and remote; held pushes show the commit list and diff summary for approval.
- **Edge cases:** developers' own manual pushes (rules apply only to agent sessions unless the tenant opts in for all); monorepos with many protected branch patterns (glob support).
- **Security:** hooks can be bypassed with `--no-verify`, so the gate also intercepts the command line itself.
- **Tests and acceptance:** force-push to main by a synthetic agent is denied; a commit containing a fake AWS key is blocked; push to an allowed remote passes.

#### 41. Cost and token-usage tracking with runaway-loop alerts

- **Goal:** see what agents cost and stop loops that burn money or hammer systems.
- **Behaviour:**
  1. Token counts from OTLP GenAI attributes, hook metadata and proxy response bodies (usage fields of OpenAI, Anthropic, Gemini, Bedrock, Azure OpenAI APIs); cost from a maintained price table per model, editable by tenant.
  2. Budgets per user, agent, team and project (daily and monthly) with alerts at 80 and 100 percent and optional hard stops (gate denies new LLM calls).
  3. Runaway detection: the same tool call repeated more than 20 times in 5 minutes, rapid retry loops after errors, session token rate more than 5 times its baseline, or a session running longer than a set limit without user input.
- **Data:** `usage` (session\_id, model, input\_tokens, output\_tokens, cost, ts), `budgets`.
- **API:** `GET /v2/usage?group_by=user|agent|model&from=&to=`, `CRUD /v2/budgets`.
- **Config:** `cost.price_table`, `cost.loop_repeat_threshold: 20`.
- **UI:** Usage screen with spend over time by agent and model (stacked bars per day), top sessions by cost, budget progress bars; a runaway alert with a Pause session action.
- **Edge cases:** cached tokens and batch discounts (price table supports them); missing usage data (estimated from body size, marked as estimate).
- **Security:** usage data is metadata only; prompt content is not stored for costing.
- **Tests and acceptance:** usage parsing tests per provider format; a looping synthetic agent is paused after the threshold.

#### 42. Model and LLM endpoint allowlists

- **Goal:** company data goes only to approved AI providers, regions and models.
- **Behaviour:**
  1. A catalogue of known LLM endpoints (OpenAI, Anthropic, Google, AWS Bedrock, Azure OpenAI, Mistral, Groq, Together, OpenRouter, DeepSeek and others, plus local Ollama, LM Studio and llama.cpp) with host patterns, API shapes and data-residency notes.
  2. Policy per tenant and per classification: allowed providers, regions (for example Azure OpenAI in Central India), and model ids; enforced in the egress proxy by host and, for multi-model gateways, by the model field in the request body.
  3. Unknown LLM-like traffic (OpenAI-compatible request shapes to unknown hosts) is flagged as shadow AI.
- **Data:** `llm_endpoints` (provider, host\_pattern, region, models\[\], status).
- **API:** `CRUD /v2/llm-endpoints`, `GET /v2/shadow-ai`.
- **Config:** `llm.allowed[]`; `llm.restricted_data_local_only: false`.
- **UI:** AI providers screen listing providers with status (Approved, Blocked, Under review), traffic volume and users; a Shadow AI tab listing unknown endpoints with users and devices.
- **Edge cases:** an agent that proxies through its vendor's own servers (treated as that vendor's endpoint).
- **Security:** model field checks happen after TLS termination only on the agent's proxy route (item 8 rules apply).
- **Tests and acceptance:** a request to a blocked provider is refused; an OpenAI-compatible call to an unknown host appears in Shadow AI.

#### 43. Browser-automation and computer-use action detection

- **Goal:** watch and control agents that drive browsers or the desktop (computer-use agents, Playwright and Puppeteer scripts, browser extensions acting for AI).
- **Behaviour:**
  1. Detection of automation: Chrome DevTools Protocol connections (remote debugging ports), WebDriver sessions, Playwright and Puppeteer processes, OS accessibility API use for input synthesis (macOS Accessibility, Windows UI Automation, Linux AT-SPI and XTest), and computer-use agents (Claude computer use, OpenAI Operator-style apps) via adapters.
  2. A CorteXtrace browser extension (Chrome, Edge, Firefox) for managed devices records automated navigation and form submissions on sensitive sites, and can block automation on domains such as banking, admin consoles, HR and payroll.
  3. Policy rules for actions: submitting forms with payment or credential fields, downloads, file uploads, OAuth consent screens.
- **Data:** event types `browser_action` (url host, action, automated: true, agent).
- **API:** extension to engine via native messaging (allow-listed).
- **Config:** `browser.sensitive_domains[]`, `browser.block_automation_on_sensitive: true`.
- **UI:** browser actions in the feed with host and action; a Sensitive sites settings list.
- **Edge cases:** legitimate test automation (Playwright in CI or test folders is allowed by policy).
- **Security:** the extension requests minimal permissions and never reads page content beyond form field types.
- **Tests and acceptance:** a Playwright script submitting a login form on a sensitive test domain is held; CDP connection detection on all OSes.

#### 44. Automatic rollback of agent file changes

- **Goal:** undo what an agent did to files, quickly and precisely.
- **Behaviour:**
  1. Before-change snapshots for agent sessions: for git repos, a hidden ref (`refs/cortextrace/sessions/<id>`) capturing the working tree at session start and at each held or risky action; for non-git folders, a copy-on-write snapshot where the file system supports it (APFS, Btrfs, ReFS) or a content-addressed backup of changed files up to a size cap.
  2. Rollback options: whole session, from a point in the timeline, or selected files; preview as a diff before applying.
  3. Automatic rollback on kill or on CRITICAL detections when policy says so.
- **Data:** `snapshots` (session\_id, kind, ref\_or\_path, files\_count, bytes, created\_at, expires\_at).
- **API:** `POST /api/v2/sessions/{id}/rollback` (scope, point), `GET /api/v2/sessions/{id}/snapshots`.
- **Config:** `rollback.max_bytes_per_session: 2GB`; `rollback.retention_days: 7`; `rollback.auto_on_kill: ask`.
- **UI:** a Restore button on the session page and kill banner; a restore wizard with file tree, diff preview and conflict warnings.
- **Edge cases:** the user edited the same file after the agent (three-way merge with conflict markers, never silent overwrite); files outside the workspace (restorable only in privileged mode where the sensor saw them).
- **Security:** snapshots are stored with user-only permissions and excluded from agent access by policy.
- **Tests and acceptance:** a synthetic agent deletes 100 files and all are restored byte-identical; conflict case produces a merge, not a loss.

#### 45. Threat-intelligence feeds for malicious MCP servers and packages

- **Goal:** know about bad MCP servers, packages, domains and agent versions as soon as the community does.
- **Behaviour:**
  1. Feeds: the CorteXtrace community feed (signed, from item 36), OSV and GitHub advisories, OpenSSF malicious packages dataset, abuse.ch (URLhaus, ThreatFox), and STIX 2.1 or TAXII 2.1 feeds the tenant adds (MISP, OpenCTI, commercial).
  2. Indicators: MCP server package names and digests, package names and versions, domains, IPs, file hashes, agent version ranges with known vulnerabilities.
  3. Matching at ingest and retro-hunting: when a new indicator arrives, search the last 30 days and raise alerts for past matches.
  4. Sharing back (opt-in): anonymised indicators from confirmed incidents can be submitted to the community feed.
- **Data:** `indicators` (type, value, source, confidence, first\_seen, expires\_at), `indicator_matches`.
- **API:** `CRUD /v2/intel/feeds`, `GET /v2/intel/indicators?type=`, `POST /v2/intel/retrohunt`.
- **Config:** feed list, sync interval (default 1 hour), confidence threshold.
- **UI:** Threat intel screen with feeds, last sync, indicator counts; matches show in alerts with source and confidence.
- **Edge cases:** feed outage (stale badge after 24 hours, counted in posture); false indicators (per-indicator suppress with reason).
- **Security:** feeds verified by signature or TLS pinning; indicators are data, never executed.
- **Tests and acceptance:** a seeded indicator triggers a retro-hunt alert for a past event; STIX import of a sample bundle works.

#### 46. Offline, air-gapped mode

- **Goal:** CorteXtrace works fully in networks with no internet, for government, defence, banking and other regulated sites.
- **Behaviour:**
  1. Server and endpoints run with no outbound internet; all updates (app, rules, intel, OSV data, price tables) are delivered as signed offline bundles imported through the console or CLI (`cortextrace offline import bundle.tar.zst`).
  2. No feature calls home; telemetry off and impossible to enable in this mode.
  3. Local LLM endpoints (Ollama, vLLM inside the network) supported by the allowlist and detectors.
  4. Time sources: works with internal NTP; audit anchoring to internal WORM storage and internal TSA.
- **Data:** `offline_bundles` (type, version, signature, imported\_at).
- **API:** `POST /v2/offline/import`.
- **Config:** `mode.air_gapped: true`.
- **UI:** an Air-gapped badge in the top bar; Updates screen showing content age per bundle type with an Import button and warnings when content is older than 30 days.
- **Edge cases:** endpoints occasionally online (still use only internal sources when the flag is set).
- **Security:** bundle signatures verified against keys pinned at install.
- **Tests and acceptance:** a full test run in a network namespace with no egress passes all functional tests; bundle tamper is rejected.

### K. Connectors to existing enterprise tools (items 47 to 51)

This group links CorteXtrace to the mail, data labelling, device management and identity systems companies already run, so agent controls follow company rules.

#### 47. Email-aware detection (agent reads mail, then sends data out)

- **Goal:** catch agents that read company email and then leak its content, or that act on instructions hidden in emails.
- **Behaviour:**
  1. Mail access signals: MCP servers and tools for Gmail, Outlook and IMAP (from the MCP inventory), Microsoft Graph and Gmail API calls seen at the egress proxy, local mail stores read by agents (Outlook OST and PST, Apple Mail folders, Thunderbird profiles) via file events.
  2. Mail content is treated as untrusted input (item 14); attachments opened by agents are scanned with item 67 rules.
  3. Correlation: mail read followed within the window by egress to a non-approved destination, sending mail to external recipients, or posting to chat creates an `email_exfil` detection; severity rises when the mail had a confidential label (item 48).
  4. Optional mail platform connectors (Microsoft 365 via Graph audit and message trace, Google Workspace via Gmail logs in BigQuery or the Reports API) add server-side evidence of what was sent.
- **Data:** detection type `email_exfil`; `mail_connectors`.
- **API:** `CRUD /v2/connectors/mail`.
- **Config:** `email.correlation_window_s: 600`; `email.external_domains_policy: ask`.
- **UI:** alerts showing mail read (subject hash and sender domain only, unless content capture is enabled) then the outbound action, with Block, Kill session and Notify mail admin actions.
- **Edge cases:** assistants legitimately summarising mail into the user's own notes (allowed destinations list includes the tenant's own domains and apps).
- **Security:** connectors use read-only scopes; no mail bodies stored by default.
- **Tests and acceptance:** a synthetic Gmail MCP read followed by a POST to an unknown host is detected; summarising to an internal approved app is not.

#### 48. File and DLP label integration (for example Microsoft Purview)

- **Goal:** respect the sensitivity labels the company already applies to files.
- **Behaviour:**
  1. Read labels: Microsoft Purview Information Protection labels from file metadata (MIP SDK or the label XML in Office files and PDFs), Google Drive labels via API for synced files, and custom metadata (extended attributes or a sidecar) for other systems.
  2. Map external labels to CorteXtrace classifications (item 16) through a mapping table per tenant.
  3. Apply in gate decisions, redaction strength, and LLM endpoint rules (item 42); for example label Highly Confidential means only the approved internal LLM.
  4. In privileged DLP mode (item 68) extend to clipboard and uploads.
- **Data:** `label_mappings` (source, external\_label\_id, external\_name, classification).
- **API:** `CRUD /v2/label-mappings`, `POST /v2/connectors/purview/sync`.
- **Config:** label sources enabled.
- **UI:** a label mapping table in Classification settings; events show the original label next to the CorteXtrace chip.
- **Edge cases:** encrypted labelled files the agent cannot read (record access attempt only).
- **Security:** label reading never decrypts file content.
- **Tests and acceptance:** sample labelled Office and PDF files map correctly; a Highly Confidential file read then sent to a public LLM is blocked.

#### 49. Device management rollout via Intune, Jamf, Kandji

- **Goal:** IT deploys and configures CorteXtrace on thousands of devices without touching them.
- **Behaviour:**
  1. Packages: Windows MSI with silent install properties (`SERVER_URL`, `ENROL_TOKEN`, `MODE`), macOS signed PKG plus a configuration profile (mobileconfig) with managed preferences, system extension and network extension approvals, and full disk access where privileged mode needs it; Linux deb and rpm with a config file and enrolment via environment.
  2. Templates: Intune Win32 app and configuration profile, Jamf policy and profile, Kandji Library item, Microsoft Configuration Manager, Workspace ONE, Google endpoint management for ChromeOS (extension only), Ansible and Puppet snippets for Linux.
  3. MDM-pushed settings lock the corresponding local settings (shown as managed).
  4. Optional MDM API connectors read device inventory and compliance to enrich device records (Intune Graph, Jamf Pro API, Kandji API).
- **Data:** `mdm_connectors`, device fields `mdm_id`, `mdm_compliant`.
- **API:** `GET /v2/deploy/packages`, `CRUD /v2/connectors/mdm`.
- **Config:** documented keys for MSI properties and macOS managed preferences domain `io.cortextrace.agent`.
- **UI:** Deploy screen with per-MDM step-by-step guides, downloadable packages and profiles prefilled with the tenant URL and a token; device list shows MDM status.
- **Edge cases:** a device enrolled twice through MDM and manually (deduplicate by hardware id); profile missing approvals (device shows Degraded with which approval is missing).
- **Security:** enrolment tokens in MDM packages are multi-use with device caps and expiry; tokens rotate per deployment wave.
- **Tests and acceptance:** silent MSI install and PKG plus profile install in CI virtual machines enrol automatically; a locked setting cannot be changed locally.

#### 50. AI app and plugin inventory per device

- **Goal:** a full list of AI tools on each device, including ones that are not coding agents.
- **Behaviour:**
  1. Inventory sources: installed applications (Windows registry uninstall keys and MSIX, macOS `/Applications` bundle ids, Linux packages and flatpaks), browser extensions with AI capabilities (item 72), IDE extensions (VS Code, JetBrains, Visual Studio), CLI tools on PATH, MCP servers (item 9), local model runtimes and downloaded models (Ollama and LM Studio model lists, Hugging Face cache sizes), Python and Node AI packages in active environments.
  2. Catalogue of known AI apps with vendor, category (chat, coding, meeting notes, writing, image, local model) and risk notes; unknown items matched by heuristics are listed as "possible AI".
  3. Shadow AI report: unapproved AI apps in use, by device and user.
- **Data:** `inventory_items` (device\_id, kind, name, vendor, version, category, approved, first\_seen, last\_seen).
- **API:** `GET /v2/inventory?kind=&approved=`.
- **Config:** `inventory.scan_interval_h: 6`.
- **UI:** Inventory screen with filters by kind and approval; a device page Software tab; Approve and Block (block requires item 65 or MDM).
- **Edge cases:** portable apps without installation (detected when running).
- **Security:** inventory reads metadata only.
- **Tests and acceptance:** fixture devices produce the expected inventory on each OS.

#### 51. Account-based policies that follow the company login

- **Goal:** rules apply to the person and their company account, wherever they work, not just to a machine.
- **Behaviour:**
  1. Each session is bound to a user identity: OS user mapped to the IdP user (item 25), the agent's own signed-in account where readable (for example the Claude, Cursor or Copilot account email from config or API responses), and the git identity.
  2. Policies can scope by IdP group, by the account type an agent is signed in with (company workspace versus personal account), and by device ownership.
  3. Personal account detection: an agent signed into a personal account on a company device, working in a company repo, raises a MEDIUM finding or is blocked by policy.
- **Data:** `sessions.user_id`, `sessions.agent_account` (domain only), `sessions.account_type`.
- **API:** policy scope fields `users`, `groups`, `account_type`.
- **Config:** `accounts.company_domains[]`.
- **UI:** session pages show the person and the agent account domain; a policy scope picker by group and account type.
- **Edge cases:** shared machines with several users (per OS user sessions); agents whose account cannot be read (marked unknown).
- **Security:** account emails stored as domain plus hash, full value only when needed for matching.
- **Tests and acceptance:** a policy scoped to group Engineering applies on any device the user signs in to; personal account in a company repo is flagged.

### L. Dashboard, UI and UX (items 52 to 61)

This group defines the shared screens that every role uses. The global UI rules above apply; the items here add layout, components and interactions. Both the desktop app and the web console use one component library (`src/renderer/ui` extended into a package `@cortextrace/ui`).

#### 52. Home dashboard led by the live posture score

- **Goal:** in five seconds, anyone sees how safe things are, what changed, and what to do first.
- **Behaviour and layout (top to bottom):**
  1. Header row: posture score (item 27) as a large number with a ring gauge, the change since yesterday and 7 days (arrow and points), and the score band (90 to 100 Strong, 70 to 89 Fair, 50 to 69 At risk, under 50 Critical).
  2. Top 5 actions: the factors costing the most points, each as one line with the fix button (for example "12 MCP servers waiting for review: Review now").
  3. Tiles row: open incidents by severity; pending approvals with oldest wait; active agent sessions now; devices online and protected; blocked actions in 24 hours.
  4. Charts row: detections per day for 30 days stacked by severity; posture trend line for 90 days.
  5. Lists: latest critical and high alerts (5 rows); newly discovered agents and MCP servers.
  6. Personal mode shows the same layout for one device, without fleet tiles.
- **Data:** reads posture, incidents, approvals, sessions, devices, detections aggregates.
- **API:** `GET /v2/dashboard/home?scope=` (one aggregated call, cached for 15 seconds).
- **Config:** tiles can be reordered or hidden per user; layout saved per user.
- **UI states:** loading skeletons per tile; empty tenant shows onboarding (item 60); partial data shows tile-level errors without breaking the page.
- **Edge cases:** very large tenants (aggregates precomputed every minute).
- **Security:** tiles respect role scope (a developer sees only their own devices).
- **Tests and acceptance:** first meaningful paint under 1.5 seconds on the console with 10,000 devices; visual regression snapshots in light, dark and high contrast.

#### 53. Live activity feed filtered by agent, user and risk

- **Goal:** a real-time stream of what agents are doing, which analysts can filter, pause and act on.
- **Behaviour:**
  1. Virtualised table streaming over WebSocket with columns: time, severity icon, agent (icon and name), user, device, event type, summary (one line, for example "ran `npm install left-pad`"), classification chip, decision chip (allowed, denied, asked), risk score.
  2. Filter bar: agent, user, device, group, event type, severity, decision, classification, free text, time range; filters become a shareable URL and can be saved as views.
  3. Pause feed toggle (keeps buffering, shows "124 new events"); auto-pause when the user scrolls down.
  4. Row click opens a side panel with full event detail, related detections, the session link and actions (Kill session, Block destination, Create exception, Open in replay).
  5. Grouping toggle: by session, collapsing events into one row per session with a count.
- **API:** `GET /v2/events?filters&cursor=`, WebSocket topic `events` with server-side filtering.
- **Config:** per-user default filters; feed rate cap of 200 rows per second rendered, with sampling notice beyond that.
- **UI states:** "No events match these filters" with a Clear filters button; connection lost banner with automatic reconnect.
- **Edge cases:** bursts of 10,000 events per second (server aggregates and the UI shows a burst summary row).
- **Security:** payload fields are already redacted; content blobs never appear in the feed.
- **Tests and acceptance:** 60 frames per second scrolling with 100,000 rows loaded; filter URL round trip.

#### 54. Attack-chain graph linking related actions

- **Goal:** show how one action led to the next, so an analyst understands an incident at a glance.
- **Behaviour:**
  1. Graph built from correlation ids, process parent links, session order, data flow (file read then same file sent), and detection links (injection source to later tool calls).
  2. Node types with distinct shapes and icons: untrusted input, prompt, tool call, command, file, secret, network destination, MCP server, approval, detection. Edges labelled (spawned, read, sent to, triggered).
  3. Layout: left-to-right time-ordered DAG (dagre or ELK layered layout), with the existing d3-force graph kept for the exploratory Graph page.
  4. Interactions: click a node for its detail; highlight the path from a chosen source to a chosen sink; collapse repetitive nodes ("38 file reads"); export as PNG and SVG; a time slider that builds the chain step by step.
  5. Critical path: the chain from untrusted input or secret to the egress or destructive action is highlighted in red.
- **API:** `GET /v2/incidents/{id}/graph`, `GET /v2/sessions/{id}/graph`.
- **Config:** none.
- **UI states:** graphs over 500 nodes start collapsed by type with an expand control.
- **Edge cases:** cycles (rendered as back-edges with a loop marker).
- **Security:** node labels use redacted values.
- **Tests and acceptance:** fixture incidents render the expected critical path; keyboard navigation between nodes with screen-reader labels.

#### 55. Visual no-code policy builder

- **Goal:** non-experts can write correct policies with a form, and see the YAML it produces.
- **Behaviour:**
  1. A sentence-style builder: "When \[agent: any\] does \[action: read file\] on \[target: matches \**/.env*\] and \[classification is Confidential\], then \[Ask\] \[SecOps\]." Each bracket is a picker with search and validation.
  2. Condition groups with All and Any, drag to reorder, duplicate, delete.
  3. Live preview: YAML on the side, synchronised both ways with the code editor (item 2); a sample-match panel showing the last 20 events this rule would have matched.
  4. Templates gallery: common policies (block force-push, ask for secrets, block unknown MCP servers, restricted repos local LLM only) as starting points.
  5. Save as dry-run by default, with a reminder to promote after review.
- **API:** uses the policy routes; `POST /v2/policies/preview-matches`.
- **Config:** none.
- **UI states:** invalid combinations flagged inline in plain words ("Secret request actions have no file path; choose a vault path instead").
- **Edge cases:** YAML features the builder cannot represent (builder shows a read-only block "Edited in code" rather than dropping them).
- **Security:** same role checks as item 2.
- **Tests and acceptance:** round trip YAML to builder to YAML is lossless for all builder-supported constructs; template policies validate.

#### 56. Approval inbox on one screen

- **Goal:** approvers clear their queue fast and safely, on desktop or phone.
- **Behaviour:**
  1. Two-pane layout: card list on the left (urgency order: severity, then time waiting), selected card detail on the right with full context (command or diff, agent, user, device, policy that asked, risk breakdown, similar past decisions and their outcomes, the session's recent activity).
  2. Keyboard shortcuts: J and K to move, A approve, D deny, I ask for info, Enter to open; reason box opens automatically when required.
  3. Filters: mine, my groups, all; severity; agent.
  4. Mobile web: single-column cards with large Approve and Deny buttons and a slide-up detail; push notifications via the web push API for installed console PWA.
  5. Decision feedback: after approving, the card shows the agent continued, with a link to the resulting events.
- **API:** item 3 routes.
- **Config:** per-user notification preferences.
- **UI states:** empty inbox celebration state ("No approvals waiting"); expired card greyed with the timeout outcome.
- **Edge cases:** an approval decided elsewhere while viewing (card animates out with "Decided by X in Slack").
- **Security:** step-up re-authentication for CRITICAL approvals; approvers cannot approve their own requests unless allowed.
- **Tests and acceptance:** keyboard-only approval flow; mobile viewport tests at 375 px width.

#### 57. Incident timeline with session replay view

- **Goal:** one page per incident that holds the full story, the evidence and the response.
- **Behaviour:**
  1. Incident creation: alerts are grouped into incidents by session, by user and time window, and by shared indicators (extends v1 incident grouping).
  2. Page layout: header (title, severity, status: new, investigating, contained, resolved, false positive; owner; ticket link), summary written from the evidence in the three-line format (what happened, why risky, what to do), timeline of all related events with detections pinned, the attack-chain graph (item 54), the replay player (item 30), affected entities (users, devices, secrets, repos, destinations), and a response panel.
  3. Response actions with one click and full audit: kill session, isolate device (item 70), revoke tokens, rotate credential, block destination, disable user (item 25), roll back files (item 44), create ticket.
  4. Notes and comments with mentions; a status change requires a resolution note.
  5. Post-incident export: PDF and Markdown report with the timeline and actions.
- **API:** `GET/PATCH /v2/incidents/{id}`, `POST /v2/incidents/{id}/actions`, `POST /v2/incidents/{id}/notes`, `GET /v2/incidents/{id}/report`.
- **Config:** incident grouping windows; SLA timers per severity (for example CRITICAL acknowledge within 15 minutes).
- **UI states:** SLA countdown badge; breached SLA shown in red.
- **Edge cases:** merging and splitting incidents (both supported, audited).
- **Security:** response actions require the `responder` role and step-up for destructive ones.
- **Tests and acceptance:** e2e from a synthetic exfiltration to an incident with all response actions available; report export matches the timeline.

#### 58. Role-based views for analysts, developers and executives

- **Goal:** each person sees the screens and depth that fit their job.
- **Behaviour:**
  1. Analyst view: feed, incidents, approvals, hunting query page, rules, intel as the main navigation.
  2. Developer view (desktop app and console): my devices, my sessions, my approvals waiting, why something was blocked, how to request access; no tenant-wide data.
  3. Executive view: posture and trends, risk by business unit, top risks in plain language, compliance status, cost (item 41), and the report scheduler (item 61); no raw events.
  4. Admin view: everything, plus settings, integrations, deploy and users.
  5. Employee view (non-developer staff on managed devices): consent and notice (item 76), what is monitored, their own alerts that need action, and how to get help.
  6. Navigation and home are chosen from the highest role, with a view switcher for people with several roles.
- **API:** `GET /v2/me` returns roles, permissions and the default view.
- **Config:** tenants can hide modules per role.
- **UI states:** permission-denied pages explain which role is needed and who to ask.
- **Edge cases:** role changed during a session (navigation refreshes on the next request).
- **Security:** the server enforces permissions on every API call; the UI hiding things is never the only control.
- **Tests and acceptance:** snapshot of navigation per role; API access matrix test (item 19) covers every view's calls.

#### 59. Dark mode, accessibility and keyboard shortcuts

- **Goal:** the product is comfortable for long analyst shifts and usable by everyone.
- **Behaviour:**
  1. Design tokens for colour, spacing and type in one file; themes light, dark and high contrast generated from tokens; severity colours meet contrast in every theme and always pair with icon and text.
  2. WCAG 2.2 AA: focus order and visible focus, skip links, ARIA roles for tables, dialogs and live regions (new critical alerts announced politely), reduced motion, text scaling to 200 percent without loss, target size at least 24 by 24 pixels.
  3. Keyboard: global command palette (Ctrl or Cmd plus K) for navigation and actions; `?` opens a shortcut sheet; `g h` home, `g f` feed, `g a` approvals, `g i` incidents; table navigation with arrow keys.
  4. Localisation framework (ICU messages), English at launch, Hindi and Kannada next, right-to-left ready.
- **API:** none.
- **Config:** per-user theme, density (comfortable, compact), language, shortcuts on or off.
- **UI states:** none new.
- **Edge cases:** charts in high contrast use patterns as well as colours.
- **Security:** none specific.
- **Tests and acceptance:** axe-core automated checks in e2e on every page with zero serious violations; manual screen-reader pass (NVDA and VoiceOver) on the five main flows before release.

#### 60. Guided onboarding with a health check

- **Goal:** a new user or admin gets to "protected and working" in minutes, and can always see what is missing.
- **Behaviour:**
  1. Personal mode first run (extends the v1 first-run guide): consent and notice (item 76), agents found, connect hooks per agent with one click, choose a gate mode, run a safe self-test that triggers a demo detection and a demo approval.
  2. Admin onboarding checklist on the console: connect IdP, invite team, set up a deploy method, enrol first devices, review starter policies in dry-run, connect a SIEM or chat channel, enable compliance frameworks; each step shows done, skipped or pending.
  3. Health check page (always available): engine running, collectors healthy (v1 supervisor states), hooks installed per agent, MCP shim active, egress proxy in use, sensor status, bundle current, server connection, vault connectors, clock sync, storage space; each failing item has a Fix button or exact instructions.
  4. Templates by company size and sector (startup, mid-size, enterprise, regulated finance, healthcare, government) that preload policies and settings.
- **API:** `GET /api/v2/health` (local), `GET /v2/onboarding` (server state).
- **Config:** none.
- **UI states:** progress ring for the checklist; health items green, amber or red with text.
- **Edge cases:** user skips consent (managed: the app shows a limited mode and informs the admin per item 79; personal: the app does not start monitoring).
- **Security:** the self-test uses synthetic events only.
- **Tests and acceptance:** new install to first protected session in under 5 minutes in a usability test with 5 people; each health check has a failing fixture and a fix path.

#### 61. Exportable executive reports

- **Goal:** leaders get clear, regular reports without logging in.
- **Behaviour:**
  1. Report types: weekly security summary, monthly AI risk and usage, quarterly board summary, compliance status, incident post-mortem.
  2. Contents: posture trend, top risks in plain language, incidents and response times, adoption (agents and users), shadow AI, cost, policy coverage, recommendations generated from the posture factors.
  3. Formats: PDF (designed print layout with the tenant logo), PowerPoint-compatible PPTX, CSV data appendix.
  4. Scheduling: recipients, frequency, scope (tenant or business unit), delivered by email or to a shared drive; links expire in 7 days.
- **API:** `POST /v2/reports` (type, scope, period, format), `CRUD /v2/report-schedules`, `GET /v2/reports/{id}/download`.
- **Config:** branding (logo, colours), default recipients.
- **UI:** Reports screen with templates, a live preview, schedule editor and history of sent reports.
- **Edge cases:** report period with no data (report still sent with a clear "no activity" summary); very large tenants (generated in the background).
- **Security:** executive reports never include raw commands with secrets or personal data; recipients outside the tenant's domains need admin approval.
- **Tests and acceptance:** report generation for fixture tenants matches golden PDFs; schedule fires at the right local time across time zones.

### M. Endpoint protection and device management (items 62 to 75)

This group is the privileged module: it extends CorteXtrace from AI agents to every process, file, connection and device on managed endpoints. It ships as a separate package (`sensor/`) that does nothing until an admin enables privileged mode (item 75) and the employee has been shown the notice (item 76). Shared mechanics by OS:

| OS | Process and file events | Network events and control | Blocking | Install requirements |
| --- | --- | --- | --- | --- |
| macOS 13+ | Endpoint Security framework (system extension) | Network Extension (content filter and DNS proxy) | ES AUTH events (exec, open, rename, unlink) | MDM profile approving the system extension, network extension and full disk access |
| Windows 10 22H2+ and 11 | ETW (kernel process, file, image load), plus a file system minifilter driver for blocking | Windows Filtering Platform callout or user-mode WFP filters | Minifilter pre-operation callbacks; process creation callback via driver | Signed driver (Microsoft attestation signing), installed by MSI as a service |
| Linux kernel 5.8+ | eBPF (tracepoints, LSM BPF hooks), fanotify fallback | eBPF cgroup socket hooks, nftables fallback | BPF LSM (`bprm_check_security`, `file_open`) | Root service; BTF-enabled kernel for CO-RE |

The sensor core is written in Rust and talks to the engine over a local authenticated channel (item 34). It applies decisions from the same policy bundle, so one policy language covers agents and the whole device.

#### 62. Endpoint detection and response for all processes

- **Goal:** detect and stop malicious activity from any process, not only AI agents.
- **Behaviour:**
  1. Telemetry: process start and exit with full command line, parent chain, signer and hash; image loads; file create, modify, delete and rename in sensitive locations; registry changes on Windows for persistence keys; network connections with process attribution; DNS queries; privilege changes; script engine activity (PowerShell script block logging, AMSI on Windows; shell history is not read).
  2. Detection content: the existing 39 rules extended to all processes, Sigma rules (item 24) for endpoint log sources, behavioural rules for common attacker techniques (credential dumping such as LSASS access, living-off-the-land binaries, persistence via launch agents, scheduled tasks, services and cron, defence evasion such as clearing logs and disabling security tools), and the anomaly engine (item 37) on process behaviour.
  3. Prevention: block execution by hash, signer or path rule; kill process trees on CRITICAL detections when policy says so; quarantine files (move to a protected folder with metadata, restorable).
  4. Investigation: process tree view, file and network activity per process, retro-search across the fleet for a hash, domain or command pattern.
  5. Works alongside other EDR products: compatibility mode reduces overlap (for example detection only, no blocking) when Microsoft Defender for Endpoint, CrowdStrike Falcon or SentinelOne is detected, to avoid conflicts.
- **Data:** `sensor_event` events with subtypes; `quarantine` (file hash, original path, device\_id, reason, restored\_at).
- **API:** `POST /v2/devices/{id}/processes/{pid}/kill`, `POST /v2/quarantine/{id}/restore`, `POST /v2/hunt` (indicator, time range, scope).
- **Config:** `sensor.edr.prevention: detect_only|prevent`; `sensor.edr.compat_mode: auto`.
- **UI:** Devices, a device, Processes tab with a live tree; an Endpoint alerts view in the feed with the process tree; a Hunt page with query builder and fleet-wide results; a Quarantine list.
- **Edge cases:** high-volume build servers (event sampling for INFO, never for detections); developer tools that look like attacker tools (signed-tool allowlists, per-repo exceptions).
- **Security:** the sensor validates its own policy bundle signature; kernel components fail safe (on driver error, fall back to detection only, never crash the OS).
- **Tests and acceptance:** Atomic Red Team tests for at least 50 techniques across the three OSes in lab VMs, each detected; endpoint CPU under 3 percent average with the sensor on a developer workload; no kernel panics or blue screens in a 7-day soak test.

#### 63. Device inventory and health posture

- **Goal:** know every managed device, who uses it, and whether it is healthy.
- **Behaviour:**
  1. Inventory: hardware (model, serial, CPU, RAM, disk), OS version and build, last boot, users, IP and MAC addresses, installed software (item 50), security products present, MDM status, CorteXtrace versions.
  2. Health score per device from items 64, 72, 73 and protection status (item 31), shown as Healthy, Needs attention or At risk.
  3. Stale device detection: not seen for 7 days.
- **Data:** `devices` extended with hardware\_json, os\_json, health\_score, health\_factors\_json.
- **API:** `GET /v2/devices?health=&os=&group=`, `GET /v2/devices/{id}`.
- **Config:** `devices.stale_after_days: 7`.
- **UI:** Devices screen (name, user, OS, health, last seen, protection, bundle) with filters and bulk actions; device detail with Overview, Health, Software, Processes, Network, Alerts, Actions and Audit tabs.
- **Edge cases:** renamed devices and reinstalled OS (matched by hardware serial and enrolment history).
- **Security:** inventory collected only on managed devices and only after consent (item 76).
- **Tests and acceptance:** inventory fields populated correctly on each OS in lab VMs.

#### 64. Disk encryption, firewall and patch compliance checks

- **Goal:** spot devices missing basic protections, and help fix them.
- **Behaviour:**
  1. Checks: disk encryption (BitLocker, FileVault, LUKS), OS firewall on, screen lock and password policy, OS updates current within N days, automatic updates on, secure boot, SIP or Gatekeeper on macOS, Defender or other antivirus active, local admin accounts count.
  2. Each check returns pass, fail or unknown with evidence; benchmarks aligned to CIS Benchmarks Level 1 where practical.
  3. Remediation: guided steps for the employee; optional automated remediation through MDM (item 49) where the MDM supports it.
- **Data:** `compliance_checks` (device\_id, check\_id, status, evidence, checked\_at).
- **API:** `GET /v2/devices/{id}/checks`, `GET /v2/checks/summary`.
- **Config:** `checks.patch_max_age_days: 30`; enabled checks list.
- **UI:** Health tab on the device with a pass and fail list and Fix guidance; a fleet compliance view with percentages per check.
- **Edge cases:** checks needing admin rights to read (marked unknown in user-level mode).
- **Security:** checks are read-only unless remediation is explicitly enabled.
- **Tests and acceptance:** each check has passing and failing lab fixtures per OS.

#### 65. Application allowlisting and blocking

- **Goal:** control which applications and binaries may run, including unapproved AI apps.
- **Behaviour:**
  1. Rules by publisher and signer, file hash, path, bundle id or package name, and application category (from item 50).
  2. Modes: audit (log what would be blocked), block listed apps, and allow-only (only listed apps may run) for high-security groups.
  3. Blocked launches show a notification to the employee with the reason and a Request access button (creates an approval).
  4. Network-level blocking of an app's traffic when execution cannot be blocked (item 15 enforcement).
- **Data:** `app_rules` (scope, match\_type, value, action, mode, expires\_at).
- **API:** `CRUD /v2/app-rules`.
- **Config:** `apps.mode: audit` by default.
- **UI:** Applications screen with rules, audit results ("would have blocked 42 launches this week") and a Promote to block button; employee notification and request flow.
- **Edge cases:** OS components and updaters (built-in allowlist for signed OS binaries); developer-built binaries (allow by path pattern for build folders when policy allows).
- **Security:** rules are signed in the bundle; allow-only mode requires an audit period of at least 7 days first.
- **Tests and acceptance:** a blocked test app cannot start on each OS; audit mode never blocks.

#### 66. USB and removable media control

- **Goal:** prevent data leaving on USB drives and block untrusted devices.
- **Behaviour:**
  1. Device control by class (mass storage, MTP phones, Bluetooth file transfer, Thunderbolt and DMA devices) and by vendor, product id and serial.
  2. Modes per class: allow, read-only, block, allow encrypted only (BitLocker To Go, APFS encrypted).
  3. File copy logging to removable media (names, sizes, hashes; not content).
  4. Temporary exceptions with approval and expiry.
- **Data:** `device_control_rules`, events `removable_media` (action, device ids, files\_count, bytes).
- **API:** `CRUD /v2/device-control-rules`.
- **Config:** default `mass_storage: read_only` for managed groups that enable it.
- **UI:** Device control screen; employee notification when a device is blocked or set read-only, with Request exception.
- **Edge cases:** keyboards and mice (HID devices never blocked by mass storage rules; a separate opt-in rule for HID injection attacks).
- **Security:** implemented in the sensor kernel components (Windows minifilter and device install policies, macOS ES mount events, Linux udev plus BPF).
- **Tests and acceptance:** a USB mass storage device is mounted read-only in lab VMs; copy events are logged.

#### 67. Email security: phishing and malicious attachment detection

- **Goal:** catch phishing and malicious attachments before an employee or an agent acts on them.
- **Behaviour:**
  1. Server-side connectors (preferred): Microsoft 365 (Graph API and message trace, with optional remediation of delivered mail) and Google Workspace (Gmail API), scanning new mail.
  2. Signals: SPF, DKIM and DMARC results, lookalike sender domains (homoglyph and edit distance against the tenant's domains and top brands), newly registered domains, URL reputation (item 45), credential-phishing page patterns, attachment types (macro documents, HTML smuggling, ISO and LNK, password-protected archives), and AI-specific lures such as emails containing hidden prompt injections aimed at mail-reading agents.
  3. Attachment analysis: static checks (file type truth, macros, embedded scripts, YARA rules); optional detonation through an integrated sandbox service the tenant already has (not built in).
  4. Actions: tag, move to quarantine, remove from inboxes (with the mail admin's consent scope), warn the user with a banner.
  5. Endpoint side: when an employee opens a flagged attachment, the sensor watches child processes closely and blocks script launches from it.
- **Data:** `mail_verdicts` (message\_id\_hash, sender\_domain, verdict, signals\[\], action).
- **API:** `CRUD /v2/connectors/mail` (shared with item 47), `GET /v2/mail/verdicts`.
- **Config:** `mail.remediation: tag_only` by default.
- **UI:** Email security screen with verdict counts, recent phishing, top targeted users; each verdict shows the signals in plain words; employee-facing warning banner text.
- **Edge cases:** internal newsletters flagged (allowlist by sender and DKIM domain).
- **Security:** read scopes by default; message content processed in memory and not stored, only verdicts and hashes.
- **Tests and acceptance:** a phishing test corpus (public datasets plus synthetic lookalikes) reaches at least 90 percent detection with under 1 percent false positives on business mail samples.

#### 68. Data loss prevention across files, clipboard, uploads and print

- **Goal:** stop sensitive data leaving the device through any channel, by people or agents.
- **Behaviour:**
  1. Channels: file copy to removable media (item 66) and to cloud sync folders, browser uploads (through the browser extension of item 43), clipboard paste into unapproved apps and AI chat sites, printing, screen capture tools (detected, not blocked by default), email attachments sent from desktop clients, and agent egress (items 7 and 8).
  2. Content inspection in privileged DLP mode only (this is the one place file content is read, and the consent notice must say so): detectors from item 8 plus classification labels (items 16 and 48), exact data match of hashed sensitive values (for example customer ids), document fingerprints of key templates.
  3. Actions: allow, warn with justification, block, and log; justification text is stored.
  4. AI-specific rule: paste of confidential content into a public AI chat site is warned or blocked, with a link to the approved internal AI.
- **Data:** `dlp_events` (channel, rule\_id, action, file\_hash, classification, justification).
- **API:** `CRUD /v2/dlp-rules`, `GET /v2/dlp/events`.
- **Config:** `dlp.content_inspection: off` unless enabled with a notice version that covers it.
- **UI:** DLP rules screen; a DLP events view with channel and action; employee pop-up "This file is labelled Confidential. Uploading it to chat.openai.com is blocked. Use Acme AI instead." with Request exception.
- **Edge cases:** large files (inspect the first 20 MB and metadata; policy decides the rest); encrypted archives (cannot inspect, so policy decides: warn by default).
- **Security:** inspection happens locally; only rule hits and hashes leave the device.
- **Tests and acceptance:** each channel blocks a labelled test file on each OS where the channel exists; justification flow stores text.

#### 69. Remote lock, wipe and isolate

- **Goal:** respond to a lost, stolen or compromised device from the console.
- **Behaviour:**
  1. Lock: lock the screen and require the user's password (OS lock APIs); optional lock message.
  2. Wipe: prefer MDM wipe commands (Intune, Jamf, Kandji, item 49); without MDM, a selective wipe of CorteXtrace-managed data and company profiles (work profile, item 73) is supported; full disk wipe without MDM is not offered, to avoid unsafe partial wipes.
  3. Isolate: see item 70.
  4. Commands are signed, queued for offline devices (expire after 30 days), and acknowledged with results.
- **Data:** `commands` (shared with item 4) types lock, wipe\_selective, wipe\_full\_mdm, isolate, release.
- **API:** `POST /v2/devices/{id}/actions` (type, reason, second\_approver).
- **Config:** `actions.wipe_requires_two_person: true`.
- **UI:** device Actions tab with Lock, Isolate, Wipe (red, typed confirmation of the device name, reason, second approver); an action history.
- **Edge cases:** a device offline for the expiry period (command expires and the admin is told); a wipe issued by mistake (two-person rule and a 10-minute cancel window for wipes).
- **Security:** step-up authentication plus two-person approval for wipe; every action audited and notified to the device owner where safe.
- **Tests and acceptance:** lock works on each OS in lab VMs; selective wipe removes the work profile data only.

#### 70. Network isolation of a compromised device

- **Goal:** cut a device off from everything except the CorteXtrace server, in seconds, while investigation continues.
- **Behaviour:**
  1. Isolation applies firewall rules through the sensor (Windows WFP filters, macOS Network Extension, Linux nftables or BPF) that allow only the fleet server, DNS to its address, and optionally the IdP and approved remediation hosts.
  2. Survives reboot (persisted rules) and process restart.
  3. Release by the console; automatic release never happens without a human decision.
  4. The employee sees a full-screen notice that the device is isolated, why in plain words, and who to contact.
- **Data:** device field `isolation_state`.
- **API:** `POST /v2/devices/{id}/actions` (isolate, release).
- **Config:** `isolation.allow_hosts[]`.
- **UI:** isolated devices show a red badge everywhere; device page has a Release button with reason.
- **Edge cases:** the server unreachable while isolated (the device keeps isolation and retries; a local break-glass code from the admin can release it offline).
- **Security:** isolation commands signed; the break-glass code is single-use and device-specific.
- **Tests and acceptance:** an isolated lab VM cannot reach any host except the server; it is released only by command or the break-glass code.

#### 71. Ransomware detection and rollback

- **Goal:** stop encryption attacks early and restore the affected files.
- **Behaviour:**
  1. Detection: canary files (item 38) in user folders, rapid rename and write patterns with entropy increase across many files, known ransom note names, shadow copy deletion attempts (`vssadmin delete shadows`, `wmic shadowcopy delete`), and backup service tampering.
  2. Response: kill the process tree, suspend writes by that process (minifilter or ES auth deny), isolate the device if policy says so, and raise CRITICAL.
  3. Rollback: the sensor keeps a short-lived protected cache of original versions for files modified at a high rate (copy-on-write where supported, capped by size and time, default 5 GB and 24 hours) and restores them; Windows also uses Volume Shadow Copies when available.
- **Data:** `ransomware_events`, `file_cache_entries`.
- **API:** `POST /v2/devices/{id}/restore` (scope: incident, time range).
- **Config:** `ransomware.cache_gb: 5`; `ransomware.auto_isolate: true`.
- **UI:** a ransomware incident page with affected file count, process chain and a Restore files button with progress.
- **Edge cases:** legitimate bulk encryption or compression tools (signed-tool allowlist and per-folder exceptions).
- **Security:** the cache folder is protected from all processes except the sensor.
- **Tests and acceptance:** a safe synthetic ransomware simulator (encrypts only test folders) is stopped within 10 files and all files are restored.

#### 72. Vulnerability scanning of installed software

- **Goal:** find software on devices with known vulnerabilities, including AI tools and their dependencies.
- **Behaviour:**
  1. Match installed software and versions (items 50, 63) against vulnerability data: NVD CVE feed with CPE matching, OSV for packages, vendor advisories, and the CISA Known Exploited Vulnerabilities catalogue for prioritisation.
  2. Also scan agent extensions, MCP server packages and local model runtimes.
  3. Prioritise by exploited in the wild, severity (CVSS), exposure (internet-facing service, privileged), and EPSS score.
  4. Output remediation: the fixed version and the update method.
- **Data:** `vulnerabilities` (device\_id, software, version, cve\_id, cvss, epss, kev, status).
- **API:** `GET /v2/vulnerabilities?kev=true`.
- **Config:** feed sync daily; offline bundles in air-gapped mode.
- **UI:** Vulnerabilities screen grouped by CVE or by device, with priority badges (Exploited, Critical); device Software tab shows vulnerable items.
- **Edge cases:** imprecise version strings (marked as possible match with lower confidence).
- **Security:** read-only scanning.
- **Tests and acceptance:** fixture inventory with known vulnerable versions produces the expected CVEs.

#### 73. Browser extension inventory and control

- **Goal:** see and control browser extensions, a common path for data theft and AI-powered spying.
- **Behaviour:**
  1. Inventory extensions in Chrome, Edge, Brave, Firefox and Safari profiles: id, name, version, permissions, install source, users and devices.
  2. Risk score from permissions (all-sites access, cookies, clipboard, webRequest), publisher, store presence, recent ownership change, threat intel, and AI capabilities (extensions that send page content to AI services).
  3. Control: push blocklists and allowlists through browser enterprise policies (Chrome and Edge `ExtensionInstallBlocklist` and `ExtensionSettings`, Firefox policies.json) via MDM or the sensor where permitted.
- **Data:** `browser_extensions` (browser, ext\_id, version, permissions\[\], risk\_score, status).
- **API:** `GET /v2/browser-extensions`, `POST /v2/browser-extensions/{id}/status`.
- **Config:** `browser.extension_mode: audit`.
- **UI:** Browser extensions screen with risk, users and permissions; Block and Allow actions.
- **Edge cases:** unmanaged personal browser profiles on work-profile devices (not inventoried, in line with the work-profile rules in item 74).
- **Security:** reading profiles is metadata only, never history or cookies.
- **Tests and acceptance:** fixture profiles produce the expected inventory; a blocked extension is removed via policy in lab VMs.

#### 74. Work-profile mode for personal laptops signed into company accounts

- **Goal:** protect company data on employees' own laptops without monitoring their personal life.
- **Behaviour:**
  1. Scope limited to company context: company-designated folders (for example `~/Work` and the company cloud sync folder), company repos (by remote), the company browser profile, the agent sessions signed in with the company account (item 51), and apps the company lists.
  2. Not collected in this mode: personal folders, personal browser profiles, processes unrelated to work scope, inventory outside work apps, location.
  3. The privileged sensor is not installed in work-profile mode; user-level collection only, plus the browser extension in the company profile.
  4. Selective wipe (item 69) removes only company data.
  5. A clear, permanent indicator in the tray shows Work profile mode and what is monitored.
- **Data:** device `mode: work_profile`; scope definition in the bundle.
- **API:** scope settings within fleet policy.
- **Config:** `work_profile.folders[]`, `work_profile.repos[]`, `work_profile.browser_profile`.
- **UI:** the employee sees a What we can see page listing in-scope and out-of-scope areas in plain words; admins see these devices labelled BYOD with limited data.
- **Edge cases:** an agent session started outside work folders but touching company repos (in scope by repo remote).
- **Security:** scope filters run on the device before anything is recorded, not on the server after.
- **Tests and acceptance:** events from out-of-scope folders never leave the device (verified by an outbound capture test); consent flow required before enabling.

#### 75. Enterprise privileged mode using kernel and OS security extensions, enabled by the admin

- **Goal:** a deliberate, visible switch that turns on the sensor's deep capabilities for company-owned devices.
- **Behaviour:**
  1. Privileged mode is off by default. An admin enables it per device group, choosing which capabilities (EDR, device control, DLP content inspection, isolation, ransomware protection).
  2. Enabling it triggers: sensor installation through MDM (or the installer when the user is an admin), required OS approvals (system and network extensions on macOS, driver install on Windows, root service on Linux), and a new consent notice version for affected employees (item 76) before activation.
  3. The core app keeps its v1 promise in personal mode: no elevated privileges. The privileged sensor is a separate, signed package with its own SBOM.
  4. Disabling privileged mode removes the sensor and its rules cleanly and is audited; an employee cannot disable it on company-owned devices but can see that it is on.
- **Data:** `privileged_mode` settings per group; device fields `sensor_version`, `sensor_capabilities[]`.
- **API:** `PUT /v2/groups/{id}/privileged-mode` (capabilities, notice\_version).
- **Config:** per group, never per user.
- **UI:** a Privileged mode settings page with a capability checklist, impact explanation, device count, and the notice that will be shown; the device page shows sensor status and active capabilities; the tray shows a shield icon with "Advanced protection on".
- **Edge cases:** devices that fail approval steps (Degraded state with the missing approval named); conflicts with other EDR kernel drivers (compat mode, item 62).
- **Security:** enabling requires `owner` or `admin` with step-up authentication; the change is signed into the bundle and audited.
- **Tests and acceptance:** enable and disable cycles on each OS in lab VMs leave no residue; the consent notice is shown before any privileged data is collected.

### N. Consent and governance (items 76 to 81)

This group makes monitoring transparent and accountable to employees, and makes any switching off of protection visible to the people responsible. It is designed around India's Digital Personal Data Protection Act 2023 and its Rules, and also maps to GDPR-style notice and consent. The legal basis differs by case: on company-owned devices, baseline security monitoring may rest on the employer's legitimate use for employment purposes, while optional or personal-device monitoring needs consent. The product supports both, and a lawyer must confirm which applies before release.

Consent tiers used throughout this group:

| Tier | Examples | Basis | If withdrawn or refused |
| --- | --- | --- | --- |
| Baseline security (company-owned devices) | Agent monitoring, gate, egress control, EDR telemetry | Notice plus employer legitimate use, or consent where the lawyer advises | Device moves to restricted mode; escalation (item 79) |
| Optional enhanced | Content capture for replay, DLP content inspection | Explicit consent | That capability turns off; escalation as information only |
| Personal device (work profile) | Work-scope monitoring only | Explicit consent | Work profile disabled and company access removed by conditional access; escalation |

#### 76. First-run consent and notice screen on every device

- **Goal:** before anything is collected, every user sees a clear notice of what is collected, why, for how long, who sees it, and how to withdraw or complain.
- **Behaviour:**
  1. Shown at first launch, after each notice version change, on each new device and for each new OS user. Monitoring of that user does not begin until the notice is acknowledged (baseline tier) or consent is given (optional and personal tiers).
  2. Notice content is generated from the actual active configuration so it is always accurate: each data category (processes, commands, file names, network destinations, file content if DLP inspection or replay is on, device inventory), purpose per category, retention per category, who can view (roles), where stored (country or region), the organisation's contact and grievance officer, how to withdraw, and the right to complain to the Data Protection Board of India.
  3. Itemised choices: baseline acknowledgement plus one checkbox per optional tier capability, none pre-ticked; a clear affirmative action button ("I agree"), and an equally visible "Not now" or "Decline".
  4. Languages: English plus the user's OS language where a translation exists; the admin can supply translations in any of the languages listed in the Eighth Schedule of the Constitution; Hindi and Kannada ship first.
  5. Accessible (screen reader, keyboard) and readable: plain language, layered (a short summary with Read the full notice).
  6. The same notice is available at any time from the tray menu and Settings, Privacy.
- **Data:** `notice_versions` (version, tenant\_id, generated\_from\_config\_sha, text\_per\_language, published\_at).
- **API:** `GET /api/v2/consent/notice` (current version for this user and device), `POST /api/v2/consent` (choices).
- **Config:** `consent.grievance_contact`, `consent.languages[]`, `consent.require_for_personal_mode: true`.
- **UI:** a full-window first-run screen (cannot be hidden behind other windows on managed devices, but never blocks the OS itself); admins get a preview of the notice per language and a diff between versions.
- **Edge cases:** headless nodes and CI (no human user; the notice is accepted by the admin for service accounts, recorded as such); shared kiosk devices (notice shown at each new OS sign-in).
- **Security:** notice text is signed in the policy bundle so it cannot be altered locally.
- **Tests and acceptance:** no event other than the consent event leaves the device before acknowledgement (outbound capture test); notice content changes when a capability is enabled; legal review recorded before GA.

#### 77. Consent record stored per user and device

- **Goal:** provable records of what each person was told and agreed to, and when.
- **Behaviour:**
  1. Each consent or acknowledgement stores: user id, device id, notice version and hash, language shown, choices per item, method (click, MDM-recorded, admin on behalf for service accounts), timestamp, app version, and a signature by the device key.
  2. Records are append-only and written to the audit chain (item 28).
  3. Users can view and download their own consent history from Settings, Privacy.
- **Data:** `consents` (consent\_id, user\_id, device\_id, notice\_version, notice\_sha, language, choices\_json, status: given | withdrawn | expired, method, given\_at, withdrawn\_at, device\_signature).
- **API:** `GET /v2/consents?user=&device=`, `GET /api/v2/consent/history` (self).
- **Config:** `consent.record_retention`: kept for as long as the law requires after the relationship ends (lawyer to confirm; default 7 years).
- **UI:** admin Consent screen with coverage (percent of users with current consent per group), filters by status and version, and export; user-facing history page.
- **Edge cases:** a user on several devices (one record per device, plus a user-level view); a notice update (old consents marked superseded, new prompt shown).
- **Security:** records are tamper-evident through the audit chain; admins cannot edit or delete records.
- **Tests and acceptance:** every consent event creates exactly one record linked into the chain; export includes signatures that verify.

#### 78. Consent withdrawal option in settings

- **Goal:** withdrawing is as easy as giving consent, and the system responds correctly at once.
- **Behaviour:**
  1. Settings, Privacy lists each capability with its status and a Withdraw button; withdrawal takes no more steps than giving consent (one confirmation).
  2. On withdrawal of an optional capability: it turns off on that device within 60 seconds; data collected under it is deleted or anonymised per the retention policy, unless a legal hold applies (the user is told which).
  3. On withdrawal of baseline monitoring on a company-owned device: the device enters restricted mode (agents can still run only in observe-only, and company access can be limited through conditional access in the IdP or MDM compliance status), and escalation happens (item 79). The user is told plainly what this means before confirming.
  4. On a personal device: the work profile is turned off, company data in it is removed by selective wipe after a grace period (default 72 hours, cancellable by re-consenting).
  5. The user can re-consent at any time.
- **Data:** `consents.status = withdrawn`, `withdrawn_at`; events `consent_withdrawn`.
- **API:** `POST /api/v2/consent/withdraw` (items\[\], optional comment).
- **Config:** `consent.byod_wipe_grace_h: 72`.
- **UI:** the confirmation dialog explains the effect in plain words ("Turning this off will move your laptop to restricted mode. Your manager and IT security will be told that protection was turned off, not why."); a status banner afterwards with Re-enable.
- **Edge cases:** withdrawal while offline (applies locally immediately, syncs on reconnect, escalation sent then); repeated toggling (rate limit to one change per 10 minutes, each still recorded).
- **Security:** withdrawal cannot be triggered by an agent or a script: it is available only through the UI with OS-level user presence (a real click in the app window or the OS credential prompt for managed devices).
- **Tests and acceptance:** withdrawal stops the capability within 60 seconds; deletion job removes the right data; an API call from a process other than the UI cannot withdraw.

#### 79. Automatic escalation when consent is withdrawn or protection is turned off

- **Goal:** when someone turns off a security layer, the people responsible know quickly, through a fair and logged process.
- **Behaviour:**
  1. Triggers: consent withdrawn (baseline tier or personal device tier), optional consent withdrawn (information-only notice), protection disabled by any route (item 31 tamper events, the sensor stopped, hooks removed, proxy bypassed, uninstall attempt), device silent beyond the heartbeat window while the user is active elsewhere.
  2. Routing: the user's reporting manager (from the IdP manager field, item 25) and the tenant's IT security group; for repeated or tamper triggers also the security on-call through PagerDuty (item 26). Each tenant can choose to exclude managers and notify IT only.
  3. Message content (fair process): who, which device, what was turned off, when, the current device state (restricted, isolated or normal), and the next step for IT; never the employee's comment unless they chose to share it, and no wording that implies wrongdoing.
  4. Workflow: an escalation record is created with status open, acknowledged, resolved (re-consented, exception granted, device retired, or other); IT must acknowledge within a set time (default 24 hours) or it escalates to the IT manager.
  5. Exceptions: IT can grant a documented exception (reason, expiry), which is logged.
  6. The employee is told that escalation happened, in the confirmation dialog and in their notification centre.
- **Data:** `escalations` (escalation\_id, trigger, user\_id, device\_id, notified\[\], status, acknowledged\_by, resolution, created\_at, resolved\_at).
- **API:** `GET /v2/escalations?status=`, `POST /v2/escalations/{id}/acknowledge|resolve`.
- **Config:** `escalation.notify_manager: true`; `escalation.ack_sla_h: 24`; channels per tenant.
- **UI:** an Escalations queue for IT with status, age and SLA; a manager-facing email or chat message with a View details link (managers see only their reports); the employee sees status in Settings, Privacy.
- **Edge cases:** no manager in the IdP (route to IT only and flag the missing data); the manager is the person who withdrew (route to the next level up); mass events such as an OS update breaking the sensor on many devices (grouped into one incident, managers not notified for system-caused failures).
- **Security:** escalation messages contain no sensitive event content; the escalation and every acknowledgement are audited; no one can suppress an escalation without an audit entry.
- **Tests and acceptance:** each trigger creates one escalation with correct routing; the system-caused mass failure case notifies IT only; SLA escalation fires on time.

#### 80. Logging of every consent change, policy change and disabled protection

- **Goal:** a complete, trustworthy history of every change that affects people's privacy or the organisation's protection.
- **Behaviour:**
  1. Logged to the audit chain (item 28) with before and after: consent given, withdrawn, superseded; notice versions published; policy created, edited, promoted, disabled, rolled back; exceptions granted and expired; privileged mode changes; role changes; protection disabled and restored; escalations and their resolution; data deletion jobs run under withdrawal or retention.
  2. Each entry links to the related escalation, incident or approval.
  3. Views: per person (everything that affected them), per device, per policy.
- **Data:** `audit_log` entries with `category` in (consent, policy, protection, privilege, identity, data\_lifecycle).
- **API:** `GET /v2/audit?category=&subject=`.
- **Config:** none (always on, cannot be disabled).
- **UI:** filtered audit views reachable from the consent, policy and device pages; a person's Privacy history page for the user and for auditors.
- **Edge cases:** bulk changes (one entry per affected subject, plus a parent entry for the bulk action).
- **Security:** as item 28; the audit category cannot be turned off by any role.
- **Tests and acceptance:** a scripted sequence of 30 governance actions produces 30 entries with correct links; chain verification passes.

#### 81. Encrypted log backup with off-device replication and retention rules

- **Goal:** logs survive device loss, server failure and attackers trying to erase their tracks.
- **Behaviour:**
  1. Endpoint: local audit and event logs are encrypted at rest (AES-256-GCM with a key in the OS keystore) and shipped to the server; local copies kept until the server acknowledges, then pruned to a local retention window (default 7 days).
  2. Server: Postgres continuous backup (WAL archiving, point-in-time recovery), ClickHouse backups to object storage, audit anchors and evidence packs to WORM object storage with object lock, replication to a second region or site, all encrypted with tenant keys.
  3. Retention rules per data type (events, detections, content blobs, audit, consent records, backups) with legal hold that pauses deletion for named subjects or incidents.
  4. Restore drills: a scheduled job restores the latest backup into an isolated environment monthly and verifies the audit chain.
  5. Business data backup and restore of user files stays out of scope (v3), as agreed; this item covers CorteXtrace's own logs and records only.
- **Data:** `backup_runs` (type, started\_at, finished\_at, size, location, status, verified), `legal_holds` (scope, reason, created\_by, released\_at).
- **API:** `GET /v2/backups`, `POST /v2/backups/verify`, `CRUD /v2/legal-holds`.
- **Config:** `backup.schedule`, `backup.replica_location`, `retention.*`, `backup.restore_drill: monthly`.
- **UI:** Settings, Backups and retention: last backup per type, last verified restore, replica health, retention table, legal holds list; alerts when a backup or drill fails.
- **Edge cases:** a device lost before shipping logs (the server knows the last acknowledged sequence and flags the gap); storage quota reached (alert first, never silent deletion of audit data).
- **Security:** backup credentials separate from production credentials; backups cannot be deleted by the same role that manages production (separation of duties); WORM retention cannot be shortened after writing.
- **Tests and acceptance:** a restore drill in CI from backup to a working server with a verified audit chain; deleting a backup with the production role is refused.

### Build order and milestones

v2.0 ships as one release, but Claude Code builds it in nine milestones, each merged behind feature flags and fully tested before the next starts. Consent and governance land before any managed-device collection.

| Milestone | Items | Depends on | Exit criteria |
| --- | --- | --- | --- |
| M1 Foundations | Schema v2, config conventions, 34, 28, 80 | v0.1.0 | Event schema v2 with migration; ingest and control API split; audit chain verifies; all v1 tests still pass |
| M2 Enforcement core | 1, 2, 3, 4, 15, 8, 5, 6, 7 | M1 | Gate blocks the red-team basics; approvals work on desktop; broker issues and revokes tokens; egress proxy enforces allowlists and redaction |
| M3 Agent supply chain and injection | 9, 10, 11, 12, 13, 14, 16, 40, 42, 45 | M2 | MCP shim with pinning live; package checks hold typosquats; injection corpus recall at least 90 percent |
| M4 Fleet server and governance | 17, 18, 19, 20, 21, 76, 77, 78, 79, 81, 31, 32 | M1, M2 | 10,000 simulated devices enrolled; signed bundles roll out in 60 seconds; consent gates collection; escalation routing works; signed builds with SBOM |
| M5 Integrations | 23, 24, 25, 26, 27, 47, 48, 49, 50, 51, 22 | M4 | OCSF export validated; Slack approvals; IdP correlation; MDM packages install silently; CI and Kubernetes coverage |
| M6 Experience | 52 to 61 | M2 to M5 | Every screen in the global UI rules and items 52 to 61 built in desktop and console; axe-core clean; usability test passed |
| M7 Advanced detection | 37, 38, 39, 41, 43, 44, 46, 30 | M3, M4 | Anomaly recall at least 80 percent; canaries fire; sandbox profiles on 3 OSes; rollback restores byte-identical; air-gapped test run passes |
| M8 Privileged sensor | 75, 62 to 74 | M4, M7 | Atomic Red Team coverage for 50 techniques; 7-day soak with no OS crash; isolation and device control verified in lab VMs |
| M9 Hardening and release | 33, 35, 36, 29 | All | 50 red-team scenarios pass; fuzzing clean; SDK examples green; compliance packs generate; release checklist complete |

### Release checklist

- [ ] All 81 items meet their tests and acceptance criteria and the definition of done.
- [ ] Red-team suite: at least 50 scenarios, all passing; public scorecard published.
- [ ] Performance budgets met on reference hardware for endpoint, gate and server.
- [ ] Threat model, privacy, architecture, event schema and detection docs updated for v2.
- [ ] Consent and notice wording, the legal basis per consent tier, and escalation wording reviewed by a lawyer (open question carried from the scope section).
- [ ] Windows driver attestation-signed; macOS system and network extensions notarised; MDM profiles tested on Intune, Jamf and Kandji.
- [ ] SBOM, SLSA provenance and signatures attached to every artefact.
- [ ] Upgrade path from v0.1.0 tested: personal users keep v1 behaviour (no elevated privileges) unless they enrol.
- [ ] Security policy and disclosure contact current in SECURITY.md.

### Prompt to paste into Claude Code

```text
You are building Cortextrace v2.0 in this repository (TypeScript, Node 24, Electron 44, React 19, zod, SQLite).
The source of truth is the "Version 2.0 detailed build specification" in the CorteXtrace Enterprise Roadmap
(saved in this repo as docs/V2_SPEC.md). Follow it exactly; where it is silent, follow the core design principles.

Rules:
1. Work milestone by milestone (M1 to M9) in the order of the "Build order and milestones" table.
2. For each item, implement every part of its template: behaviour, data, API, config, UI, edge cases,
   security, tests. Do not skip UI or tests.
3. Keep the v1 core unprivileged. Put kernel and OS-level code only in the separate sensor/ package,
   active only when privileged mode (item 75) is enabled and the notice (item 76) is acknowledged.
4. Secure defaults: fail closed for risky actions, no secret values in logs, every security-relevant
   change written to the audit log.
5. After each item: run npm run typecheck, npm test and npm run e2e; fix failures before moving on.
6. At the end of each milestone, write a short summary in CHANGELOG.md and list any open questions
   in docs/V2_OPEN_QUESTIONS.md instead of guessing.
Start with M1. First, read docs/ARCHITECTURE.md, docs/EVENT_SCHEMA.md and src/core/schema.ts,
then propose the file-level plan for M1 before writing code.
```
