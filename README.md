<p align="center"><img src="build/logo.svg" width="96" alt="CortexTrace logo"></p>

<h1 align="center">CortexTrace 2</h1>

<p align="center"><b>See what your AI agents do. Stop the risky action before it runs. Prove it afterwards.</b></p>

<p align="center">
<a href="https://github.com/manjunatha552355-rgb/cortextrace/releases/tag/v2.0.0-beta.3"><b>Download 2.0.0-beta.3</b></a> ·
<a href="docs/user-guide/README.md">User guide</a> ·
<a href="product-release/CortexTrace-Product-Guide.md">Product guide</a> ·
<a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center"><a href="docs/media/cortextrace-v2-30s.mp4"><img src="docs/media/cortextrace-v2-30s.jpg" width="720" alt="Watch the 30-second CortexTrace 2 video"></a><br><sub>Watch the 30-second video</sub></p>

![The CortexTrace home screen: posture score, top actions, open incidents and activity](docs/user-guide/images/home.png)

CortexTrace is an open-source control plane for AI agents such as Claude Code, Cursor, Codex and Gemini CLI. It runs on Windows, macOS and Linux, needs no account, and sends nothing anywhere unless you set up an export. Use it on one computer, or connect every laptop, build server and Kubernetes node to a fleet server you host yourself.

> **Version 2 is in public beta.** Use it on your own devices and report problems in [Issues](https://github.com/manjunatha552355-rgb/cortextrace/issues). Do not rely on it as your only security control yet.

## New in version 2

Version 1 watched agents on one computer. Version 2 can also stop them, and works for a whole organisation.

| | Version 1 (0.1.0) | Version 2 |
|---|---|---|
| **See** | Sessions, commands, files, MCP calls, network | The same, plus incidents with attack chain and replay, cost, shadow AI and a posture score |
| **Control** | Asks through the agent's own prompt | Holds, denies or asks **before the action runs**; stops a session; undoes file changes; runs agents in a sandbox |
| **Secrets** | Detects access to keys | Gives agents short-lived keys from HashiCorp Vault, AWS, Azure, Google Cloud, 1Password or the OS keychain |
| **Network and tools** | Detects | Allowlists per agent, approval for MCP servers, checks on packages before install |
| **Organisation** | One computer | Fleet server on Postgres, web console, single sign-on (Keycloak, Okta, Entra ID), roles, signed policy rollout |
| **Where agents run** | Desktop | Desktop, servers, CI jobs and Kubernetes |
| **Prove** | Local history | Hash-chained audit log and evidence packs for ISO 27001, SOC 2, the EU AI Act, NIST AI RMF and India's DPDP Act |
| **Connects to** | Webhook | Splunk, Sentinel, Elastic, Slack, Teams, PagerDuty, Jira, ServiceNow, Intune, Jamf and more |

Every feature with its status and its limits: [feature reference](docs/user-guide/13-feature-reference.md).

## Stop it before it runs

![A held action: the agent wants to force-push, and waits for Allow once, Deny, or Deny and kill session](docs/user-guide/images/gate-modal.png)

The gate starts in *Observe*, so nothing changes on day one. Switch it to *Ask on risky* or *Enforce* when you are ready. Blocking works for Claude Code, Codex, Cursor, agents built with the SDK, and MCP servers behind the proxy. Other agents are seen, not stopped.

## One console for the whole company

![Fleet console: posture score, devices and open incidents of a fictional company](docs/user-guide/images/fleet-home.png)

![How it fits together: laptops, Kubernetes and CI jobs connect to your fleet server; each device reaches your vault, SIEM and chat directly](docs/user-guide/images/architecture.svg)

Devices decide on their own and keep working when the server is offline. The server signs policy, collects events, groups them into incidents and passes approvals on. Screens here show synthetic data of a fictional company.

## How it works

![CortexTrace 2 in five steps: see, detect, stop, protect, prove, with an optional fleet server below](docs/user-guide/images/v2-overview.svg)

### 1. Every risky action passes the gate first

```mermaid
flowchart LR
  A["Agent wants to act<br/>command, file, MCP call,<br/>network, secret, git push"] --> B{"Checks"}
  B --- C["Rules and policies<br/>MCP and package checks<br/>Hidden instructions<br/>Data labels"]
  B -->|safe| OK(["Allow"])
  B -->|risky| M{"Gate mode"}
  B -->|"session was stopped"| NO(["Deny"])
  M -->|Observe| OK2(["Allow, and record<br/>what would have happened"])
  M -->|"Ask on risky"| H["Hold and ask a person"]
  M -->|"Enforce, critical"| NO
  M -->|"Enforce, other risk"| H
  H -->|Allow| OK
  H -->|"Deny, or no answer"| NO
  OK --> L[("Audit log")]
  OK2 --> L
  NO --> L
```

You approve in the app, in the fleet console or in Slack. Details: [Gate](docs/GATE.md).

### 2. Agents never keep your keys

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant C as CortexTrace broker
  participant P as Person
  participant V as Your vault
  A->>C: I need the GitHub token, for 10 minutes
  C->>C: Is it really this agent, and may it ask?
  C->>P: Approve? (when the gate asks)
  P-->>C: Yes
  C->>V: Read or create the key
  V-->>C: Key
  C-->>A: Key, for this run only
  Note over A,C: The key is removed from outgoing AI traffic when redaction is on
  C->>V: Time is up or session stopped: revoke
```

Vaults: HashiCorp Vault, AWS, Azure, Google Cloud, 1Password and the OS keychain. A fixed secret cannot be revoked at the vault; CortexTrace then stops handing it out. Details: [Secrets broker](docs/BROKER.md).

### 3. A tool cannot change behind your back

```mermaid
flowchart LR
  S["New MCP server"] --> R["Risk score:<br/>shell, files, network,<br/>publisher, version"] --> D{"You decide"}
  D -->|Approve| P["Tools and descriptions<br/>are pinned by hash"]
  D -->|Block| X(["Blocked"])
  P --> U{"Server changed?"}
  U -->|"No"| W(["Works"])
  U -->|"A word or a permission changed"| Q["Held: old and new<br/>shown side by side"] --> D
  K["Package install"] --> KC{"Typo name, too new,<br/>known malicious or vulnerable?"}
  KC -->|No| W
  KC -->|Yes| KB(["Warn, hold or block"])
```

Details: [Supply chain](docs/SUPPLY_CHAIN.md).

### 4. Sensitive data does not leave quietly

```mermaid
flowchart TD
  W["Web page, issue, e-mail,<br/>tool result"] -->|"tagged as untrusted"| I{"Hidden instructions<br/>found?"}
  I -->|Yes| T["Session is marked:<br/>risky actions need approval"]
  F["Agent reads a file"] --> L["Label: public, internal,<br/>confidential, restricted"]
  T --> E{"Agent sends data out"}
  L --> E
  E -->|"destination on the agent's list"| OK(["Allowed"])
  E -->|"new destination"| B["Ask or block"]
  E -->|"after confidential or restricted data"| C["High or critical alert,<br/>risk score x 1.5 or x 2"]
```

Destinations are learned first and enforced when you switch *Egress control* to enforce. Details: [Egress](docs/EGRESS.md) · [Detection and risk](docs/DETECTION.md).

### 5. One policy for the whole company

```mermaid
flowchart LR
  A["Admin writes a policy"] --> S["Server signs it"] --> C["5 % of devices"]
  C --> Q{"Three times more<br/>blocks than usual?"}
  Q -->|Yes| R["Old version returns"]
  Q -->|No| ALL["All devices"]
  ALL --> D["Device checks the signature<br/>and locks the setting"]
  D -->|"events, approvals, audit"| S2["Fleet server"]
  S2 --> X["Console, SIEM, chat, tickets"]
```

Details: [Fleet server](docs/FLEET_SERVER.md).

### 6. On company devices, people know and someone is told

```mermaid
flowchart LR
  N["First start:<br/>notice of what is recorded"] --> Y{"Consent?"}
  Y -->|Yes| M["Monitoring starts,<br/>signed consent record"]
  Y -->|"Not yet, or withdrawn"| Z["Only the consent itself is recorded.<br/>Agents may read, not act"]
  M --> V{"Consent withdrawn,<br/>protection switched off,<br/>tampering?"}
  V -->|Yes| G["Goes to the manager,<br/>or to security when the<br/>manager is involved"]
  G --> T["No answer in time:<br/>next level"]
  G --> A[("Audit log and<br/>evidence packs")]
```

Details: [Governance](docs/GOVERNANCE.md) · [Compliance](docs/COMPLIANCE.md).

## Where each feature lives

Every row is in this repository and runs in the test suite. The last row is a preview.

| Area | What it does | Code | Guide |
|---|---|---|---|
| **Active enforcement** | Allow, ask or deny before execution; approval queue; kill switch | [`src/gate`](src/gate) | [Gate](docs/GATE.md) |
| **Secrets** | Short-lived keys, vault connectors, redaction of outgoing AI traffic | [`src/broker`](src/broker), [`outbound.ts`](src/egress/outbound.ts) | [Broker](docs/BROKER.md), [Redaction](docs/REDACTION.md) |
| **MCP supply chain** | Pinned tool descriptions, permission comparison on updates, package risk | [`mcp.ts`](src/supply/mcp.ts), [`shim.ts`](src/supply/shim.ts), [`packages.ts`](src/supply/packages.ts) | [Supply chain](docs/SUPPLY_CHAIN.md) |
| **Data and egress** | Untrusted-content tags, destinations per agent, data labels that raise the risk score | [`injection.ts`](src/supply/injection.ts), [`src/egress`](src/egress), [`classify.ts`](src/supply/classify.ts), [`risk.ts`](src/detection/risk.ts) | [Egress](docs/EGRESS.md), [Detection](docs/DETECTION.md) |
| **Enterprise** | Self-hosted server, mutual TLS, roles, tenants, OCSF and Sigma | [`server`](server), [`console`](console), [`ocsf.ts`](src/integrations/ocsf.ts), [`sigma.ts`](src/integrations/sigma.ts) | [Fleet server](docs/FLEET_SERVER.md), [Integrations](docs/INTEGRATIONS.md) |
| **Audit and compliance** | Hash-chained log, evidence packs, session replay | [`audit.ts`](src/storage/audit.ts), [`src/compliance`](src/compliance), [`src/replay`](src/replay) | [Compliance](docs/COMPLIANCE.md) |
| **Governance** | Notice, consent and withdrawal (DPDP), escalation to the manager | [`src/governance`](src/governance) | [Governance](docs/GOVERNANCE.md) |
| **Endpoint sensor (preview)** | EDR, DLP, USB control, isolation, ransomware rollback. The engine side is tested against a simulator. The native part is source code: drivers are not signed and not proven on real devices | [`src/sensor`](src/sensor), [`sensor`](sensor) | [Sensor](docs/SENSOR.md) |

All 81 planned features, one by one, with their tests and what is still unproven: [progress](docs/V2_PROGRESS.md).

## Install

### On one computer

| Platform | Download |
|---|---|
| Windows 10 and 11 | [Installer, x64](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-win-x64.exe) · [Installer, ARM64](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-win-arm64.exe) · [MSI for all users, x64](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-win-x64.msi) |
| macOS 12 or newer | [Apple silicon](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-mac-arm64.dmg) · [Intel](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-mac-x64.dmg) · [Universal PKG](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-mac-universal.pkg) |
| Linux, x64 | [AppImage](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-linux-x86_64.AppImage) · [DEB](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-linux-amd64.deb) · [RPM](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-linux-x86_64.rpm) |
| Linux, ARM64 | [AppImage](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-linux-arm64.AppImage) · [DEB](https://github.com/manjunatha552355-rgb/cortextrace/releases/download/v2.0.0-beta.3/Cortextrace-2.0.0-beta.3-linux-arm64.deb) |

The installers are not code-signed, so Windows and macOS warn you the first time. The [release page](https://github.com/manjunatha552355-rgb/cortextrace/releases/tag/v2.0.0-beta.3) explains what to click and how to check a file. Then follow [Get started](docs/user-guide/01-get-started.md): the first-run guide shows what is monitored and connects your agents.

### For an organisation

You need Docker with Compose v2, or a Kubernetes cluster. No image is published, so you build your own from the source:

```bash
git clone --branch v2.0.0-beta.3 https://github.com/manjunatha552355-rgb/cortextrace.git
cd cortextrace
cp -r deploy/secrets.example deploy/secrets        # then create the keys, see the guide
cp deploy/config.example.yaml deploy/config.yaml   # your address and owner email
docker compose -f deploy/docker-compose.yml up -d
```

Step by step, with Keycloak and the first device: [Set up the fleet server](docs/user-guide/09-fleet-server.md). Helm chart, node engines, admission webhook and CI jobs: [Kubernetes, CI and the command line](docs/user-guide/11-kubernetes-ci.md).

> Do not install anything named `cortextrace` from npm, PyPI or a public image registry. This project does not publish there.

## What it covers

| | |
|---|---|
| **Discovers** | Claude Code, Claude Desktop/Cowork, Cursor, Codex, Gemini CLI, GitHub Copilot (VS Code + CLI), Antigravity, Windsurf, Cline, Roo Code, OpenCode, Aider, goose, Amp, Kiro, Ollama, LM Studio, llama.cpp, ChatGPT Desktop, MCP servers, Python and Node agent frameworks, unidentified processes calling LLM APIs, and your own agents |
| **Collects** | process tree, connection metadata, workspace file changes, native agent hooks, OpenTelemetry, local API, SDKs. It does not record the contents of your files by default |
| **Detects** | 39 tested rules mapped to MITRE ATT&CK, ATLAS and OWASP, prompt injection, credential theft followed by a transfer, unusual behaviour, decoy keys, your own policies and Sigma rules |
| **Explains** | what happened, why it is risky and what to do next, with the evidence |
| **Stores** | SQLite on the device, Postgres on the fleet server (ClickHouse optional), with retention, backups and legal holds |

CortexTrace is a defensive tool. It runs visibly, never bypasses OS security controls, and the app needs no elevated privileges.

**Protection for the whole computer is a preview.** Endpoint detection, device control and isolation need a separate privileged sensor. It is off by default, is source code only, **is not part of the installers**, and has not been signed or tested on real devices. What has and has not been checked: [progress](docs/V2_PROGRESS.md) and [manual checks](docs/V2_MANUAL_CHECKS.md).

## Build from source

Requires Node.js 24 or newer.

```bash
npm ci
npx electron scripts/icons.cjs   # once: render icons from build/logo.svg
npm run build                    # bundle the app into dist/
npm start                        # run the desktop app
```

| Command | What it does |
|---|---|
| `npm test` | unit, integration, API, fleet and rule tests |
| `npm run typecheck` | TypeScript, whole repository |
| `npm run e2e` | starts the desktop app, sends synthetic agent traffic, visits every page and fails on errors |
| `npm run e2e:console` | the same for the web console |
| `npm run engine -- --data-dir ./data` | the engine without a screen |
| `npm run synthetic -- --agents 20 --rate 3000` | safe synthetic agent traffic against a running instance |
| `npm run dist:win` / `dist:mac` / `dist:linux` | build installers into `release/` |

## What is in this repository

| Folder | Contents |
|---|---|
| [`src/`](src) | Desktop app and engine: collectors, detection, gate, secrets broker, egress, governance, fleet link |
| [`server/`](server), [`console/`](console) | Fleet server and its web console |
| [`deploy/`](deploy) | Docker Compose, Helm chart, Kubernetes files and CI templates |
| [`sdk/`](sdk), [`examples/`](examples) | Python and TypeScript SDKs, with examples |
| [`sensor/`](sensor), [`proto/`](proto) | Privileged endpoint sensor (preview) and the wire formats |
| [`extension/`](extension) | Browser extension |
| [`anchor-receiver/`](anchor-receiver) | Keeps remote anchors of the audit log |
| [`community-content/`](community-content) | Example of a signed rule pack |
| [`tests/`](tests) | Tests, red-team scenarios and screenshot baselines |
| [`docs/`](docs) | User guide and technical documentation |
| [`product-release/`](product-release) | Version 2 product guide; the 0.1.0 documents are archived below it |

## Costs

**Everything in the box is free.** Cortextrace is Apache-2.0, non-commercial open source. Building, testing, running, the fleet server, the console, the SDKs, the rule marketplace tooling, releases and CI cost nothing: no licence fee, no account, no telemetry, no paid service is required for anything shipped here.

Some things *can* be bought. None is needed. This table says what happens without each, and what the project uses instead.

| Optional paid item | Without it | Free alternative used |
|---|---|---|
| EV or OV code-signing certificate for Windows installers | Windows SmartScreen shows "unknown publisher" the first time; choose More info, Run anyway | Releases carry keyless Sigstore (cosign) signatures, GitHub artifact attestations (SLSA provenance) and `SHA256SUMS`; verify them before running |
| Microsoft Partner Center driver attestation signing | The optional Windows kernel driver (privileged sensor) only loads on a machine in **test-signing mode**; the app itself runs without it, with user-level monitoring | Test-signing mode in a lab; ETW and user-space collectors in normal use |
| Apple Developer ID and notarisation | The macOS app is **unsigned**: open it with right-click, Open (see [tools/mac-friend](tools/mac-friend/README-FOR-FRIEND.md)). Endpoint Security and system extensions are unavailable, so macOS uses user-level collectors (`ps`, `lsof`, file watching) and shows advanced protection as unavailable | Ad-hoc local signing for testing, plus the Sigstore and attestation evidence above |
| Paid identity provider or MDM tenants (Okta, Entra ID, Jamf, Intune, Kandji) | Those connectors stay unconfigured; local sign-in and the other features still work | **Keycloak** in a container for OIDC and SAML testing; the connector code is exercised against fixtures in CI |
| Paid SIEM, ticketing or chat tenants | Export and alert connectors stay off; the local alert log, JSONL/CSV export and webhooks still work | Generic webhook, syslog and OCSF files; free tiers where you want to try them |
| Paid CI minutes or build servers | None needed | **GitHub Actions** free runners (Linux, Windows and macOS are free for public repositories) |
| Paid supply-chain scanners | None needed | **CycloneDX SBOM** (`npm run sbom`), `npm audit`, the licence check, OSV and URLhaus lookups |
| Lawyer review of the privacy and consent texts | The templates in [docs/legal](docs/legal/README.md) are templates, not legal advice | The deployer adapts them to its own law and configuration (decision LEGAL-1) |

Trying CortexTrace on a Mac with no developer account: [tools/mac-friend](tools/mac-friend/README-FOR-FRIEND.md) is a one-double-click kit that tests everything and builds the unsigned app.

## Documentation

**Use it**
- [User guide](docs/user-guide/README.md), also as [PDF](docs/user-guide/CortexTrace-User-Guide.pdf): 13 chapters from the first install to Kubernetes
- [Product guide](product-release/CortexTrace-Product-Guide.md), also as [PDF](product-release/CortexTrace-Product-Guide.pdf): what it does, for whom, and how it was tested
- [Installation](docs/INSTALL.md) · [Privacy](docs/PRIVACY.md) · [Legal templates](docs/legal/README.md)

**Run it for an organisation**
- [Fleet server](docs/FLEET_SERVER.md) · [Web console](docs/CONSOLE.md) · [Integrations](docs/INTEGRATIONS.md) · [Compliance](docs/COMPLIANCE.md) · [Governance](docs/GOVERNANCE.md)

**Understand and extend it**
- [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Detection and risk](docs/DETECTION.md) · [Event schema](docs/EVENT_SCHEMA.md)
- [Gate](docs/GATE.md) · [Secrets broker](docs/BROKER.md) · [Egress](docs/EGRESS.md) · [Redaction](docs/REDACTION.md) · [Supply chain](docs/SUPPLY_CHAIN.md) · [Sensor](docs/SENSOR.md)
- [SDKs](docs/SDK.md) · [Adapters and API](docs/ADAPTERS.md) · [Rule marketplace](docs/MARKETPLACE.md)
- [Version 2 specification](docs/V2_SPEC.md) · [Progress](docs/V2_PROGRESS.md) · [Decisions](docs/V2_DECISIONS.md)
- [Releasing](docs/RELEASING.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Maintainer

Cortextrace is created and maintained by **Manjunatha M** at [AI and ML consultants](https://aiandmlconsultants.com/).

- Email: [Manjunatha@aiandmlconsultants.com](mailto:Manjunatha@aiandmlconsultants.com)
- Issues and feature requests: [GitHub Issues](https://github.com/manjunatha552355-rgb/cortextrace/issues)
- Security reports: see [SECURITY.md](SECURITY.md) (please do not open public issues)

## License

Apache-2.0 — Copyright 2026 Manjunatha M, AI and ML consultants. Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
