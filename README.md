<p align="center"><img src="build/logo.svg" width="96" alt="Cortextrace logo"></p>

# Cortextrace

**See what AI agents are doing on your computer, get told when it looks risky, and decide what they may do.**

> **v2 is in beta.** Use it on your own machine and report problems in Issues. Do not rely on it as your only security control yet.

Cortextrace is a local-first desktop app for Windows, macOS and Linux. It discovers AI coding agents and AI tools on your machine and traces every session: commands, file changes, tool and MCP calls, network destinations, approvals. A real-time detection engine explains *why* something is risky, and an optional gate can hold or block risky actions before they run. Nothing leaves your machine unless you configure an export.

| | |
|---|---|
| **Discovers** | Claude Code, Claude Desktop/Cowork, Cursor, Codex, Gemini CLI, GitHub Copilot (VS Code + CLI), Antigravity, Windsurf, Cline, Roo Code, OpenCode, Aider, goose, Amp, Kiro, Ollama, LM Studio, llama.cpp, ChatGPT Desktop, MCP server processes, Python/Node agent frameworks, unidentified processes calling LLM APIs, and your own custom agents |
| **Collects via** | process tree snapshots · network connection metadata · workspace file watching · native agent hooks (Claude Code, Cursor, Codex) · OpenTelemetry OTLP/HTTP · a local REST API |
| **Detects** | 39 tested rules (destructive commands, download-and-execute, reverse shells, credential access, persistence, security-control tampering, exfiltration, prompt injection, tool poisoning, …), your policies, behavioural heuristics (mass changes, secret-access-then-egress, denied-then-executed) and learned activity baselines |
| **Explains** | per-session and per-agent risk scores (0–100) broken down by 10 dimensions, each factor linked to its evidence |
| **Controls** (you choose: observe, ask or enforce) | approval before risky actions · policy-as-code with dry run · kill a session · network destinations per agent · short-lived secrets instead of stored keys · MCP server and package checks · undo of an agent's file changes |
| **Governs** | consent notice and withdrawal · tamper-evident audit log · encrypted backups and legal holds · compliance evidence packs |
| **Scales** (optional) | self-hosted fleet server with web console, SSO, roles and signed policy rollout · SIEM (OCSF), ticketing, chat, identity and MDM connectors |
| **Stores** | SQLite (WAL, indexed) with retention, integrity checks and JSONL/CSV export |

> Cortextrace is a defensive tool. It runs visibly (window and tray), never bypasses OS security controls and does not record the contents of your files by default. The app needs no elevated privileges.
>
> Device-level protection (EDR, device control, isolation) is a separate privileged sensor. It is off by default, needs an administrator and the user's consent, and **is not part of the beta installers**: its source builds in CI, but it has not been signed or tested on real devices. What has and has not been checked is listed in [docs/V2_PROGRESS.md](docs/V2_PROGRESS.md).

## Install

Download the installer for your platform from Releases:

| Platform | Package |
|---|---|
| Windows 10/11 | `Cortextrace-x.y.z-win-x64.exe` (per-user installer) or `.msi` |
| macOS 12+ | `.dmg` (Apple silicon / Intel) or universal `.pkg` |
| Linux | `.AppImage`, `.deb`, `.rpm` |

Launch it. The first-run guide shows exactly what is monitored and which agents it found, and lets you connect hooks. See [docs/INSTALL.md](docs/INSTALL.md).

## Build from source

Requires Node.js 24+.

```bash
npm ci
npx electron scripts/icons.cjs   # one-time: render icons from build/logo.svg
npm run build                    # bundle main, preload and renderer into dist/
npm start                        # run the desktop app
```

| Command | What it does |
|---|---|
| `npm test` | unit, integration, API, collector and rule tests (`node --test`) |
| `npm run typecheck` | TypeScript, whole repo |
| `npm run e2e` | launches the app, drives synthetic agents over real HTTP hooks/OTLP, screenshots every page, fails on renderer errors |
| `npm run bench` | ingestion throughput, sustained 12k events/min, query latency |
| `npm run engine -- --data-dir ./data` | headless engine (no UI): collectors + API + OTLP receiver |
| `npm run synthetic -- --agents 20 --rate 3000` | generate safe synthetic agent traffic against a running instance |
| `npm run dist:win` / `dist:mac` / `dist:linux` | build installers into `release/` |
| `npm run licenses` | regenerate THIRD_PARTY_NOTICES.md and fail on non-permissive licenses |

## How it works

```mermaid
flowchart LR
  subgraph Sources
    P[Process snapshots] --- N[Connection tables] --- F[Workspace file watch]
    H[Agent hooks] --- O[OTLP/HTTP] --- A[REST API]
  end
  Sources --> Q[Bounded queue<br/>backpressure] --> C[Identify agent · session<br/>redact · dedupe]
  C --> D[Detection<br/>rules · policies · heuristics · anomaly]
  D --> S[(SQLite)]
  D --> R[Risk engine] --> S
  D --> AL[Alerts<br/>dedupe · incidents] --> NT[Desktop / webhook / JSONL]
  S --> UI[Desktop dashboard]
```

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design, [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) for the event model and [docs/ADAPTERS.md](docs/ADAPTERS.md) to add an agent.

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

Trying Cortextrace on a Mac with no developer account: [tools/mac-friend](tools/mac-friend/README-FOR-FRIEND.md) is a one-double-click kit that tests everything and builds the unsigned app.

## Documentation

- **[User guide](docs/user-guide/README.md)**: install, monitor, investigate, control and govern, step by step
- [Installation](docs/INSTALL.md) · [Privacy](docs/PRIVACY.md) · [Legal templates](docs/legal/README.md) · [Threat model](docs/THREAT_MODEL.md)
- [Architecture](docs/ARCHITECTURE.md) · [Event schema](docs/EVENT_SCHEMA.md) · [Detection & risk](docs/DETECTION.md)
- [Adapters, custom agents & API](docs/ADAPTERS.md) · [Design decisions](docs/DECISIONS.md)
- [Releasing & code signing](docs/RELEASING.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Product release document

The illustrated product release document for 0.1.0 is in [`product-release/`](product-release/):
[PDF](product-release/Cortextrace_Product_Release_Document_v0.1.0.pdf) ·
[Word](product-release/Cortextrace_Product_Release_Document_v0.1.0.docx).

## Maintainer

Cortextrace is created and maintained by **Manjunatha M** at [AI and ML consultants](https://aiandmlconsultants.com/).

- Email: [Manjunatha@aiandmlconsultants.com](mailto:Manjunatha@aiandmlconsultants.com)
- Issues and feature requests: [GitHub Issues](https://github.com/manjunatha552355-rgb/cortextrace/issues)
- Security reports: see [SECURITY.md](SECURITY.md) (please do not open public issues)

## License

Apache-2.0 — Copyright 2026 Manjunatha M, AI and ML consultants. Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
