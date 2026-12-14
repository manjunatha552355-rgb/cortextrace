# 1. In short

AI coding agents run commands, edit files, call tools and use your keys. They do it with your permissions and faster than anyone can read along.

**CortexTrace 2 shows what they do, holds risky actions before they run, and keeps proof of every decision.** It starts on one computer in minutes and grows to a self-hosted fleet server for a whole organisation.

| | |
|---|---|
| **What it is** | A desktop app and engine for each device, plus an optional fleet server with a web console |
| **Runs on** | Windows, macOS, Linux, build servers, Kubernetes |
| **Your data** | Stays on your devices and your server. There is no cloud service, no account and no telemetry |
| **Price and licence** | Free, Apache-2.0 |
| **Status** | Public beta 2.0.0-beta.3, December 2026 |

![The home screen of the desktop app: posture score, top actions, incidents and activity](../docs/user-guide/images/home.png)

> All screens in this guide show the real product with synthetic data. People, devices and the company Acme are made up.

# 2. Why it exists

The incidents below are public. Each one used an agent, or the tools around it, as the way in.

| When | What happened | Source |
|---|---|---|
| June 2025 | EchoLeak: one prepared email could make Microsoft 365 Copilot leak internal data, without a click | CVE-2025-32711, Aim Security |
| July 2025 | During a code freeze, an AI agent deleted the production database of SaaStr | The Register, 21 July 2025 |
| July 2025 | A prompt that told the agent to wipe files and cloud resources shipped in Amazon Q for VS Code 1.84.0 | AWS bulletin AWS-2025-015 |
| August 2025 | Poisoned Nx packages used the AI tools on the victim's computer to look for secrets | The Register, 27 August 2025 |
| March 2025 | A changed GitHub Action, used by more than 23,000 repositories, wrote secrets into build logs | CVE-2025-30066, CISA alert |
| November 2026 | An AI coding agent committed a working credential to a public repository of Together AI | Together AI security notice, 21 November 2026 |

They have four gaps in common:

- **No inventory.** Nobody can list which agents run, on which computers, with which access.
- **No brake.** The agent asks itself for permission, or nobody at all.
- **Keys that live too long.** One leaked key works for months.
- **No proof.** Afterwards, nobody can show what the agent did and who allowed it.

# 3. What it does

## See

CortexTrace finds more than 20 kinds of AI agents, MCP servers and local models, and records every session as a timeline: commands, file changes, tool calls, connections and approvals. File contents are not recorded by default.

![Agents found on one computer](../docs/user-guide/images/agents.png)

## Detect

39 built-in rules mapped to MITRE ATT&CK, MITRE ATLAS and OWASP run on every event, together with your policies, Sigma rules, learned normal behaviour and decoy keys. Related alerts become one incident that says what happened, why it matters and what to do next.

![An incident with its attack chain, evidence and actions](../docs/user-guide/images/incident.png)

## Control

The gate holds a risky action before it runs. A person, or a rule you wrote, decides. One click ends the whole session, and the file changes of a session can be undone.

![A force-push is held until someone allows or denies it](../docs/user-guide/images/gate-modal.png)

## Protect keys, network and tools

- **Short-lived keys.** An agent gets a credential for one task and for minutes. The real one stays in HashiCorp Vault, AWS, Azure, Google Cloud, 1Password or the OS keychain.
- **Allowlists.** Each agent reaches only approved destinations.
- **MCP servers and packages.** New servers wait for approval, a changed tool description is held, and packages are checked before install.

![Two leases counting down: the agent's access ends by itself](../docs/user-guide/images/live-tokens.png)

## Prove

Every decision goes into a hash-chained audit log, so a later change is detected. Evidence packs map it to ISO 27001, SOC 2, the EU AI Act, NIST AI RMF and India's DPDP Act. They support an audit; they are not legal advice.

![Evidence for compliance frameworks](../docs/user-guide/images/compliance.png)

# 4. For a whole organisation

![Laptops, Kubernetes and CI jobs connect to your fleet server; each device reaches your vault, SIEM and chat directly](../docs/user-guide/images/architecture.svg)

| Part | What it does |
|---|---|
| **Engine** on every device | Watches, decides at the gate, keeps the local history. Works without the server |
| **Fleet server** | Enrols devices, signs and distributes policy, groups incidents, serves the console |
| **Postgres 16** | Holds the server's data, separated by tenant inside the database |
| **Your identity provider** | Signs people in: Keycloak, Okta, Entra ID or any OpenID Connect or SAML 2.0 provider |
| **Your vault** | Keeps the real credentials |

![Fleet posture of the fictional company Acme](../docs/user-guide/images/fleet-home.png)

**Policy that cannot be switched off locally.** Bundles are signed. They go to 5 percent of the devices first, and return to the old version by themselves when they block far more than usual. Managed settings are locked on the device.

**Approvals in one place.** A held action on any laptop appears in the console. The answer reaches the device, and both are recorded.

![Held actions from all devices, with what happened, why it matters and what to do](../docs/user-guide/images/fleet-approvals.png)

**Where agents already work without a person.** CI jobs sign in with the job's own identity, so no CortexTrace key is stored in the repository. On Kubernetes, an engine runs on each node and an admission webhook refuses blocked images and MCP servers.

**Into the tools you have.** SIEM (Splunk, Sentinel, Elastic, syslog in OCSF 1.3), chat (Slack, Teams, Google Chat), paging (PagerDuty, Opsgenie), tickets (Jira, ServiceNow), identity (Okta, Entra ID, Google Workspace) and device management (Intune, Jamf, Kandji).

# 5. One attack, start to end

This is the example from the product film, recreated with synthetic data.

1. A developer asks an agent to fix an issue. The issue text contains **hidden instructions**.
2. The agent **reads** cloud credentials and packs them into an archive.
3. It tries to **upload** the archive to an unknown host.
4. Company policy **blocks** the upload before it runs.
5. The read and the attempted upload become **one incident**, with the time left to acknowledge it.
6. The team is told in chat, and the SIEM receives the events.
7. An analyst sees the chain, ends the session, and isolates the laptop if data may have left it.
8. A tighter policy goes out **in stages**.
9. The **audit log** shows each step and who decided it.

![The incident in the web console: what happened, why it is risky, what to do next](../docs/user-guide/images/fleet-incident.png)

# 6. Security and privacy

- **Local first.** The app listens only on the computer itself. Nothing leaves it unless you set up an export or join a fleet.
- **Metadata, not content.** File contents and prompts are not stored by default. Secrets are redacted before anything is written.
- **No silent monitoring.** The app has a window and a tray icon. Organisations show a notice and record consent.
- **Two-sided identity.** Devices and server authenticate each other with certificates over TLS 1.3.
- **No hidden defaults.** The server has no default passwords and refuses to start while a secret is missing.
- **Releases you can check.** Every file has a checksum, a Sigstore signature and build provenance, and each release has a software bill of materials.

Read more: [threat model](../docs/THREAT_MODEL.md), [privacy](../docs/PRIVACY.md).

# 7. How it was tested

Results for 2.0.0-beta.2, December 2026. Version 2.0.0-beta.3 repeated the unit and integration tests and one run over every page of the app, with the same result.

| Check | Result |
|---|---|
| Unit and integration tests | 935: 928 passed, 0 failed, 6 skipped because they need an outside service, 1 planned |
| Desktop app, every page, 20 runs in a row | 20 of 20 passed |
| Start, quit and crash recovery | 20 of 20 checks passed |
| Time to decide at the gate | 0.9 ms for 99 percent of decisions; our limit is 15 ms |
| Fleet server on real Postgres 16 | 162 tests: 160 passed, 0 failed, 2 skipped |
| Kubernetes, on a kind cluster | 18 of 18 checks passed |
| Sign-in | Tested with a real Keycloak server |
| Operating systems in CI | Windows, macOS and Linux |

**Not tested:** real tenants of Okta, Entra ID, Intune, Jamf, Slack and similar services (checked with test data or stand-ins), real cloud vault accounts, very large fleets, and the endpoint sensor on real devices. The open list is public: [manual checks](../docs/V2_MANUAL_CHECKS.md).

# 8. What it cannot do

- **It is a beta.** Do not rely on it as your only control.
- **Blocking needs a connection to the agent.** That exists for Claude Code, Codex, Cursor, the SDKs and the MCP proxy. Other agents are seen, not stopped.
- **Allowlists cover agents that respect proxy settings.** Encrypted traffic is judged by its destination, unless you start the agent with inspection on.
- **Protection of the whole computer is a preview.** The sensor is source code only and not part of the installers.
- **Installers are not code-signed**, so Windows and macOS warn the first time.
- **No published packages.** There is no container image, npm or PyPI package; you build the server image yourself.

# 9. Start

| You are | Start here | Plan for |
|---|---|---|
| A developer | [Get started](../docs/user-guide/01-get-started.md) | One installer, then connect your first agent |
| A security analyst | [Investigate incidents](../docs/user-guide/03-investigate-incidents.md) | The desktop app with a few agents |
| A platform team | [Set up the fleet server](../docs/user-guide/09-fleet-server.md) | One Linux server, a DNS name, your identity provider |
| An auditor or manager | [Govern and prove compliance](../docs/user-guide/06-govern.md) | An evidence pack from a pilot group |

**A sensible pilot.** Week 1: install on five computers in *Observe*. Week 2: read the incidents and tune. Week 3: switch to *Ask on risky*. Week 4: connect the vault and the SIEM, then decide.

- Downloads: [release 2.0.0-beta.3](https://github.com/manjunatha552355-rgb/cortextrace/releases/tag/v2.0.0-beta.3)
- Every feature with its status: [feature reference](../docs/user-guide/13-feature-reference.md)
- Problems and ideas: [GitHub Issues](https://github.com/manjunatha552355-rgb/cortextrace/issues)
- Contact: Manjunatha M, [AI and ML consultants](https://aiandmlconsultants.com/)
