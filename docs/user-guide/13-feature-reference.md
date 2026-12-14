# 13. Feature reference

[Guide home](README.md) · Previous: [12. Connect your security tools](12-connect-your-tools.md)

Everything CortexTrace 2 can do, where to find it, and where its limits are.

**Status** in the tables below: **Ready** means built and tested. **Ready, check first** means built and tested here with test data or stand-ins; confirm it in your own environment. **Preview** means the code is there, but it has not been proven on real devices.

## See what agents do

| Feature | Where | Status |
|---|---|---|
| Discovery of 20+ AI agents, MCP servers and local models | **Agents**, **AI inventory** | Ready |
| Live feed, sessions, timeline and replay | **Live feed**, **Sessions** | Ready |
| Relationship graph | **Relationships** | Ready |
| Posture score with top actions | **Home**, **Posture** | Ready |
| Token use, cost, budgets, runaway-loop stop | **Usage and cost** | Ready |
| Shadow AI: unapproved AI services and tools | **AI providers**, **AI inventory** | Ready |
| OpenTelemetry GenAI receiver, local API, SDKs | port 4318, port 47631 | Ready |

## Detect

| Feature | Where | Status |
|---|---|---|
| 39 built-in rules with ATT&CK, ATLAS and OWASP mapping | **Rules and coverage** | Ready |
| Sigma import and export | **Rules and coverage** | Ready |
| Prompt-injection scan of tool results and web content | **Incidents** | Ready |
| Credential theft followed by transfer, across steps | **Incidents** | Ready |
| Learned normal behaviour per agent | **Normal behaviour** | Ready |
| Decoy keys and files | **Canaries** | Ready; alarms from DNS lookups need the sensor |
| Threat-intelligence feeds (STIX/TAXII, signed feeds) | **Threat intel** | Ready, check first |
| Agents that drive a browser | **Sensitive sites** | Ready, check first |
| Mail-based data theft | **Connectors > Mail** | Ready, check first |

![Decoy keys and files deployed on one device](images/canaries.png)

## Control

| Feature | Where | Status |
|---|---|---|
| Gate before execution: observe, ask, enforce | **Settings > Gate** | Ready for Claude Code, Codex, Cursor and the SDKs |
| Approvals with escalation, questions and fatigue protection | **Approvals** | Ready |
| Policy builder, YAML, test, dry run, versions | **Gate policies** | Ready |
| Kill switch for one session or the whole fleet | session, incident, console | Ready |
| Egress allowlists per agent | **Egress control** | Ready for agents that follow proxy settings |
| Short-lived credentials from seven kinds of vault | **Secrets** | Ready |
| Redaction of secrets in AI traffic | `cortextrace run --intercept` | Ready |
| MCP server approval, pinned tool descriptions, MCP proxy | **MCP and tools** | Ready |
| Package checks before install | **Packages** | Ready |
| Git guardrails: protected branches, allowed remotes, secret scan | **Gate policies**, hooks | Ready |
| Data classification: labels for projects and files; data that leaves after a confidential or restricted read counts 1.5 or 2 times in the risk score | **Classification** | Ready (the multiplier comes after 2.0.0-beta.2) |
| Sandboxed runs with merge-back | **Sandbox** | Ready on Windows; check first on Linux and macOS |
| Undo the file changes of a session | `cortextrace rollback` | Ready |

![MCP servers waiting for approval, with a risk score for each](images/mcp.png)

## Govern and prove

| Feature | Where | Status |
|---|---|---|
| Hash-chained audit log, remote anchors, export | **Audit log** | Ready |
| Evidence packs for ISO 27001, SOC 2, EU AI Act, NIST AI RMF, DPDP | **Compliance** | Ready; not legal advice |
| Reports as PDF, HTML, PowerPoint, Markdown and CSV, on a schedule | **Reports** | Ready |
| Monitoring notice, consent and withdrawal | **Consent** | Ready; have the wording reviewed |
| Escalations | **Escalations** | Ready |
| Encrypted backups, restore drill, retention, legal holds | **Settings > Backups**, console | Ready |

## Run it for an organisation

| Feature | Where | Status |
|---|---|---|
| Fleet server on Compose and Kubernetes, mutual TLS | [chapter 9](09-fleet-server.md), [11](11-kubernetes-ci.md) | Ready |
| OpenID Connect sign-in | `oidc` | Ready |
| SAML 2.0, SCIM 2.0 provisioning | `saml`, `/scim/v2` | Ready, check first |
| Built-in, custom and deny roles; API keys | **Users and roles** | Ready |
| Tenants | **Tenants** | Ready |
| Signed policy bundles, staged rollout, automatic rollback | **Policies** | Ready |
| Fleet incidents, merge, split, reports | **Alerts and incidents** | Ready |
| Events in ClickHouse; signing keys in KMS or HSM | `storage`, `signing` | Ready, check first |
| CI jobs without stored keys; admission webhook; node engines | [chapter 11](11-kubernetes-ci.md) | Ready |
| SIEM, chat, paging, tickets, identity, device management, labels | [chapter 12](12-connect-your-tools.md) | Ready, check first |
| Signed rule packs | **Marketplace** | Ready; no public catalogue exists yet, use your own signed index |
| Offline updates for isolated networks | `cortextrace offline import` | Ready |
| Endpoint protection for the whole computer | **Endpoint** screens | Preview |

## Command line

[Install it first](11-kubernetes-ci.md#install-the-command-line).

| Command | Does |
|---|---|
| `cortextrace run [--agent TYPE] [--secret NAME=ref:ID] [--ttl S] [--intercept] -- <command>` | Starts an agent with egress control and short-lived credentials |
| `cortextrace ci -- <command>` | The same for a CI job; exit code 3 when something was denied |
| `cortextrace sandbox run [--profile relaxed\|standard\|strict] -- <command>` | Runs a command in an OS sandbox |
| `cortextrace rollback <session> --reason TEXT [--dry-run]` | Restores files a session changed |
| `cortextrace policy lint\|test\|apply <file>` | Checks, tries out and stores policies |
| `cortextrace sessions kill <session> --reason TEXT` | Stops a session |
| `cortextrace alerts ack <alert>` | Acknowledges an alert |
| `cortextrace audit verify` / `audit export --out FILE` | Checks or exports the audit chain; exit code 2 when the check fails |
| `cortextrace compliance generate <framework>` / `compliance verify <pack>` | Makes or checks an evidence pack |
| `cortextrace canaries deploy\|retire --reason TEXT` | Places or removes decoys |
| `cortextrace pack install\|promote\|uninstall <id>` | Manages signed rule packs |
| `cortextrace offline import <bundle> --reason TEXT` | Imports a signed offline bundle |
| `cortextrace consent accept --reason TEXT` | Accepts the notice for a service account |
| `cortextrace governance rotate-key --reason TEXT` | Replaces the key that signs consent records |
| `cortextrace engine [--enrol …]` | Runs the engine without a screen, or joins a fleet |
| `cortextrace admission …` | Runs the Kubernetes admission webhook |
| `cortextrace verify <file> --publisher-key KEY` | Checks a downloaded release file |

Commands that change something in a running engine (`sessions kill`, `policy apply`, `alerts ack`, `rollback`, `canaries`, `pack`, `offline`) need an engine without a screen. While the desktop app is open, use the app.

## Important settings

Settings live in `config.json` in your data folder; most have a switch in the app. Loosening any of them needs the admin role and a reason.

| Setting | Default | Meaning |
|---|---|---|
| `gate.mode` | `observe`; fleet devices `ask_on_risky` | What happens to risky actions |
| `gate.timeout_s`, `gate.default_on_timeout` | 120, `deny` | How long a request waits, and what happens then |
| `gate.fail_mode` | `closed_for_risky` | Risky actions are refused while the engine is down |
| `approvals.self_approval` | `all`; fleet devices `low_only` | Whether you may approve your own requests |
| `egress.mode` | `learn` | Record destinations, or enforce the allowlist |
| `mcp.unknown_server_action` | warn | What happens with an MCP server nobody approved |
| `kill.respawn_block_min` | 15 | How long a killed agent type may not start again |
| `accounts.personal_account_action` | `flag` | Personal AI accounts in company repositories |
| `email.external_domains_policy` | `ask` | After an agent read mail, contact with outside domains |
| `labels.block_public_llm_for` | `restricted` | Labels that may not go to public AI services |

## Edge cases: what happens when…

| Situation | CortexTrace |
|---|---|
| CortexTrace is closed while an agent works | In *Observe*, agents run on. In the other modes, risky actions are refused and reading still works. |
| Nobody answers an approval | It moves to the next group, then is denied. |
| The same request comes again and again | After five within a minute it is denied and reported, so nobody clicks *Allow* out of fatigue. |
| Two people decide at once | The first answer counts; the second person is told. |
| The fleet server is down | Devices keep the last signed policy, queue events and send them later, each exactly once. |
| A device was cloned | The shared certificate is quarantined. |
| A device's clock is wrong by more than five minutes | You get an alert, because certificates and time limits depend on it. |
| Someone edits the local database | The audit chain breaks and a Critical alert names the place. |
| A local administrator changes a managed setting | The setting is locked; the attempt is recorded. |
| The vault is down | Requests are refused with the reason. Old values are never reused. |
| An approved MCP server changes its tools | It is held until you approve the change, which is shown side by side. |
| An agent uses an IP address instead of a name | The address is matched against the allowed names it belongs to; otherwise it is treated as unknown. |
| Something spoils a policy rollout | Three times more blocks than usual bring the old version back. |
| A legal hold is active | Retention and deletion skip the held records. |
| The disk runs full | Check **Settings > Privacy**: the limit on stored events removes the oldest first, never the audit log. |

## Limits of this release

- **Beta.** Do not rely on it as your only control.
- **Blocking before execution** needs an agent with hooks (Claude Code, Codex, Cursor), the SDK or the MCP proxy. Other agents are seen, not stopped.
- **Egress control** covers agents that respect proxy settings. Encrypted traffic is judged by destination and not opened, unless you start the agent with `--intercept`.
- **The endpoint sensor** is source code only. See the [note in chapter 10](10-web-console.md#endpoint-protection-screens).
- **Installers are not code-signed**, so Windows and macOS warn you. Every file can be verified by checksum, signature and build attestation.
- **No published packages.** There is no container image, npm package or PyPI package from this project.
- **Legal texts** (notice, retention periods, compliance mappings) are templates, not advice.
