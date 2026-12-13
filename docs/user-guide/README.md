<p align="center"><img src="../../build/logo.svg" width="72" alt="CortexTrace logo"></p>

<h1 align="center">CortexTrace User Guide</h1>

<p align="center"><b>Version 2.0.0-beta.2</b> · Windows, macOS and Linux · December 2026</p>

---

CortexTrace shows you what the AI agents on your computer are doing, warns you when something looks risky, and lets you stop a risky action **before it runs**. It works on your device, needs no account, and sends nothing anywhere unless you set up an export.

This guide is for the people who use CortexTrace day to day: developers who run AI coding agents, the security analysts who review what those agents did, and the administrators who set the rules. Chapters 1 to 8 cover one computer. Chapters 9 to 12 cover a whole organisation, and chapter 13 lists every feature. Engineers who want to extend or embed CortexTrace should read the [technical documentation](../../README.md#documentation) instead.

> **Beta release.** 2.0.0-beta.2 is a public beta. Use it on your own devices, report problems through GitHub Issues, and do not rely on it as your only security control yet.

## At a glance

| You want to… | Go to |
|---|---|
| Install CortexTrace and connect your first agent | [1. Get started](01-get-started.md) |
| See what your agents are doing right now | [2. Monitor agent activity](02-monitor.md) |
| Understand and resolve an alert | [3. Investigate incidents](03-investigate-incidents.md) |
| Approve, deny or block an agent's action before it runs | [4. Control actions before they run](04-control-actions.md) |
| Keep credentials, network access and MCP servers under control | [5. Protect secrets, network and supply chain](05-protect.md) |
| Produce audit evidence and reports | [6. Govern and prove compliance](06-govern.md) |
| Change settings, notifications and integrations | [7. Administer CortexTrace](07-administer.md) |
| Fix a problem or look up a term | [8. Troubleshooting, FAQ and glossary](08-troubleshooting.md) |
| Set up the server with Postgres and Keycloak, and enrol devices | [9. Set up the fleet server](09-fleet-server.md) |
| Watch, decide and roll out policy for every device | [10. Run your fleet from the web console](10-web-console.md) |
| Protect clusters, servers and CI jobs; install the command line | [11. Kubernetes, CI and the command line](11-kubernetes-ci.md) |
| Connect Vault, AWS, your SIEM, chat, tickets and identity | [12. Connect your security tools](12-connect-your-tools.md) |
| Look up a feature, command, setting, edge case or limit | [13. Feature reference](13-feature-reference.md) |

**Short on time?** Developers: chapters 1 and 4. Analysts: 2, 3 and 10. Platform teams: 9, 11 and 12. Auditors and managers: 6 and 13.

## How CortexTrace works, in one minute

![CortexTrace home screen with posture score, top actions and summary tiles](images/home.png)

1. **Discover.** CortexTrace finds AI agents on your machine: Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, Windsurf, Cline, Ollama, MCP servers, your own SDK agents and more.
2. **Trace.** Every agent session is recorded as a timeline: commands, file changes, tool and MCP calls, network destinations and approvals. File contents are never collected.
3. **Detect.** 39 built-in rules, your own policies and learned behaviour baselines flag risky activity, and each alert explains *why* it is risky, with the evidence.
4. **Decide.** When you turn the gate on, a risky action waits for your decision: allow once, deny, or deny and stop the whole session.
5. **Prove.** A tamper-evident audit log, reports and compliance evidence packs record what happened and who decided what.

## Conventions in this guide

- **Bold** text names something you click or select, for example **Settings > Integrations**.
- `Code` text is something you type, a file name or a setting key.
- Screens are shown in the light theme with synthetic demonstration data. Your screens show your own agents and activity.

## Get help

- **In the app:** press **Ctrl K** (**⌘ K** on macOS) and type what you are looking for, or open **What is monitored** for a plain-language description of every data source.
- **Problems and questions:** open an issue on the project's GitHub page.
- **Security vulnerabilities:** report privately as described in `SECURITY.md` in the repository; do not open a public issue.
