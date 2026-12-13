# 8. Troubleshooting, FAQ and glossary

[Guide home](README.md) · Previous: [7. Administer CortexTrace](07-administer.md) · Next: [9. Set up the fleet server](09-fleet-server.md)

Start with **Health check**: it shows the status of every collector and integration and usually names the fix.

## Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| An agent's commands and tool calls do not appear | The agent was running when you connected it. | Restart the agent. Check **Settings > Integrations** shows it as connected. |
| Only processes appear for an agent, no tool calls | The agent has no hook integration, or it is not connected. | Connect it in **Settings > Integrations**, or point its OpenTelemetry exporter (HTTP, JSON) at `http://127.0.0.1:4318`. |
| Windows shows *Windows protected your PC* | The beta installer is not code-signed. | Select **More info**, then **Run anyway**. See [Get started](01-get-started.md#step-1-install). |
| macOS says the app cannot be opened | The beta is not notarized. | **System Settings > Privacy & Security > Open Anyway**. |
| macOS: the app starts but shows no data | The keychain access prompt is waiting. | Answer the keychain prompt; the local service starts after it. |
| Agent actions are blocked while CortexTrace is closed | The gate is in *Ask on risky* or *Enforce* mode, which fails closed for risky actions. | Start CortexTrace (it lives in the tray), or switch the gate to *Observe*. Read-only actions are never blocked this way. |
| Another tool already uses port 4318 | Another OpenTelemetry collector is running. | Change `monitoring.otlp.port` in `config.json`, or turn the OTLP receiver off. |
| Linux: file changes are missing in large repositories | The system's file-watch limit is reached. | `echo fs.inotify.max_user_watches=524288 \| sudo tee /etc/sysctl.d/60-cortextrace.conf && sudo sysctl --system` |
| Linux: no tray icon | No StatusNotifier host. | On GNOME, install the *AppIndicator* extension. |
| An approval did not wait for me | Nobody answered before the timeout, or the same request repeated too often (approval-fatigue protection). | Check **Gate decisions** for the reason. Adjust the timeout in **Settings > Gate**. |
| The audit log shows *failed verification* | An entry was changed or removed. | Do not change the device. Export the log and compare it with backups and remote anchors. See [chapter 6](06-govern.md). |

## Frequently asked questions

**Does CortexTrace send my data anywhere?**
No. With default settings nothing leaves your device and no account is needed. Data leaves only through an export you configure (SIEM, notifications, connectors, fleet server).

**Does it read my files or my prompts?**
It never collects file contents. Prompts are stored as metadata (length and a fingerprint) by default, and CortexTrace configures agents' telemetry with prompt logging off.

**Will it slow my computer or my agents down?**
CortexTrace is built for continuous use: its benchmark sustains 12,000 events per minute without dropping events. The gate adds a short check before risky actions; in *Observe* mode nothing waits.

**Does it need administrator rights?**
No. It installs and runs as your user, and never bypasses operating-system security controls. The optional privileged endpoint sensor is the only component that needs elevated rights, and it is off by default.

**Can an agent approve its own actions?**
No. Agents can submit actions, but only a person in the desktop app can answer an approval.

**What happens to my history when I upgrade?**
It is kept and upgraded on first start. Back up your data folder before upgrading from 0.1.x, because 0.1.x cannot read the upgraded history.

**Which agents are supported?**
Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI, GitHub Copilot, Antigravity, Windsurf, Cline, Roo Code, OpenCode, Aider, goose, Amp, Kiro, Ollama, LM Studio, llama.cpp, ChatGPT Desktop, MCP servers, Python and Node agent frameworks, and your own agents through the SDK or local API. Pre-execution blocking needs hook support: Claude Code, Codex and Cursor today.

## Glossary

| Term | Meaning |
|---|---|
| **Agent** | An AI program that acts on your computer: runs commands, edits files, calls tools. |
| **Session** | One run of one agent, from start to end. |
| **Event** | One recorded action: a command, a file change, a tool call, a connection. |
| **Detection** | An event or pattern a rule, policy or baseline flagged as risky. |
| **Incident** | Related detections from one session, grouped into one story. |
| **Risk score** | 0 to 100 for a session or agent, built from evidence-linked factors in ten dimensions. |
| **Posture score** | 0 to 100 for the whole device: how well protected it is right now. |
| **Gate** | The check that runs *before* an agent's action and can allow, ask or deny. |
| **Approval** | A held action waiting for a person's decision. |
| **Dry run** | A policy or rule pack that records what it would do without alerting or blocking. |
| **Kill switch** | Stops a session: blocks its further actions, revokes its access and ends its processes. |
| **MCP** | Model Context Protocol: the standard many agents use to call external tools. |
| **Egress** | Outbound network connections. |
| **Broker** | The part of CortexTrace that issues short-lived credentials from your vault. |
| **Canary** | A decoy key or file; any access to it is a strong alarm. |
| **Audit chain** | The hash-linked audit log that shows whether any entry was changed. |
| **Remote anchor** | A copy of the audit chain's latest hash, kept where the device cannot rewrite it. |
| **Reference** | The entry that names a secret in your vault, who may ask for it and for how long. It never holds the value. |
| **Lease** | The limited time for which a credential is handed out. |
| **Policy bundle** | The signed set of policies a fleet server sends to its devices. |
| **Enrolment** | Connecting a device to a fleet server with a one-time token. |
| **Tenant** | One company or business unit on a shared fleet server, fully separated from the others. |
| **SCIM** | The standard identity providers use to add and remove people automatically. |
| **Legal hold** | Keeps records from being deleted until it is released. |
| **Fleet server** | The optional server that manages many devices from one web console. |
