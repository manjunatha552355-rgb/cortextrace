# 7. Administer CortexTrace

[Guide home](README.md) · Previous: [6. Govern and prove compliance](06-govern.md) · Next: [8. Troubleshooting, FAQ and glossary](08-troubleshooting.md)

This chapter is for the person who sets CortexTrace up: on a single device, that is you; in an organisation, the security or IT administrator.

> **A principle that runs through every setting.** Any change that *weakens* protection (turning a collector or rule off, widening network rules, leaving enforce mode, removing a policy) needs the admin role and a written reason, and is recorded in the audit log. Making protection stronger never needs a reason.

## Settings

| Area | What you control |
|---|---|
| **General** | Which collectors run: process discovery, network metadata and workspace file changes. Start at login. Theme (system, light, dark or high contrast). |
| **Integrations** | Connect or remove each agent's hooks and telemetry. CortexTrace backs up the agent's configuration file before every change and only ever edits its own entries. |
| **Gate** | The gate mode (*Observe*, *Ask on risky*, *Enforce*), the approval timeout and what happens when it expires. See [chapter 4](04-control-actions.md). |
| **Privacy** | How long history is kept and the maximum number of stored events. What is collected, in plain language. |
| **Backups** | Encrypted backups, where copies are kept and the restore drill. See [chapter 6](06-govern.md#consent-escalation-and-data-life-cycle). |

Your data folder location is shown in **Settings**; **Open data folder** takes you there.

## Send alerts where your team works

| Page | Destinations | Notes |
|---|---|---|
| **Notifications** | Slack, Microsoft Teams, Google Chat, email, PagerDuty, Opsgenie, Jira, ServiceNow | Without a channel, alerts stay in the app and as desktop notifications. Approval buttons in chat work only for people you list as chat approvers in **Settings**. |
| **SIEM export** | Splunk (HTTP Event Collector), Microsoft Sentinel, Elastic, syslog, webhooks | **Test connection** before saving. Events that could not be delivered are kept as *dead-lettered* and can be re-sent; **Replay last 24 h** re-sends recent events after an outage. |
| **Connectors** | Mail (Microsoft 365, Gmail), device management (Intune, Jamf, Kandji), document labels, deployment packages. Identity providers (Okta, Entra ID, Google Workspace) are on the **Identity** page. | Credentials are always references, such as `env:NAME` or `keychain:NAME`, never values. Mail and device-management connectors use read-only access unless you enable write access. |

## Keep CortexTrace healthy

- **Health check** shows the status of every collector, integration and background job, with guidance for anything that needs attention. Use it first when something seems missing.
- **Updates** shows the installed version and update status.
- **What is monitored** explains, in plain language, every data source and what is never collected. Share it with anyone who asks what the tool can see.

## Add detection content from the marketplace

**Marketplace** offers rule packs you can add to the built-in detection rules.

- The index and every pack are **signature-verified** before use.
- A pack's examples are checked before installation, and a new pack is installed in **dry run**: it records what it would detect without alerting or blocking until you promote it.
- Hit counts are kept locally; no statistics leave your device.

## Role views

The **View** selector shows the navigation for each role:

| View | For | Shows |
|---|---|---|
| **Admin** | Whoever configures CortexTrace | Everything |
| **Analyst** | Security analysts and responders | Investigation, response, rules, compliance |
| **Developer** | People running agents | Their device, sessions and approvals, egress, health |
| **Executive** | Leaders | Home, reports and analytics |
| **Employee** | Everyone on a monitored device | What is monitored, their alerts, endpoint status |

Views make the app simpler for each person. They are not the security boundary: CortexTrace checks permissions on every action, whatever the view.

## Organisation-wide deployment

On its own, CortexTrace protects one device and needs no server. Organisations can add:

- **The fleet server and web console**: every enrolled device, incident and approval in one place, with single sign-on and roles. [Chapter 9](09-fleet-server.md) sets it up with Postgres and Keycloak, [chapter 10](10-web-console.md) shows the daily work.
- **Kubernetes, servers and CI jobs**: the same gate and policies without a screen. See [chapter 11](11-kubernetes-ci.md).
- **Your security tools**: vaults, SIEM, chat, tickets, identity and device management. See [chapter 12](12-connect-your-tools.md).
- **The privileged endpoint sensor** (**Endpoint protection**): an optional native component for device isolation, file rollback and network enforcement. It is a technical preview, and this beta ships no built sensor.

### Connect this computer to a fleet server

1. In the web console, open **Enrolment tokens** and create a token. The console shows one command for each operating system. The token works only for as long and as often as you set.
2. On the computer, run the command in a terminal (on Windows, in PowerShell). CortexTrace may be open or closed.
3. CortexTrace shows the name of the server and asks **Connect this computer?** Select **Connect** only if your organisation gave you this command.
4. Back in the console, the computer appears under **Devices**.

After joining, the settings your organisation controls show **Managed by your organisation** and cannot be changed on the computer.

## Uninstall

1. **Settings > Integrations**: select **Remove** for each connected agent, so its configuration no longer calls CortexTrace.
2. Uninstall the app as you would any other: **Settings > Apps** on Windows, drag to the Bin on macOS, or your package manager on Linux.
3. Uninstalling keeps your history. To remove it too, delete your data folder (its location is in **Settings** and in `docs/PRIVACY.md`).
