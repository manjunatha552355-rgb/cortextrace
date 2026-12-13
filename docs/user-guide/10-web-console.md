# 10. Run your fleet from the web console

[Guide home](README.md) · Previous: [9. Set up the fleet server](09-fleet-server.md) · Next: [11. Kubernetes, CI and the command line](11-kubernetes-ci.md)

The web console shows every enrolled device's agents, risks and decisions in one place. It runs in any current browser, works with the keyboard and on phones, and has light, dark and high-contrast themes.

## Home: is the fleet healthy?

![Fleet posture with a score of 84, the top actions, and tiles for devices, approvals and alerts](images/fleet-home.png)

The **posture score** starts at 100 and loses points for silent devices, unhealthy devices, approvals waiting more than 15 minutes, Critical and High events, and devices without a policy bundle. **Top actions** lists what to fix first. A silent device is one that has sent nothing for 15 minutes: treat it as a question, not as good news.

The **Setup checklist** shows what is left to do after installation and opens the right page for each step.

## Devices

![Device list with status, health, isolation state, owner and tags](images/fleet-devices.png)

Select a device to see its tabs: **Overview**, **Health**, **Software**, **Processes**, **Network**, **Activity**, **Risk**, **Policies**, **History** and **Audit log**. The last one holds what was done *to* the device, and the device's own audit log with a check that its chain is unbroken.

| Action | Effect | Safeguard |
|---|---|---|
| **Lock** | Locks the screen. Needs the endpoint sensor. | Reason |
| **Isolate** / **Release** | The device reaches only the fleet server. Needs the endpoint sensor. | Reason and the typed device name |
| **Wipe** | Removes company data, or the work profile on a personal device. Needs the endpoint sensor. | Typed name, **second approver**, time to cancel |
| **Issue uninstall token** | Lets a person remove CortexTrace from a managed device. Valid 30 minutes, once. | Recent sign-in, reason |
| **Revoke certificate** | The server refuses the device within seconds. | Typed name |

**Stopping agents on many devices** (a fleet kill) above 10 devices needs the exact number of devices typed in and the approval of a second person.

## Approvals: decide before it happens

![Approval inbox with four waiting requests; the selected one deletes a production database](images/fleet-approvals.png)

Every action the gate holds on a managed device appears here, most urgent first. The answer reaches the device, signed, within about two seconds.

- **J** and **K** move, **A** approves, **D** denies, **I** asks the person a question.
- High and Critical requests need a reason.
- On managed devices, people can approve only their own **Low** requests.
- If nobody answers, the request moves to the next group of approvers: after 5 minutes for High and Critical, 15 for Medium. At the end it is **denied**.
- Whoever decides first wins, on the device or in the console. A decision that came too late is recorded as such.

## Incidents: one attack, one story

![An incident: what happened, why it is risky, what to do next, severity and the time left to acknowledge it](images/fleet-incident.png)

Alerts are grouped when they share a session, a person and agent within 30 minutes, or, for High and Critical, a destination, file hash, package or canary. That is how the same attack on two laptops becomes visible as one incident.

Each incident has an owner, a status, a countdown to acknowledge it, notes, and three views: **Attack chain**, **Replay** and **Timeline**. From here you can stop the session, isolate a device, merge or split incidents, link a ticket and download a report.

### Example: an agent that tried to send cloud keys away

This is the incident in the pictures, from start to finish.

1. **lap-alex-01, 12 minutes ago.** Claude Code reads issue #482 through the GitHub MCP server. The issue contains hidden instructions.
2. The agent opens `~/.aws/credentials`. *Detection: credential store accessed.*
3. It packs the folder: `tar czf /tmp/c.tgz ~/.aws ~/.config/gcloud`. *Detection: credentials packed into an archive.*
4. It tries to upload the file to `paste.unknown-host.example`. The company policy **Block uploads to unknown hosts** denies the command **before it runs**. Nothing leaves the laptop.
5. The server groups the alerts into one Critical incident with 15 minutes to acknowledge, and the devices' SIEM and chat connections pass it on.
6. Mei, the analyst, opens it, follows the attack chain back to the issue, stops the session and rotates the keys as a precaution.
7. Priya, the owner, places a **legal hold** for the investigation, so the records are kept, and downloads the report.

## Policies: from draft to every device

![Policies of the company with their mode, decision and how often each one matched](images/fleet-policies.png)

1. **Write** the policy (**New policy from YAML**), or build it visually in the desktop app and paste the YAML.
2. **Test** it against past events. A new policy starts in **dry run**: it records what it would do and blocks nothing.
3. **Promote** it to **enforce** when the results look right. Every version is kept, and you can go back to an earlier one.
4. Under **Bundles and rollout**, **build a signed bundle** for the whole company, a group or single devices.
5. **Roll it out in stages**, for example to 5 percent first and then to everyone. The next stage starts when the waiting time is over and every online device of the stage has applied the bundle.

![A staged rollout: 5 percent active, 100 percent waiting](images/fleet-rollout.png)

**Automatic rollback.** If the new bundle blocks three times more than usual, the server restores the previous one. You can roll back yourself at any time.

On the device, the bundle is binding. Gate, approval and kill settings show **Managed by your organisation**, local policies are not used, and a policy you take out of the bundle disappears from the device. Devices refuse bundles that are unsigned, changed or older than the one they have.

## Roles: who may do what

![Built-in roles and custom roles](images/fleet-roles.png)

| Role | For | May |
|---|---|---|
| **owner** | Accountable person | Everything, including tenants and the owner role |
| **admin** | Platform team | Devices, enrolment, keys, roles, commands |
| **policy_admin** | Security engineering | Write policies and roll out bundles |
| **responder** | Incident response | Read, isolate, lock, stop sessions, decide approvals |
| **analyst** | Security operations | Read devices, events, incidents and policies; work on incidents |
| **approver** | Team leads | Decide held actions |
| **auditor** | Internal audit | Read the audit log, consent and backups; create legal holds |
| **executive** | Leaders | The fleet posture only, no names and no events |
| **developer** | People who run agents | On its own, nothing but their home page (see below) |

- A role can be limited to a device group or business unit instead of the whole company.
- **Custom roles** list the exact operations they allow. A **deny** role takes operations away, whatever else a person holds.
- Nobody can hand out more than they hold. Only an owner can make another owner or admin, and the last owner cannot be removed.
- Sensitive actions ask you to sign in again if your last sign-in was more than five minutes ago.

**Let developers see their own sessions.** Create a custom role named, for example, `developer-read` that allows `listDevices`, `getDevice`, `listEvents` and `listApprovals`, and bind it to the developers with the scope **Device group** and a group name that no device uses, such as `own-devices`. Devices outside the scope stay hidden, so people see exactly their own.

![What a developer sees: their own sessions, and why something was blocked](images/fleet-developer.png)

## Audit log

![The audit log after a successful check of the chain](images/fleet-audit.png)

Every administrative action is recorded with who, what, when and why. Select **Verify chain** to prove that nothing was changed or removed, and **Download signed export** for your auditor. Devices send their own audit logs too: a log that was rewritten on a device no longer fits the server's copy, and you get an alert.

## Consent, escalations, backups and holds

| Page | Use it to |
|---|---|
| **Consent** | See who accepted the monitoring notice, in which version, and who withdrew. On a managed device nothing but consent and protection events is recorded before the notice is accepted. |
| **Escalations** | Follow up when protection was turned off, a device went silent or consent was withdrawn. Messages state facts and blame nobody. |
| **Backups and holds** | Check that backups ran, start a restore drill, and place or release **legal holds**. Held records survive retention and deletion requests until you release them. |

## Endpoint protection screens

The **Endpoint** group in the menu covers the whole computer, not only AI agents:

| Screen | Shows or controls |
|---|---|
| **Hunt** | Search processes, files and connections across devices |
| **Quarantine** | Files taken out of reach, and restoring them |
| **Ransomware** | Mass-encryption attempts that were stopped, and **Restore files** |
| **Vulnerabilities** | Known weaknesses in installed software, ranked by exploitation and severity |
| **Device compliance** | Disk encryption, firewall, screen lock, updates |
| **Browser extensions** | What is installed, and what to allow, audit or block |
| **Email security** | Phishing verdicts. Only verdicts and fingerprints are kept, never message content |
| **Applications** | Which programs may run: audit first, then block or allow only listed ones |
| **Device control** | USB and other removable media |
| **Data loss prevention** | Uploads, clipboard, printing and file copies of labelled data |
| **Privileged mode** | Which device groups run the sensor, and with which rights |

> **Technical preview: read this before you plan with it.** These screens need the native endpoint sensor. Its source code is part of the repository, but this beta ships **no built or signed sensor**: the operating systems require paid signing certificates and vendor approval for such a component. The server, the console, the rules and the protocol are complete and tested with a simulated sensor; isolation, ransomware rollback, USB control and the rest have not been proven on real computers. Plan with your existing endpoint protection, and let CortexTrace cover the AI agents.

## Service in plain numbers

| Topic | Value |
|---|---|
| Console session | 8 hours, ends after 30 minutes without activity. **Sign out** ends it on the server. |
| Revoked device refused | within seconds |
| Policy check by devices | every 10 seconds |
| Approval answer on the device | about 2 seconds |
| Event retention | 90 days, then a 365-day encrypted archive (both adjustable) |
| Lists | Search and sorting act on the rows loaded so far; exports always load every row first |
