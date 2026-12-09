# 3. Investigate incidents

[Guide home](README.md) · Previous: [2. Monitor agent activity](02-monitor.md) · Next: [4. Control actions before they run](04-control-actions.md)

When CortexTrace sees something risky it raises a **detection**. Related detections from the same agent session are grouped into an **incident**, so you deal with one story, not a pile of alerts.

## How CortexTrace labels what it finds

| Label | Meaning | Example |
|---|---|---|
| **Observation** | A fact worth knowing. | A package was installed. |
| **Indicator** | Looks suspicious; a person should judge the intent. Nothing is called malicious from a pattern alone. | A command downloads a script and pipes it into a shell. |
| **Violation** | Broke a policy you configured. | An agent read a file your policy protects. |

Severities run **Critical**, **High**, **Medium**, **Low** and **Info**. Severity is always shown with a label and an icon, never by colour alone.

## The Incidents page

![Incidents page grouped by incident, with severity counts and a breakdown by risk dimension](images/threats.png)

1. The tiles at the top count open incidents by severity and policy violations.
2. Switch between **Incidents** (grouped) and **All detections** (one row each).
3. Filter by status: **Open**, **Acknowledged**, **Suppressed** or **All**, and by minimum severity.
4. Search by rule name, agent or evidence text.
5. **By risk dimension** (on the right) shows which kinds of risk are open; select one to filter.

For each detection you can:
- **Acknowledge**: you have seen it and are dealing with it.
- **Suppress**: hide it, for example a known false positive. Suppressed items stay searchable under **Suppressed**.

## Inside an incident

Select **Open incident** to see the full story.

![Incident page with summary, attack chain and response panel](images/incident.png)

### The summary

Every incident opens with three plain-language lines:

- **What happened**: severity, rule and when.
- **Why it is risky**: the reason and its evidence. Select an evidence chip to jump to the event; hover over it to read the full value.
- **What to do next**: the recommended response, as a button.

The header shows the incident's **status**, **owner**, the **agent**, the time it was **first seen**, and an **SLA** countdown: how long you have to acknowledge it at this severity.

### Attack chain

The **Attack chain** tab draws the steps that led to the detection, left to right: the untrusted input or prompt, the tool calls and commands it caused, the files and secrets touched, and the network destinations reached.

- Use **Highlight from** and **to** to trace the path between any two steps.
- Drag the slider to watch the chain build up step by step.
- Hover over a node to see its full name.
- **Export SVG** or **Export PNG** to add the chain to a report or ticket.

### Session replay and timeline

**Session replay** steps through the agent session in order, with the time gaps between steps, so you can see the context of each action. **Timeline** lists every event of the session.

### Respond

The **Response** panel lists what you can do from this device:

| Action | Effect |
|---|---|
| **Kill session** | Stops the agent session and blocks that agent type for a short time. See [Kill switch](04-control-actions.md#stop-a-session-with-the-kill-switch). |
| **Block destination** | Stops agents connecting to the destination the data went to. Shown when the incident involves an outbound destination. You give a reason; the action is audited. |
| **Mark as expected** | Marks this credential-to-destination pattern as expected for this agent, so it does not alert again for 30 days. You give a reason; the action is audited. |
| **Open in replay** | Jumps to this moment in the session replay. |
| **Change status** | Moves the incident through its life cycle: **New**, **Investigating**, **Contained**, **Resolved** or **False positive**. |

**Not available on this device** lists responses that need components this device does not have, such as isolating the device (needs the privileged endpoint sensor) or creating a ticket (needs a ticketing connector), so you know what an organisation-wide deployment adds.

## A good investigation routine

1. **Start from Home or Incidents**, highest severity first.
2. **Read the three lines.** Most incidents are clear from *why it is risky* and its evidence.
3. **Check the attack chain** to see where the risky action came from. An action caused by untrusted content (a web page, a tool result) is more serious than one the developer asked for.
4. **Decide**: respond (kill, block), **Mark as expected**, or acknowledge and keep watching.
5. **Record**: change the status and add a note. Responses such as kill, block and mark as expected are written to the audit log with your reason. Export the incident as a Markdown summary for a ticket or report.
