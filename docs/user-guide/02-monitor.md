# 2. Monitor agent activity

[Guide home](README.md) · Previous: [1. Get started](01-get-started.md) · Next: [3. Investigate incidents](03-investigate-incidents.md)

CortexTrace answers three questions at any moment: **which agents are active, what are they doing, and is any of it risky?**

## Home: your security posture at a glance

![Home screen with posture score, top actions and summary tiles](images/home.png)

| Area | What it tells you |
|---|---|
| **Posture score** (0 to 100) | How well protected this device is right now. It is a local estimate built from open alerts, unconnected agents, gate settings and other factors. |
| **Top actions** | The changes that would raise your score most, each with the points it is worth and a button to fix it, for example **Investigate** for open alerts or **Turn on** for the gate. |
| **Summary tiles** | Open incidents by severity, approvals waiting for you, active sessions and actions blocked in the last 24 hours. Select a tile to open the matching page. |
| **Charts and lists** | Detections per day, the posture trend, the latest critical and high alerts, and newly discovered agents and MCP servers. |

Select **Customise** to choose which tiles appear.

## Live feed: everything, as it happens

The **Live feed** streams every event from every agent: commands, tool calls, file changes, network connections, approvals and detections.

- **Filter** by text, agent or minimum severity (**Low+**, **Medium+**, **High+**, **Critical+**).
- **Group by session** to read one agent conversation at a time.
- **Pause feed** to freeze the list while you read. New events are buffered (the count is shown) and appear when you resume. Scrolling down pauses the feed automatically.
- **Save view** keeps a filter set you use often.
- **Export CSV** or **Export JSON** saves exactly what is shown.

## Sessions and timeline: one agent conversation, end to end

A **session** is one run of one agent, from start to finish. Open **Sessions** and select a session to see:

- the agent, start time, duration, event count, detections and the session's **risk score** (0 to 100);
- a **timeline** of every step, filterable by **Commands**, **Files**, **Tools**, **Network** and **Security**, with text search;
- **Replay**, which steps through the session in order, so you can see what the agent saw and did before something went wrong;
- **Kill session**, **Graph** and **Export** actions.

The **Timeline** page shows the same view across all agents, so you can see what happened on the device in a given window.

### How the risk score works

Each session and each agent has a risk score from 0 (no concern) to 100. It is built from factors in ten dimensions: command, filesystem, network, credential, privilege, persistence, data access, MCP or tool, anomaly and policy. Every factor links to the event that caused it, so a score is never a black box. The **Incidents** page shows open detections grouped by these dimensions.

## Relationships: who talked to what

![Relationships graph connecting agents, sessions, tools, files, MCP servers and security events](images/graph.png)

**Relationships** draws agents, sessions, commands, files, tools, MCP servers, network endpoints and security events as a graph.

- Select a node type in the legend to show or hide it.
- Hover over a node to highlight its neighbours; select it to open its details.
- Drag to pan, scroll to zoom. Labels for less important nodes appear as you zoom in.
- Nodes with a coloured ring carry risk: the colour matches the severity.

## Inventory: what is installed and running

| Page | Shows |
|---|---|
| **Agents** | Every agent found: running now, installed, seen in the past, and whether you have marked it trusted. **Rescan installed agents** looks again. |
| **Processes** | Agent processes and the processes they started, with their command lines (secrets are redacted). |
| **MCP and tools** | Every MCP server and tool your agents use, with how often and which agents. |
| **AI inventory** and **AI providers** | The AI tools, models and provider endpoints in use on the device. |

## Activity pages

**Commands**, **Files**, **Tools** and **Network** list one kind of activity each, across all agents, with the same time range and filters. Use them to answer questions such as *"which agent changed this file?"* or *"which destinations did agents connect to today?"*.

**Activity overview** and **Analytics** show the same data as trends: events per minute, activity by agent and detection volume over time.

## Tips

- Use the **time range** selector (top right) before you search; it applies to most pages.
- Press **Ctrl K** (**⌘ K**) and type an agent or page name to jump straight to it.
- Select any agent name, session or file path in a list to open its detail page.
