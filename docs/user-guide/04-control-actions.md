# 4. Control actions before they run

[Guide home](README.md) · Previous: [3. Investigate incidents](03-investigate-incidents.md) · Next: [5. Protect secrets, network and supply chain](05-protect.md)

Monitoring tells you what happened. The **gate** decides what is *allowed* to happen: it checks an agent's action **before it runs** and can allow it, deny it, or hold it for your decision.

## Choose a gate mode

| Mode | What happens to a risky action | Use when |
|---|---|---|
| **Observe** (default for personal devices) | Runs. CortexTrace records what it *would* have decided. | You are starting out and want to see what the gate would do first. |
| **Ask on risky** (recommended) | An action with a High or Critical finding waits for your approval. | Daily use: safe actions flow, risky ones need a person. |
| **Enforce** | Critical actions are denied; risky High and Medium actions wait for approval. | Sensitive projects and managed devices. |

Change the mode in **Settings** (the **Turn on** action on Home takes you there).

**Where the gate applies.** Agents with pre-execution hooks wait for the decision: Claude Code, Codex and Cursor (commands, file access, MCP calls and, for Claude Code and Codex, web fetches). Your own agents can ask through the SDK or the local API. Network access through `cortextrace run` is covered by [egress control](05-protect.md#egress-control-where-agents-may-connect).

**If CortexTrace is not running.** In *Observe* mode agent actions run as normal. In *Ask on risky* and *Enforce* modes, risky actions are blocked until CortexTrace is back; read-only actions still run.

## Answer an approval request

![Approval dialog showing the agent, the action, why it was held and the decision buttons](images/gate-modal.png)

When an action is held, CortexTrace shows a dialog and a system notification. The dialog shows the agent, the severity, the exact action, **Why held?** and how long until it is decided automatically.

| Button | Effect | You must |
|---|---|---|
| **Allow once** | The action runs this time. | Give a reason for High and Critical actions. Critical actions also need a second confirmation. |
| **Allow always for this agent** | The action runs, and identical actions from this agent are allowed for a set time. | Not offered for High or Critical actions. |
| **Deny** | The action is blocked; the agent is told why. | Give a reason. |
| **Deny and kill session** | Blocks the action and stops the whole session. | Give a reason. |

If nobody answers in time, the request is **denied** by default. Agents can ask, but they can never approve their own actions.

**On a company-managed device** your approvers can also decide in the web console, or in Slack or Teams for low-risk actions. You can usually approve only low-risk actions yourself. An approver may ask you a question first: it appears on the request, the countdown waits up to 10 minutes, and you answer it there.

**The Approvals page** lists every request waiting for a decision with full context: the policy that asked, the risk, similar past decisions and recent session activity. It is built for speed: **J** and **K** move between requests, **A** approves, **D** denies, **X** selects, and **?** shows all shortcuts. Several identical Low requests can be decided together.

**Protection against approval fatigue.** If an agent repeats the same request too many times in a short window, CortexTrace denies it and raises a High alert, so a looping agent cannot wear you down into clicking *Allow*.

**Gate decisions** keeps the record of every decision: what was asked, the rule or policy, the decision, who made it and what the gate *would* have decided in observe mode.

## Write a gate policy

Built-in rules cover common risks. **Gate policies** let you add your own rules for your projects, without code.

1. Open **Gate policies** and use the **Policy builder**, or start from **Templates**.
2. Describe the rule: *When* an agent (or any agent) *does* an action (run a command, write, read or delete a file, connect to a host, call an MCP tool, install a package, request a secret, push to git, drive a browser) *on a target matching* a pattern.
3. Add conditions if needed, then choose the decision: **Allow**, **Ask** (with approvers) or **Deny**.
4. **Test** it against past actions to see what it would have matched.
5. Save it in **dry run** first. It never blocks; it records what it would have decided.
6. When you are confident, **promote** it to **enforce**.

The builder writes the policy as YAML as you go, so it can also be kept in version control. On a company-managed device the gate settings and policies show **Managed by your organisation**: you can read and test them, and your security team changes them in the web console. Elsewhere, making a policy less strict (leaving enforce, a weaker decision, removing it) needs the admin role and a reason, and every change is audited.

**Detection policies** work the same way for alerts rather than blocking: observe, alert, or require approval. **Rules and coverage** lists the 39 built-in rules, the attack techniques they cover, and lets an admin turn individual rules off (audited).

## Stop a session with the kill switch

Use **Kill session** on a session page, an incident, or **Deny and kill session** in an approval. CortexTrace then, in order:

1. records the kill in the audit log;
2. marks the session killed, so the gate denies anything else it asks;
3. revokes its network proxy credential and any open connections through it;
4. blocks that agent type from starting a new session for 15 minutes;
5. ends the agent's process tree.

If CortexTrace only knows the session through hooks and cannot match a process, the kill still blocks every further action at the gate.
