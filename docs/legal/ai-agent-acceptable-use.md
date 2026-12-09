# Acceptable use of AI agents (template)

> Template, not legal advice. Adapt to your organisation. See [README.md](README.md).

**Purpose:** AI coding agents are powerful and can act quickly and wrongly. This policy keeps work safe, and explains what Cortextrace does about it.

## You may

- Use approved agents ([LIST]) on [ORGANISATION] devices for work tasks.
- Let agents read and change files in the project you are working on, and run the commands the project needs.
- Add agent integrations and MCP servers from the approved list ([LINK]); ask [CONTACT] to add others.

## You must

- Stay responsible for what the agent does in your name. Read changes before you merge or deploy them.
- Keep secrets out of prompts, files the agent can read, and shared sessions. Use the secret manager.
- Treat content an agent fetches from the web, issues, documents or tool output as untrusted: it can contain hidden instructions.
- Report suspected leaks, malicious packages, or unexpected agent behaviour to [SECURITY CONTACT] immediately.
- Respect licences and data rules: do not give agents customer or personal data unless the project is approved for it.

## You must not

- Switch off, bypass, or tamper with Cortextrace, its hooks, the gate or the audit log. Changes to protection are recorded and need a reason. Withdrawing consent is allowed by law and is handled as described in the [monitoring notice](monitoring-consent-notice.md).
- Run agents with credentials broader than the task needs, on production systems, or on devices that are not enrolled.
- Install unvetted agents, plugins or MCP servers; use agents to attack, scrape or access systems you are not authorised to.
- Use agent output to make employment decisions about people without human review.

## What Cortextrace does

It records agent actions as described in the [monitoring notice](monitoring-consent-notice.md), redacts secrets, may hold or block risky actions (deleting many files, sending secrets out, installing a newly published package, running a command taken from untrusted input) and raises alerts. A held action shows why and who can approve it.

## Breaches

A breach is handled fairly: an alert is reviewed by a person, you can explain, and consequences follow [DISCIPLINARY PROCESS]. Accidental, quickly reported incidents are treated as learning.

## Review

This policy is reviewed every [12] months and when the notice changes.
