# 6. Govern and prove compliance

[Guide home](README.md) · Previous: [5. Protect secrets, network and supply chain](05-protect.md) · Next: [7. Administer CortexTrace](07-administer.md)

Security teams, auditors and regulators ask the same questions: *what did the AI agents do, who allowed it, and can you prove the record has not been changed?* This chapter shows how CortexTrace answers them.

## The audit log: a record you can verify

**Audit log** records every security-relevant action: settings changes, alert triage, approvals and denials, integrations, exports, kills, exceptions and policy changes, each with who did it, when and the reason given.

- **Tamper-evident.** Each entry includes a hash of the one before it, forming a chain. CortexTrace verifies the chain and shows *Chain verified … 0 gaps*. Any edit or deletion breaks the chain and is reported as **Critical**.
- **Remote anchors.** On its own, the chain detects accidents and casual edits. For protection against someone with full control of the device, an administrator configures a remote anchor (`audit.remote_anchor_url` in `config.json`, served by the small anchor receiver included with CortexTrace): CortexTrace periodically records the chain's latest hash, signed, somewhere the device cannot rewrite.
- **Search and filter** by subject (agent, device, person or policy) and category.
- **Export JSONL** saves the log for your own archive or SIEM.

If verification ever fails: keep the device as it is, export the log, and compare it with your backups and remote anchors.

On servers and in CI, the same checks are available from the command line: `cortextrace audit verify` and `cortextrace audit export --out audit.jsonl`.

## Reports

**Reports** produces summaries of agent activity, detections and decisions for a period, for managers and executives.

- Export as **PDF**, a **print layout (HTML)**, **PowerPoint (PPTX)** or **Markdown**, with an optional **CSV** data appendix.
- On this device, export now or write reports to a folder on a schedule. Email delivery and organisation branding come with the fleet server.
- Reports contain counts, rule names and plain-language lines only, **never** raw commands, file contents, secrets or personal data.

## Compliance evidence packs

![Compliance page mapping CortexTrace evidence to framework controls](images/compliance.png)

**Compliance** maps the evidence CortexTrace already collects to controls in five frameworks:

| Framework | Controls covered |
|---|---|
| ISO/IEC 27001:2022 Annex A | Selected controls, including asset inventory, incident management, privacy of PII, access restriction, secure authentication, information deletion, logging and monitoring |
| SOC 2 (AICPA Trust Services Criteria, Security) | Selected criteria, including CC6 and CC7 |
| EU AI Act (Regulation (EU) 2024/1689) | Record-keeping, human oversight, robustness and deployer duties |
| NIST AI Risk Management Framework 1.0 | Govern, Map, Measure, Manage |
| India Digital Personal Data Protection Act, 2023 | Selected obligations |

For each control you see **Met**, **Partial** or **Gap**, with a plain explanation, for example *"The gate runs in observe mode: actions are decided and logged but never held or blocked."* That tells you exactly what to change to close the gap.

Select **Generate evidence pack** to produce a signed package of the supporting records for your auditor.

> **Not legal advice.** The mappings show which CortexTrace records relate to a control and whether that evidence exists on this device. They are not an audit opinion or a certification. Confirm applicability and sufficiency with your auditor or counsel.

## Consent, escalation and data life cycle

These pages matter most on company-managed devices.

| Page | Purpose |
|---|---|
| **Consent** | Shows the monitoring notice and the record of consent. On a personal device, onboarding records your acknowledgement and nothing leaves the device. On a company device, collection starts only after the notice is acknowledged; withdrawing consent moves the device to a restricted mode and notifies IT. |
| **Escalations** | Events that need IT's attention: consent withdrawn, protection turned off, tampering, or a device that stopped reporting. Messages state facts (who, device, what, when, next step) without blame. |
| **Settings > Backups** | Encrypted backups of your history, audit log and settings (AES-256-GCM, with a key held by the operating system). A restore drill decrypts the latest backup and verifies the audit chain. Backups are off on personal devices until you turn them on. |
| **Settings > Privacy** | How long history is kept (retention), and what is collected. Retention never deletes audit data under a **legal hold**. |

> Legal wording and default retention periods are **templates**. Adapt them to your organisation and jurisdiction.
