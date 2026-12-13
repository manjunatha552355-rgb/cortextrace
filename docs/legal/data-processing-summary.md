# Data processing summary (template)

> Template, not legal advice. A record of processing in the spirit of GDPR Article 30, with India DPDP Act 2023 and California CCPA/CPRA notes. The deployer completes the `[BRACKETED]` fields. See [README.md](README.md).

## 1. Roles

| Party | Role |
|---|---|
| [ORGANISATION] | Controller (GDPR) / data fiduciary (DPDP) / business (CCPA) |
| Cortextrace project | Software supplier only. Receives no data. Not a processor |
| [HOST/SIEM/MDM/IdP/chat vendors] | Processors (GDPR) / data processors (DPDP) / service providers (CCPA); sign a data processing agreement |

## 2. Categories and flows

| Data | Source | Purpose | Subjects | Recipients | Retention (config key) |
|---|---|---|---|---|---|
| Agent process names, command lines (redacted) | Device | Security monitoring | Employees, contractors | IT security | `retention.days` (30) |
| Commands, tool and MCP calls (redacted) | Agent hooks | Gate decisions, alerts | same | same | `retention.days` |
| File paths and sizes (no contents) | Workspace watcher | Mass-change detection | same | same | `retention.days` |
| Remote address, port (no payloads) | Connection table | Exfiltration detection | same | same | `retention.days` |
| Prompt and tool-output text (redacted, optional) | Agents | Incident replay | same | Incident responders | `replay.content_retention_days` (30) |
| Agent inventory, MCP server names | Config scan | Inventory | same | IT security | `retention.days` |
| Audit log | Engine | Accountability | Admins, users | Auditors | `audit.retention_years` (7) |
| Consent records | Consent screen | Evidence | Users | Compliance | `consent.record_retention_years` (7) |
| Device id (random UUID), user name, role | Fleet enrolment | Administration | Users | Fleet admins | Enrolment plus [N] days |
| Backups (encrypted) | Fleet server | Recovery | all above | Backup admins | `backup.keep_days` (30) |

Special categories: none are sought. Redaction removes secrets before storage. If prompts are captured they could incidentally contain personal data; this is why content capture is optional and off by default.

## 3. Transfers

Stored in [REGION]. Onward transfers: [LIST AND MECHANISM]. Default configuration makes no outbound connection.

## 4. Security measures

Redaction before storage; owner-only file modes; encrypted backups with role separation; hash-chained audit log with external anchoring option; signed fleet policy bundles; role-based access; legal holds; documented threat model ([docs/THREAT_MODEL.md](../THREAT_MODEL.md)); key rotation; restore drills.

## 5. Risk assessment

[Attach your DPIA / risk assessment. Suggested points: proportionality of monitoring, alternatives considered, effect on workers, safeguards (no content by default, restricted viewers, human review).]

## 6. Rights handling

Access and export: JSONL/CSV export from the app and fleet console. Deletion: retention runs and legal-hold-aware deletion. Correction: not applicable to machine-observed events; a statement can be attached. Contact: [CONTACT]. Target response: [30] days.

## 7. Jurisdiction notes

- **GDPR/UK GDPR:** keep this record; run a DPIA for systematic monitoring (Art. 35); inform workers (Art. 13/14); check national employment law and works-council rules.
- **India DPDP Act 2023 and Rules:** give a notice describing the data and purpose, state how to withdraw and how to complain to the Board, keep reasonable security safeguards, erase data when the purpose ends (subject to retention duties), report breaches to the Board and affected persons, and provide a grievance contact. Significant Data Fiduciaries have extra duties (DPO in India, audit, impact assessment).
- **California CCPA/CPRA:** give a notice at collection to employees and contractors, list categories, purposes and retention, treat device and network identifiers as personal information, honour know/delete/correct and limit-use requests, and keep service-provider contracts.
- **Other places:** check local employee-monitoring and communications-interception rules before enabling content capture.
