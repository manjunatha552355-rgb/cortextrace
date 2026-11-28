# Compliance evidence packs (v2, item 29)

CorteXtrace maps the evidence it already collects to the controls of five frameworks and can produce a signed evidence pack for an auditor.

> **Not legal advice.** The mappings are informational. They show which CorteXtrace records relate to a control and whether that evidence exists on this device. They are not an audit opinion, a certification, or a statement that you comply with any law or standard. Confirm applicability and sufficiency with your auditor or counsel. Every mapping file states its source text version and carries `not_legal_advice: true`; a mapping without it is refused.

## Frameworks

| Id | Framework | Source text version |
|---|---|---|
| `iso27001` | ISO/IEC 27001:2022 Annex A (selected controls: A.5.9, A.5.24, A.5.34, A.8.3, A.8.5, A.8.10, A.8.15, A.8.16, A.8.20) | ISO/IEC 27001:2022 Annex A |
| `soc2` | SOC 2 Security criteria (CC3.2, CC6.1, CC6.6, CC7.1, CC7.2, CC7.3, CC8.1) | AICPA TSC 2017 (2022 revised points of focus) |
| `eu_ai_act` | EU AI Act: Art. 12 record-keeping, 14 human oversight, 15 robustness, 26(5) and 26(6) deployer duties | Regulation (EU) 2024/1689 |
| `nist_ai_rmf` | NIST AI RMF functions Govern, Map, Measure, Manage | NIST AI 100-1 (January 2023) |
| `dpdp` | India DPDP Act 2023: s.5 notice, s.6 consent and withdrawal, s.8(5) safeguards, s.8(6) breach intimation, s.8(7) erasure | Act 22 of 2023 |

Articles 12 and 14 of the EU AI Act are duties of providers of high-risk systems; Article 26 covers deployers. The pack is supporting evidence for either role, nothing more. DPDP notice and consent evidence needs the consent features (item 76); until they exist on the device those controls show as gaps.

## How a control is evaluated

A mapping is data (`src/compliance/frameworks.ts`, YAML text). Each control lists checks that name an evidence id. The engine implements the evidence checks (`src/compliance/evidence.ts`); a mapping cannot run code or SQL.

Status of a check: **met**, **partial** or **gap**, each with a one-line explanation and metrics. A control is met when all its checks are met, a gap when all are gaps, and partial otherwise. When evidence is missing because a feature was off or silent, the control is a gap and shows the date range with no evidence.

| Evidence id | Looks at |
|---|---|
| `monitoring.coverage` | collectors on, monitoring not paused, days in the period with events |
| `detection.rules` | built-in rules enabled, detections in the period |
| `alerts.handling` | alerts in the period, how many are still open, median time to acknowledge |
| `incidents.records` | alert records retained |
| `audit.integrity` | audit chain verification and anchors outside the table |
| `sessions.logs` | session logs in the period |
| `inventory.agents` | agents inventoried and classified trusted or untrusted |
| `risk.scores` | scored sessions |
| `gate.enforcement`, `gate.policies`, `policies.signed` | gate mode, enforced policies, policy version integrity and signatures |
| `approvals.records` | human approval decisions (approver pseudonymised) |
| `egress.control` | egress proxy mode and rules |
| `privacy.redaction` | prompt and output storage level |
| `retention.policy` | retention days (a mapping may set `min:` days) |
| `access.roles` | role bindings and SSO: needs managed mode (fleet console), otherwise a gap |
| `consent.records` | consent records (item 76), otherwise a gap |
| `breach.logs` | high-severity alerts and protection audit entries |

`retention.policy` without a minimum is always met (retention is always applied), so `iso27001 A.8.10` and `dpdp s.8(7)` cannot degrade; they document the setting.

## Continuous view

Open **Compliance**. Each framework card shows the share of controls met and the counts of met, partial and gap. A snapshot per control is stored daily (and whenever you open a framework), giving a 30-day trend. Gaps are listed as tasks, with the date they first appeared.

Config: `compliance.frameworks` (default all five) chooses which framework cards appear.

## Generating a pack

**Generate evidence pack** takes a framework, a period (30, 90, 180 or 365 days) and a content level:

- *Summary only*: control table, policy snapshots, audit verification, signed manifest.
- *Include underlying records*: also `records/*.json|csv` (inventory, alerts, sessions, approvals, detections by rule, gate decisions by mode, ...) and the audit extract for the period.

Packs are built in the background; a desktop notification says when one is ready. A pack is a directory under `<data dir>/compliance/packs/<id>/`:

```
README.md              cover summary, control table, disclaimer
controls.json/.csv     control-by-control status, explanations, gap date ranges
records/               (full packs) underlying records as JSON and CSV
policies/              current policy versions as YAML + index.json with SHA-256 and any stored signature
audit/verification.json  result of the audit chain verification at generation time
audit/extract.jsonl    (full packs) audit entries in the period
manifest.json          SHA-256 of every file, signed with Ed25519
```

### Verifying a pack

```
cortextrace compliance verify <pack directory or bundle.json> [--key publisher.pub.json]
```

Exit code 0 = every file matches the signed manifest and no file is missing or extra; 2 = failed. The manifest carries the signing public key; without `--key` the tool prints its fingerprint and says it was not compared with a trusted key. Give an auditor the fingerprint shown in the app (**Compliance, Evidence packs**, signing key) over a separate channel and have them pass `--key`. The signing key is created on first use at `<data dir>/compliance/evidence-signing.pem` (mode 0600).

### Privacy

- No secret values: record rows are built from allow-listed metadata columns (never prompts, commands, file contents or gate targets) and pass through the redactor as a second line. A test plants secrets in every free-text field a record can carry and asserts none reaches any pack file.
- User identifiers are pseudonymised by default (`u-` plus 12 hex of an HMAC with a per-install salt; stable within one device so an auditor can follow one person without learning who). Real names need the admin role **and a reason**, are audited under `privilege`, and the pack says so on its cover page.
- CSV cells starting with `=`, `+`, `-` or `@` are prefixed with `'` so a spreadsheet does not execute them.

## API and CLI

Read routes (API token): `GET /api/v2/compliance/frameworks`, `/{framework}/status?from&to`, `/packs`, `/packs/{id}`, `/packs/{id}/download` (a single JSON bundle, every file base64, 64 MB cap). Generating a pack is a control action, so it is available over Electron IPC, the headless control socket (`POST /api/v2/control/compliance/{framework}/packs`) and `cortextrace compliance generate <framework> [--days N] [--mode summary|full] [--reason TEXT]`, never over local HTTP.

## Community mappings

A mapping can be shipped in a signed rule pack (item 36, `compliance_mapping` items) and adds a new framework to the screen. It can never replace a built-in framework. See [MARKETPLACE.md](MARKETPLACE.md).
