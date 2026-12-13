# Privacy notice (template)

> Template, not legal advice. Adapt every `[BRACKETED]` field. See [README.md](README.md). Written in the style of GDPR Articles 13 and 14, with notes for India's Digital Personal Data Protection Act 2023 (DPDP) and California's CCPA/CPRA.

**Version:** [VERSION] **Date:** [DATE]

## 1. Who we are

Controller / data fiduciary: [ORGANISATION], [ADDRESS]. Contact for privacy: [EMAIL]. DPO / grievance officer: [NAME, EMAIL]. EU/UK representative if required: [NAME, ADDRESS].

## 2. If you only run Cortextrace for yourself

Cortextrace is local-first. With default settings nothing leaves your device and no account is needed. The project maintainers receive no data, no telemetry and no crash reports. The rest of this notice applies when an organisation deploys Cortextrace for other people.

## 3. What we process, why and on what basis

| Purpose | Data | Basis (GDPR) | Basis (DPDP) | Retention |
|---|---|---|---|---|
| Detect and stop risky AI agent actions | Agent process names and command lines, commands and tool calls, file paths and sizes, network addresses, installed agent inventory (secrets redacted) | Legitimate interests (Art. 6(1)(f)), or consent | Legitimate use for employment / security, or consent | [30] days |
| Investigate incidents (optional) | Redacted prompt and tool-output text | Consent (Art. 6(1)(a)) | Consent | [30] days |
| Accountability | Audit log of settings, consent and protection changes | Legitimate interests; legal obligation where applicable | Legitimate use | [7] years |
| Prove consent | Notice version, your choice, device signature, time | Legal obligation / legitimate interests | Consent record | [7] years after end of relationship |
| Fleet administration (if enabled) | Device id (random), user name, role, device health | Legitimate interests | Legitimate use | While enrolled plus [N] days |

We have assessed our legitimate interests against your rights: [SUMMARY OF BALANCING TEST / DPIA REFERENCE]. [ADAPT]

## 4. Where the data comes from

Directly from your device and from the agents running on it. If an identity provider is connected, your name, email, group and manager are read from it. We do not collect from third parties otherwise.

## 5. Who receives it

Authorised staff in [ROLES]. Processors: [LIST: cloud host, SIEM, ticketing, chat, MDM]. We never sell or share it for advertising. We disclose to authorities only where the law requires it.

## 6. International transfers

Stored in: [REGION]. Where data moves outside your country: [MECHANISM, e.g. EU Standard Contractual Clauses, UK IDTA, adequacy decision; for India, transfers are permitted except to countries the Government restricts by notification]. Copy available on request.

## 7. Security

Secrets are redacted before storage; local files are created owner-only; the audit log is hash-chained and tamper-evident; fleet traffic is signed and encrypted; backups are encrypted. See [docs/THREAT_MODEL.md](../THREAT_MODEL.md). We tell affected people and the regulator about breaches as the law requires (GDPR: within 72 hours to the authority; DPDP: to the Board and affected people as the Rules provide).

## 8. Your rights

- **GDPR/UK:** access, rectification, erasure, restriction, portability, objection (including to legitimate-interest processing), withdraw consent, no solely automated decisions with legal effect (alerts are reviewed by a person), complain to your supervisory authority.
- **India (DPDP):** access a summary of your data and processing, correction and erasure, grievance redressal, nominate another person, withdraw consent, complain to the Data Protection Board after using our grievance process first. Children: we do not knowingly monitor children; where a deployer does, verifiable parental consent is its duty.
- **California (CCPA/CPRA):** right to know, delete, correct, and to limit use of sensitive personal information. We do not sell or share personal information for cross-context behavioural advertising. We do not discriminate for using your rights. Authorised agents may act for you. Employee, applicant and contractor data is covered by the CCPA.

How to use them: [CONTACT, FORM]. We respond within [30] days (GDPR one month, extendable; CCPA 45 days).

## 9. Automated decisions

The gate can automatically hold or block an agent action by rule. It does not decide anything about your employment. People review alerts before any action about you.

## 10. Changes

We will update this notice and show material changes in the app. Earlier versions are kept.
