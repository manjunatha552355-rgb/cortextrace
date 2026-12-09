# Legal templates

> **These are templates, not legal advice.** Cortextrace is free, open-source software (Apache-2.0) offered without warranty. The documents in this folder are starting points written by the project's engineers. They are **not** reviewed by a lawyer, they are **not** specific to any country, state or employer, and they do **not** make you compliant with any law by themselves.
>
> **The deployer adapts them.** Whoever installs Cortextrace for other people (an employer, a school, a contractor, a managed service provider) is the one who decides why and how monitoring happens. That deployer is the "controller" or "data fiduciary" and is responsible for choosing a lawful basis, for adapting these texts to local law and to its own configuration, for having them reviewed if it needs assurance, and for giving them to the people being monitored. If you run Cortextrace only for yourself on your own machine, none of this is required.

## What is here

| File | Use it to |
|---|---|
| [monitoring-consent-notice.md](monitoring-consent-notice.md) | Tell employees and users what is recorded, why, for how long, who sees it, their rights, and how to withdraw. The in-app notice follows the same structure. |
| [privacy-notice.md](privacy-notice.md) | Publish a general privacy notice (GDPR Art. 13/14 style, with India DPDP Act 2023 and California CCPA/CPRA notes). |
| [data-processing-summary.md](data-processing-summary.md) | Record what data is processed, the purposes, recipients, transfers, retention and safeguards (an Art. 30-style record). |
| [byod-notice.md](byod-notice.md) | Cover personally owned devices that carry a work profile. |
| [ai-agent-acceptable-use.md](ai-agent-acceptable-use.md) | Set the rules for people who run AI coding agents on monitored devices. |
| [../../SECURITY.md](../../SECURITY.md) | Vulnerability disclosure policy for Cortextrace itself. |

## How the in-app notice relates to these files

The app builds its notice from the live configuration (`src/governance/notice.ts`), so the list of what is collected always matches what is switched on. The built-in English text is the **default template**. A managed fleet replaces it with the deployer's own text through the signed policy bundle. The app marks the default as a template and tells the reader that the organisation should adapt it. The wording in `monitoring-consent-notice.md` is the longer form of the same text.

## Before you roll out to other people: checklist

1. Decide your lawful basis for each category (consent, legitimate interest, employment, legal obligation) under the law that applies to you. Different places differ, and in some places employee consent is not treated as freely given.
2. Fill in every `[BRACKETED]` field in the templates (organisation, contact, region, retention, who sees data).
3. Make the settings match the text: `consent.organisation`, `consent.grievance_contact`, `consent.storage_region`, `consent.device_mode`, `retention.days`, `audit.retention_years`, `consent.record_retention_years`.
4. Translate the notice into the languages your people read. The app ships English, Hindi and Kannada for the consent screen. Have a native speaker check any translation.
5. Consult worker representatives or a works council where the law or your culture requires it.
6. Keep a dated copy of each version you publish. The app stores signed consent records with the notice version hash.
