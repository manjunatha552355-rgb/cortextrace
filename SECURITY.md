# Security policy and vulnerability disclosure

Cortextrace is free, open-source software maintained without a security budget. We take reports seriously and handle them on a best-effort, good-faith basis. There is **no bug bounty**; we credit reporters.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report privately:

1. GitHub Security Advisories: "Report a vulnerability" on the repository's Security tab (preferred; it keeps the discussion private and lets us request a CVE).
2. Email: [Manjunatha@aiandmlconsultants.com](mailto:Manjunatha@aiandmlconsultants.com) with the subject "Cortextrace security".

Include the affected version and OS, reproduction steps or a proof of concept, and the impact. Do not include real personal data; use test data.

## What to expect

| Step | Target |
|---|---|
| Acknowledge your report | 3 working days |
| Initial assessment (valid, severity, affected versions) | 10 working days |
| Fix or mitigation for high and critical issues | 30 days |
| Fix for medium and low issues | next regular release |
| Public advisory | after a fix ships, or at most 90 days after the report, whichever is first; earlier if the issue is already being exploited |

We keep you informed, agree the disclosure date with you, and credit you in the advisory and release notes unless you ask us not to. Fixes ship with a GitHub Security Advisory, and a CVE where appropriate.

## Supported versions

The latest release (and the latest pre-release while a major version is in beta) receives security fixes. Older versions do not.

## Scope

In scope: the desktop app, the headless engine, the fleet server, the local API and OTLP receiver, hook installers, the console, SDKs, detection bypasses caused by a bug (not by a documented limitation), supply-chain and packaging problems, and mistakes in the shipped legal and privacy defaults that expose personal data.

Out of scope: attacks that require code execution as the same OS user (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)), missed detections for techniques listed as limitations, social engineering, denial of service by volume against a local-only service, findings from automated scanners without a working exploit, third-party dependencies (report those upstream; tell us if we should bump a version), and unsigned community builds.

## Verifying what you download

Releases are published from GitHub Actions with keyless Sigstore signatures, GitHub artifact attestations and a CycloneDX SBOM. See [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) and [docs/RELEASING.md](docs/RELEASING.md). Installers are not paid-certificate signed; see the Costs section of the [README](README.md) for what that means on Windows and macOS.

## Safe harbour

We welcome good-faith research that respects user privacy, avoids destroying data or degrading service for others, stays within your own devices and test accounts, and gives us reasonable time to fix issues before disclosure. We will not take legal action over such research and will say so to anyone who asks. This is the maintainers' policy; it cannot bind third parties who deploy Cortextrace, so test only your own installation.

## Data protection

Reports may contain your contact details. We use them only to handle the report and keep them no longer than needed. See [docs/legal/README.md](docs/legal/README.md) for the privacy and consent templates deployers use.
