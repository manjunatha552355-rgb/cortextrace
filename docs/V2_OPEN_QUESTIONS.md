# v2 open questions

Ambiguities, deviations from `docs/V2_SPEC.md`, and blockers, logged instead of guessed. Each has a current behaviour and a decision owner.

## M1 Foundations

All M1 questions are decided.

| # | Topic | Spec says | Decision and current behaviour |
|---|---|---|---|
| Q1 | Configuration file format | one `config.yaml` | **Decided** (D2). `config.json` kept; new keys namespaced (`api.*`, `audit.*`). A YAML parser comes in M2 with policy-as-code (item 2) |
| Q2 | OTLP body limit | "1 MB body limit" (item 34) | **Decided.** 8 MB on the wire for OTLP only; hooks and JSON events 1 MB. OTLP accepts `gzip` and `deflate`, with decompressed output capped at 32 MB (zip-bomb guard). Beyond either limit: 413. Other routes refuse any `Content-Encoding` (415) |
| Q3 | Rate limits "per source process" | item 34 | **Decided.** Per-router limits (`tcp:ingest`, `socket:read`, …) for M1. Per-session limits come with the gate in M2 |
| Q4 | Peer-credential checks on the socket | `SO_PEERCRED` / `LOCAL_PEERCRED`, named-pipe ACL | **Decided.** The bearer token is the control. ADR-1 (no native modules) holds for the core. Native peer-credential checks move to the `sensor/` package in M8. THREAT_MODEL states that on Windows the default pipe DACL lets other local users open the pipe, so the token is the only gate |
| Q5 | `control.token` readable by same-user processes | control API only from Electron IPC or the fleet server | **Decided.** Accepted. The control token is new each run, user-only (0600), deleted on stop, on process exit and at the next start. M4 fleet control replaces it |
| Q6 | Audit categories | item 80 lists six | **Decided.** `system` confirmed as a seventh category for audited actions that are not governance changes |
| Q7 | Audit retention deletion | scheduled job after `audit.retention_years`, itself audited | **Decided.** Designed in M4: delete a prefix and record a signed "retention cut" entry whose anchor replaces the genesis hash. Until then entries are kept (the triggers block DELETE) |
| Q8 | Local signing of chain heads | "signed every 5 minutes with the tenant audit key" | **Decided** (D3). Deferred to M4. Local anchors are unsigned; the optional remote receiver signs with KMS |
| Q9 | Fleet-locked settings | lock icon, "Managed by your organisation" | **Decided** (D3). Deferred to M4 |
| Q10 | Admin role in personal mode | weakening needs the `admin` role | **Decided.** The person at the desktop (and the CLI user) counts as admin; real RBAC in M4 (item 19) |
| Q11 | `anchor_interval_s` changes | — | **Decided.** A change applies after restart; Settings › Security says "applies after restart" next to the field |
| Q12 | Pinning the receiver public key | — | **Decided.** Pinning is mandatory whenever `audit.remote_anchor_url` is set: `audit.remote_anchor_key_sha256` holds the SHA-256 fingerprint (DER SubjectPublicKeyInfo) printed by `scripts/provision.ts`, and the config refuses a URL without it. The key is never fetched and trusted at verify time. A new key is trusted only through a rotation record signed by an already-trusted key (`scripts/rotate-key.ts`, `GET /v1/keys`) |
| Q13 | Remote receiver device ids | — | **Decided.** Not the host id. A random UUID is generated at first run and stored in `device.json` (`cortextrace device-id`, Settings › Security). The receiver token file must be issued for that id. M4 enrolment maps it to the issued identity |
| Q14 | TLS version for the receiver | fleet API: TLS 1.3 only | **Decided.** TLS 1.2 or newer is accepted for the anchor receiver test deployment (API Gateway). The M4 fleet server is self-hosted (item 17) and must enforce TLS 1.3 itself, not rely on a cloud front end |
| Q15 | Lambda runtime | Node 24 | **Resolved.** `nodejs24.x` is available in all regions, ap-south-1 included; kept as the default |

## Verification the owner runs (M1)

These are run by the project owner outside the agent environment.

| Check | How to run |
|---|---|
| Electronegativity scan (item 34 acceptance: zero high findings) | `npx @doyensec/electronegativity -i src/main` |
| LocalStack test of the receiver | `docker run --rm -p 4566:4566 localstack/localstack`, then `cd anchor-receiver && npm test` |
| `terraform validate` | `cd anchor-receiver/infra && terraform init && terraform validate` |
| Audit verifier at 100 million rows in under 10 minutes (dev machine at 200k rows: 194k rows/s, projected 8.6 min) | `node tests/perf/audit.bench.ts 100000000` |
