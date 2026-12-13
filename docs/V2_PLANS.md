# v2 milestone plans

File-level plans written before each milestone is built. Decisions taken while planning are recorded in [V2_DECISIONS.md](V2_DECISIONS.md). M1 and M2a plans were agreed with the owner in conversation; their summaries are in V2_PROGRESS.md.

## M2b: Secrets and outbound data (items 8, 5, 6, 7) — branch `v2/m2b`

**Builds on:** the M2a gate (every secret request passes it as `secret_request`), the egress proxy, and `redact.ts`.

### 8. Outbound redaction: `src/egress/redact-proxy.ts`, `src/core/pii.ts`, `src/egress/ca.ts`
- **New PII detectors in `pii.ts`:**
  - email
  - phone: E.164 and Indian mobile formats
  - Aadhaar: 12 digits, Verhoeff checksum
  - PAN: `AAAAA9999A`
  - card numbers: Luhn
  - IBAN: mod-97
  - IPv4 and IPv6 addresses
- **Modes:**
  - each detector, and each custom regex/keyword, is set to `redact`, `block` or `log_only`;
  - custom regexes use the same RE2-subset check as gate policies.
- **Placeholders:** `[REDACTED:type:hash4]`. The hash is an HMAC under a per-session key, so the same value always gets the same placeholder within a session.
- **Reversible mode:** placeholders in responses are restored before the agent sees them, including in SSE/chunked responses (carry-over buffer). Values are kept in session memory only. **Default off** until its streaming tests pass (M2-D8).
- **Opt-in TLS interception:**
  - `ca.ts` makes a per-device CA with `@peculiar/x509` (M2-D9).
  - The CA carries **X.509 Name Constraints** (permitted DNS subtrees = the LLM/redaction host allowlist), so it cannot mint certificates for any other host.
  - Leaf certificates are issued on demand for allowed hosts only.
  - **Where the CA key is kept:**
    - Desktop: Electron `safeStorage`.
    - Linux with the `basic_text` backend: the ACL'd 0600 file instead, with a visible warning (owner rule).
    - Headless: the ACL'd 0600 file.
  - Only children launched by `cortextrace run --intercept` trust the CA (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`). Nothing is installed system-wide.
- **Bodies:** gzip/deflate/brotli are decoded up to 10 MB. Above that, `redaction.oversize` decides (default `block` when the target is classified restricted, else `pass`). Streamed request bodies are redacted per chunk with a carry-over buffer.
- **Records:**
  - event `redaction_applied`, carrying detector, count, destination and placeholder ids, never the value;
  - read route `GET /api/v2/redactions`; IPC `redaction.test`;
  - UI: redaction log, detector settings with a live test box, developer toast.
- **Tests:**
  - 500-sample fake corpus fully redacted;
  - Aadhaar shows no false hits on random 12-digit numbers;
  - a key split across chunks is still caught;
  - bench: under 5 ms p95 at 32 KB;
  - Name Constraints refuse leaves for other hosts.

### 5. Secrets broker: `src/broker/broker.ts`
- **Tables:**
  - `secret_refs`: ref_id, vault_id, path, scope agents/users, purpose, max TTL;
  - `issued_tokens`: fingerprint = first 8 hex characters of SHA-256 (no values, ever).
- **Delivery:** `cortextrace run --secret NAME=ref:x -- cmd`.
  - The request passes the gate as `secret_request` (HIGH by default: it is held in ask/enforce modes).
  - The value is injected into the child's environment only, registered with redaction (item 8) and correlation (item 7), and revoked at TTL, session end or kill.
- **Caller check:** `POST /api/v2/broker/request` requires **the per-session proxy credential and** a matching caller PID. The TCP peer is mapped to a pid through the OS probe, which must sit in the session's process tree (owner rule M2-A2).
- **Revocation and limits:**
  - Dynamic credentials (Vault database and AWS engines, AWS STS, GitHub App installation tokens) are minted and revoked.
  - Static secrets are a TTL "lease" that stops further delivery, labelled **"lease only, not revocable"** in the UI (owner rule).
  - THREAT_MODEL states that injected environment values are readable by other same-user processes (owner rule).
- **Raw-key scan:** names of keys plus a hash prefix in agent configs and environment become MEDIUM findings with a Migrate action.
- **Buffers:** values stay in Buffers and are zeroed after delivery. JS strings cannot be zeroed; the child's environment string is the documented exception.
- **UI:** Secrets page (references, scope, TTL, last used, "lease only" label), request prompt, live tokens panel with countdown and Revoke now, usage timeline, raw-key findings.
- **Tests:**
  - issue and automatic revoke within 1 s of TTL;
  - a killed session's token fails;
  - a scan of SQLite and the logs after the suite finds zero secret values;
  - a spoofed caller pid is refused, and so is a missing or wrong session credential.

### 6. Vault connectors: `src/broker/connectors/*.ts`
- **Interface:** `VaultConnector { test, read, mintDynamic?, revoke, list? }`, written as thin `fetch` clients.
- **Launch set:**
  - HashiCorp Vault: token, AppRole, Kubernetes auth; KV v2, database and AWS engines
  - AWS Secrets Manager and STS: SigV4 written by hand, tested against AWS's published signing test vectors (M2-D10)
  - Azure Key Vault: client credentials or managed identity
  - Google Secret Manager: service-account JWT or metadata server
  - 1Password Connect
  - OS keychain: macOS `security`, Windows PasswordVault via PowerShell, Linux `secret-tool`
- **Connector credentials:** stored with `safeStorage` (desktop) or the ACL'd 0600 file (headless); the `vaults` table holds settings without secrets.
- **Behaviour:** health check every 5 minutes, raising an integration alert; backoff and request coalescing; least-privilege templates per vault in `docs/BROKER.md`; a warning when a connection test shows wider access than needed.
- **Tests:** contract tests with a fake HTTP server per connector (recorded request and response shapes). Vault dev-server and LocalStack contract tests are skipped when not running and listed in V2_MANUAL_CHECKS. A failing connector never blocks gate decisions.

### 7. Credential exposure and egress correlation: `src/detection/correlation.ts`
- **Extends** the v1 `sequence.secret_access_then_egress` heuristic.
- **"Secret touched" sources:** secret paths, broker issues, redaction hits, environment dumps (`env`, `printenv`, `set`, `Get-ChildItem env:`).
- **"Egress" sources:** proxy requests, the network collector, git push, package publish.
- **Window:** per session and process tree (`egress.correlation_window_s`, default 300 s).
- **Score:**
  - destination novelty (first seen for this device);
  - payload size;
  - whether the destination is a vendor-default exception for the key type, e.g. AWS key → `*.amazonaws.com`;
  - classification, threat intel and LLM-endpoint inputs plug in with M3.
- **Blocking:** at 80 or above with proxy coverage, the proxy blocks synchronously and raises CRITICAL; otherwise HIGH. A 7-day learning period comes first.
- **Detection `exfil_correlation`:** carries secret_event_id, egress_event_id, delta_s, destination, reputation and bytes_out.
- **IPC:** `destination.block`; `detection.mark_expected` creates a 30-day scoped exception, audited.
- **UI:** alert card with a mini timeline and the actions Block destination, Rotate credential, Kill session, Mark expected.
- **Tests:**
  - reading `.env` then POSTing to a new domain is blocked within the window;
  - an AWS key going to `*.amazonaws.com` is not blocked;
  - under 1 false positive per 1,000 synthetic benign sessions.

### Decisions for M2b (taken by the agent, logged)
| # | Decision | Rationale |
|---|---|---|
| M2b-1 | `secret_request` is HIGH by default: held in ask/enforce, recorded in observe | a secret is the most sensitive thing an agent can ask for; observe mode still never blocks |
| M2b-2 | Interception is per run (`cortextrace run --intercept`), never global | spec: no system-wide interception in user mode |
| M2b-3 | Connector contract tests use local fake servers with recorded shapes; real-service checks go to V2_MANUAL_CHECKS | no Docker or cloud credentials here |
| M2b-4 | The CA private key never leaves the main process; leaves are generated in memory and cached per host for the CA's lifetime | minimise exposure |
| M2b-5 | `@peculiar/x509` is bundled only into the main process (not the renderer); license MIT | approved dependency (M2-D9) |
