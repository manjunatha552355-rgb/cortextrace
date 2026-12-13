# Outbound redaction and credential-exposure correlation

## Redaction

Request and response bodies that pass through the egress proxy are checked before they leave the device:

- **Secrets:** the formats in `src/core/redact.ts` (cloud and API keys, tokens, private keys, JWTs, URL credentials) plus any value the broker delivered to the session.
- **Personal data:** email, phone (E.164 and Indian mobile), Aadhaar (12 digits, Verhoeff checksum), PAN, payment cards (Luhn), IBAN (mod 97), IPv4 and IPv6 addresses, and your own regexes or keywords (`redaction.custom`, the same RE2-subset check as gate policies).
- Each hit becomes `[REDACTED:aws_access_key:3f9a]`: the type and four hex characters of an HMAC under a random per-session key. The same value always gets the same placeholder inside a session; the placeholder reveals nothing across sessions.
- **Modes** per detector (`redaction.detectors.NAME`): `redact` (default), `block` (the whole request is refused with 403) and `log_only` (the value is kept and the hit recorded).
- **Reversible mode** (`redaction.reversible`, default on): placeholders in responses, including streamed ones, are restored before the agent sees them, so tools keep working. Values are held in session memory only and die with the session.
- **Bodies:** gzip, deflate and brotli are decoded up to 10 MB. Binary types pass untouched. Above 10 MB, identity bodies are redacted per chunk with a carry-over buffer (a key split across chunks is still caught); compressed bodies follow `redaction.oversize` (`block`, `pass`, or `auto`: currently `pass`, because data classification arrives with M3).
- **Record:** the `redaction_applied` event (detector, count, destination, mode, direction, placeholder ids) and the Redaction log in the Secrets screen. Never the value. `GET /api/v2/redactions` and `POST /api/v2/redaction/test` (settings test box; stores nothing).

### What is covered

Every proxied plain-HTTP request, and HTTPS requests to the hosts in `redaction.hosts` for sessions started with `cortextrace run --intercept`. Other HTTPS traffic is a CONNECT tunnel the proxy cannot read (certificate-pinning agents keep working); it is still correlated (below) but not redacted. Agents that ignore proxy settings are not covered until the privileged sensor.

### TLS interception is opt-in and narrow

- A per-device CA is created the first time you use `--intercept`. Its key is sealed with the OS keychain (Electron `safeStorage`); with the Linux `basic_text` backend or a headless engine it is a user-only file and the UI warns.
- The CA carries X.509 **Name Constraints**: only the hosts in `redaction.hosts` can be certified, so it cannot mint a certificate for any other site even if the key leaks. Leaves are made in memory, per host, and refuse any other name.
- Only the child started with `--intercept` trusts it (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`). Nothing is installed system-wide. **Delete CA key** (Secrets > Redaction) or uninstalling removes it.

## Credential exposure and egress correlation

"Secret touched" sources: reads of credential files (`.env*`, `~/.aws/credentials`, `~/.ssh/*`, `*.pem`, keychains: the v1 credential rules), broker issues, redaction hits and environment dumps (`env`, `printenv`, `set`, `export -p`, `Get-ChildItem env:`). "Egress" sources: proxy requests, the network collector, `git push` and package publishes.

Facts are linked inside `egress.correlation_window_s` (300 s) by session, by agent type (hook sessions and `cortextrace run` sessions have different ids) and by process tree, so splitting egress across processes does not help.

Score (0 to 100): 40 for a touch followed by egress; +30 for a destination never seen on this device; +10 for a request that carries a body (or an opaque tunnel); +5 or +15 for 4 KB or 64 KB sent; +10 for an environment dump or a redaction hit; +10 for a git push or publish; minus 60 when the destination is the vendor's official API for the key type (an AWS key to `*.amazonaws.com`, a GitHub token to `github.com`, and so on) or you marked it as expected. Below 60 nothing is raised.

- At or above `egress.block_threshold` (80) with proxy coverage: the request is blocked before anything is forwarded and a CRITICAL `exfil_correlation` detection is raised. Otherwise HIGH.
- A learning period (`egress.correlation_learn_days`, 7, started by the first correlation check) raises HIGH instead of blocking, labelled "would have been blocked".
- Actions on the alert card (Secrets > Exposure): **Block destination** (an audited deny rule for every agent), **Kill session**, **Mark as expected** (a 30-day exception for that secret and destination, audited) and a pointer to rotate the credential.
- The detection carries `secret_event_id`, `egress_event_id`, `delta_s`, `destination`, `reputation`, `bytes_out` and `score` as typed `details` of a `security_detection` event. The v1 heuristic `sequence.secret_access_then_egress` still runs.

Threat intelligence, data classification and the approved-LLM endpoint list feed the score from M3 on.

## Configuration

| Key | Default |
|---|---|
| `features.redaction`, `redaction.enabled` | true |
| `redaction.detectors.NAME` | `redact` |
| `redaction.custom[]` | none (`name`, `regex`, `mode`) |
| `redaction.reversible` | true |
| `redaction.mask_style` | `typed_hash` |
| `redaction.hosts` | nine LLM API hosts |
| `redaction.oversize` | `auto` |
| `egress.correlation_window_s` | 300 |
| `egress.block_threshold` | 80 |
| `egress.correlation_learn_days` | 7 |

Weakening any of these (turning detectors off or down, removing hosts, shortening the window, raising the threshold, longer learning) needs the admin role and a reason.
