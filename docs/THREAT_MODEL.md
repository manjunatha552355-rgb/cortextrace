# Threat model

## What Cortextrace protects

1. **The user's visibility into AI agents**: an accurate, tamper-evident-enough local record of what agents did.
2. **The telemetry itself**: commands, paths and (optionally) prompts are sensitive. They must not leak.
3. **The host**: Cortextrace must not become a new attack surface or a privilege-escalation path.

## Assets and trust boundaries

```mermaid
flowchart LR
  subgraph User session["Logged-in user (trust boundary)"]
    Agents[AI agents] -->|hooks: curl -H @ingest.header| API[127.0.0.1 API: ingest + read]
    Agents -->|SDK / container socket mount| SOCK[user-only socket / named pipe]
    CLI[cortextrace alerts ack] -->|control.token, headless engine only| SOCK
    Agents -->|OTLP JSON| OTLP[127.0.0.1 OTLP]
    Engine --> DB[(SQLite: events + audit chain · tokens.json · ingest.header · config.json · alerts.jsonl · audit-anchors.jsonl)]
    Renderer -->|allow-listed, zod-validated IPC = control path| Engine
  end
  Engine -. opt-in only: signed anchors .-> RX[Remote anchor receiver: KMS + S3 Object Lock]
  Browser[Web pages in any browser] -. blocked: Origin/Host checks, JSON-only .-> API
  LAN[Other hosts] -. not reachable: loopback bind .-> API
  Engine -. opt-in only .-> Webhook[Webhook / OTLP export]
```

## Adversaries and mitigations

| # | Adversary / scenario | Risk | Mitigation | Residual |
|---|---|---|---|---|
| T1 | Remote network attacker | reach the API | binds 127.0.0.1 only; no remote listener | none known |
| T2 | Malicious web page (CSRF / DNS rebinding against localhost) | inject fake events, read data | requests with any `Origin` header or `Sec-Fetch-Site: cross-site` rejected; `Host` must be loopback:port; bodies must be `application/json` (forces a CORS preflight that is never granted); bearer tokens on all non-OTLP routes | the OTLP port is unauthenticated for loopback clients (many agents cannot send headers); browsers cannot reach it (same checks) |
| T3 | Other local processes as the same user (including a compromised agent) | forge or suppress telemetry, read tokens, edit config | tokens and config files are 0600 on POSIX; ingest token is write-only; config changes are logged | **Out of scope to fully prevent.** Code running as the user can already read the user's files and kill the process. Cortextrace is a visibility tool, not a tamper-proof sensor. See Limitations. |
| T4 | Other local users | read telemetry | data lives in the user's profile; POSIX 0600 modes | on Windows, relies on profile ACLs |
| T5 | Agent tries to disable monitoring by editing its own hooks/settings | blind spot | `file.agent_control.modified` rule and `agent-self-configuration` policy; integration status shown in Settings | edits made outside watched workspaces or before start are not seen |
| T6 | Secrets leaking into the Cortextrace DB | secondary exposure | redaction before persistence, prompts metadata-only by default, no file contents, 4 KB string cap, MCP env values never read into storage | novel secret formats may be missed; add custom patterns |
| T7 | Malicious hook/OTLP payloads (DoS, injection) | crash, memory exhaustion, SQL/XSS injection | zod schema validation; body caps (1–8 MB); rate limiting; bounded queue with drop; parameterised SQL everywhere; React escapes all rendered text; strict CSP (`script-src 'self'`, `connect-src 'none'`) | a local process can still flood up to the rate limit |
| T8 | Renderer compromise (e.g. via crafted event text) | escalate to Node | `contextIsolation`, `sandbox`, `nodeIntegration: false`, `webSecurity`; one shared channel list (`src/main/channels.ts`) with a zod schema per channel, refused before any handler runs; sender URL check; navigation, new windows and `<webview>` blocked for every web contents; all permission requests and checks denied | Electron/Chromium 0-days |
| T9 | Supply-chain compromise of dependencies | code execution | runtime deps are few (zod, d3-force, react) and bundled at build time; `npm audit` and a license gate in CI; lockfile | ongoing |
| T10 | Tampered installer | code execution | CI builds with SHA256SUMS; Authenticode and Apple notarization supported (see RELEASING.md) | unsigned community builds |
| T11 | Detection evasion by a deliberately malicious agent (obfuscation, short-lived processes, direct syscalls) | missed detections | multiple independent sources (hooks + process + network + fs); obfuscation/encoding rules; hooks capture commands before execution | polling misses sub-interval processes; no kernel telemetry; see Limitations |
| T12 | Cortextrace used as spyware | privacy harm | always visible (window + tray), onboarding discloses every data source, pause control, no stealth mode, no remote upload by default, monitors agent processes, not the user's general activity | an administrator with local access could configure exports; exports are visible in Settings |
| T13 | A local process (for example a hijacked agent) uses Cortextrace's own interfaces to weaken it (item 34) | approve, acknowledge, change settings | interfaces split by trust: the HTTP **ingest** router can only submit telemetry; the **read** router is GET-only and can be switched off (`api.read_enabled`); there is **no control router over HTTP**. Control is Electron IPC from the desktop UI, or, for a headless engine only, the user-only socket with a per-run `control.token`. Control routes requested over TCP get 403, and v0.1's `POST /v1/alerts/:id/acknowledge` gets 410. Refusals are listed in Settings › Security | a same-user process can read `control.token` while a headless engine runs (it is new each run, 0600, deleted on exit). The bearer token is the control: native peer-credential checks (`SO_PEERCRED`, `LOCAL_PEERCRED`, pipe ACLs) belong in the privileged `sensor/` package (M8), not the unprivileged core (ADR-1) |
| T14 | Long-lived tokens copied out of agent configs | replay after restart | 256-bit tokens, rotated on every launch; hooks read `ingest.header` at call time, so agent configs never contain a token; the startup refresh rewrites v0.1 hooks that did | the current token is readable by same-user processes (T3) |
| T15 | The startup hook refresh rewrites the wrong config | broken or redirected hooks | only hooks this instance owns are rewritten: its own `ingest.header` path, or v0.1 literal-token hooks when it runs on the default data directory. A file holding another instance's hooks is left alone. Each rewrite is preceded by a backup and audited. e2e runs use a throwaway agent home and fail if a real agent config changes | hand-written hooks that imitate ours |
| T16 | Quietly weakening protection (pause, disable rules, widen allowlists, remove integrations, lower retention, change the remote anchor) | blind spots without a trace | each such change needs the admin role and a reason, and writes a `protection` audit entry with before and after values; the audit write happens before the change is applied | in personal mode the local user is the admin |
| T17 | Rewriting or truncating the audit log (items 28, 80) | hide actions | see *Audit log tamper evidence* below | see below |
| T18 | Other local users on Windows open the named pipe | reach the local API | every request on the pipe needs a bearer token; tokens live in the user's profile | **on Windows the default named-pipe DACL lets other local users open the pipe, so the token is the only gate.** Node cannot set a pipe ACL; a restricted DACL comes with the `sensor/` package (M8) |
| T19 | Decompression bomb on OTLP (`Content-Encoding: gzip`) | memory exhaustion | 8 MB wire cap, 32 MB decompressed cap enforced by zlib `maxOutputLength` (nothing larger is allocated), 413 beyond either; compression accepted on OTLP routes only | none known |
| T20 | Swapped or impersonated anchor receiver | vouch for a rewritten log | the receiver key's SHA-256 fingerprint is pinned at provisioning and required whenever a receiver is configured; keys are never fetched and trusted; a new key is accepted only through a rotation record signed by an already-trusted key | losing the old key before rotating means re-provisioning devices with a new pin |
| T21 | An agent answers its own held action | approve its own risky action | answers come only from Electron IPC (`gate.respond`) in the desktop UI; the agent-facing API can submit actions but has no answer route; the headless CLI has no approve command, and a headless engine resolves holds to the default (deny) because an agent could read `control.token` | computer-use agents that can click the desktop UI (item 43, M7) |
| T22 | Approval fatigue: an agent floods identical requests until someone clicks Allow | risky action approved by accident | more than `gate.fatigue_max_asks` identical asks in `gate.fatigue_window_s` are denied automatically with a HIGH alert; "allow always" is unavailable for HIGH/CRITICAL; CRITICAL needs a reason and a second confirmation | slowly varied requests |
| T23 | Quitting or crashing Cortextrace to slip risky actions through | gate bypass | in `ask_on_risky` and `enforce` modes, risky pre-execution hooks fail closed (`curl -f … \|\| exit 2`); hooks are rewritten automatically when the mode changes | in `observe` mode (the personal default) hooks stay fail-open as in v0.1, by design; an agent with write access to its own hook config can remove the hooks (rule `agent-self-configuration`, M3 config integrity) |
| T24 | Editing gate policies on disk or in the database | weaken enforcement silently | policies load only from the database; each version's YAML is checked against its stored SHA-256 and a mismatch is never loaded (last good version applies) and raises a CRITICAL alert; weakening edits need admin + reason and are audited | a same-user attacker can rewrite both the YAML and its hash: detected by the audit chain (policy changes are audited), and by signatures from M4 |
| T25 | Egress through a path the proxy does not see | exfiltration | only agents launched through `cortextrace run` (or configured with HTTPS_PROXY) are covered; the network metadata collector still records their connections; DoH resolvers are flagged and blocked in enforce mode | agents that ignore proxy settings until the sensor (M8) enforces at the network layer |
| T26 | Malicious policy YAML (billion laughs, tags, catastrophic regex) | DoS of the gate | alias expansion capped at 50, strict schema refuses unknown fields and tags, regexes limited to an RE2-style subset and 4 KB inputs, policy text capped at 256 KB | none known |
| T27 | A killed agent respawns | keeps acting after a kill | the session is marked killed (everything it asks is denied), its proxy credential is revoked, and its agent type is blocked for `kill.respawn_block_min` | an agent can come back under a different agent type (custom adapters); the block is per agent type |

## Audit log tamper evidence

Every security-relevant action is appended to `audit_log` as a SHA-256 hash chain (`hash = SHA-256(canonical entry || prev_hash)`). Every `audit.anchor_interval_s`, the chain head is anchored to the `audit_anchors` table and to `audit-anchors.jsonl`, a file outside the database. `cortextrace audit verify` recomputes the chain and checks the anchors.

What this protects against, stated plainly:

- **Without the remote anchor receiver, the audit log is tamper-evident against bugs, accidental edits and naive tampering only, not against a same-user attacker.** The SQLite triggers that make `audit_log` append-only, and `audit-anchors.jsonl`, catch programming errors, mistaken manual edits and restores from an old backup. Anyone who can run code as your user can drop the triggers, rewrite the chain with fresh hashes, and rewrite or delete the anchor file. Nothing kept only on the device can prevent that.
- **With the remote anchor receiver configured (`audit.remote_anchor_url`), the local chain is tamper-evident against a same-user attacker** for everything up to the last anchor the receiver has stored. Anchors are signed by a KMS key that never leaves AWS and stored under S3 Object Lock in COMPLIANCE mode, so nobody, the root account included, can alter or delete them. Rewriting or truncating any anchored part of the local chain makes verification report CRITICAL. The receiver refuses an anchor with a lower sequence number than it already holds (rollback protection), so restoring an older database is reported too.
- **Remaining risks with the receiver on:**
  - Entries written after the last stored anchor are not yet protected: up to `anchor_interval_s` (5 minutes by default), or longer while the device is offline.
  - An attacker who steals the device token can add new anchors, but cannot change or remove existing ones.
  - Verification running on a compromised device can itself be lied to. An auditor should verify an exported chain against the receiver from a trusted machine, using the fingerprint pinned at provisioning (`audit.remote_anchor_key_sha256`).
- M4 adds fleet-wide signing of chain heads with the tenant audit key, WORM storage on the fleet server, and RFC 3161 timestamps.

## Explicit non-goals

- Kernel-level or EDR-grade tamper resistance (no drivers, no system extensions, no eBPF).
- Blocking arbitrary agent actions outside runtimes that expose approval hooks.
- Protection against an attacker who already has code execution as the same user.

## Limitations that affect security conclusions

- Process polling (default 5 s) misses processes that start and exit between snapshots. Hooks cover this for integrated agents.
- File-change attribution is inferred from workspace ownership. Another process writing in the same workspace is credited to the agent session (marked `inferred`).
- Windows does not expose other processes' working directories without debug privileges, so process-only sessions on Windows have no workspace.
- Local events can be forged by any same-user process that has the ingest token (or via the OTLP port).
- On Windows the named pipe uses the default pipe security descriptor, because Node cannot set an ACL on it. That default DACL lets other local users open the pipe, so the bearer token is the only gate (T18).

## Secrets broker and outbound redaction (WS-A)

- Values injected into a child's environment are readable by other processes of the same user (process environment, `/proc`). The broker bounds lifetime and revokes dynamic credentials; it cannot hide a value from a same-user attacker. Static secrets are a lease only: the value stays valid at the vault until it is rotated there.
- The broker refuses callers it cannot tie to the session: wrong credential, pid outside the process tree, a connection owned by another pid, or no process inspection available.
- Redaction covers proxied plain HTTP and, for `--intercept` runs, HTTPS to the named LLM hosts. Agents that ignore proxy settings, and HTTPS tunnels to other hosts, are not redacted (they are still correlated). The local CA is constrained to the named hosts, trusted only by the child that asked, and its key is sealed with the OS keychain (a user-only file where none exists).
- Correlation can be evaded by an attacker who splits a secret across many small requests below the 4 KB tier and across destinations the device has already seen; the score then stays under the alert floor. The learning period (7 days) alerts but does not block.
