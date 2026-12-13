# Integrations (WS-E, items 22 to 27 and 47 to 51)

Everything here lives in `src/integrations/` and is owned by `engine.connectors` (class `Integrations`). Connectors talk plain HTTPS with `fetch` (no vendor SDKs), take credentials **by reference only** (`env:NAME`, `keychain:...`, `kms:...`; contract C-20), never block detection or the gate (work is queued, retried and alerted), and every configuration change is audited. Weakening changes (turning a destination off, removing a channel or routing rule, enabling write scopes, lowering a label classification, unblocking an AI tool, adding chat approvers) need the admin role and a reason.

| Item | Module | Screen |
|---|---|---|
| 22 CI, containers, Kubernetes | `ci.ts`, `cli.ts` (`cortextrace ci`), `deploy/` | Connectors > Workloads |
| 23 SIEM export (OCSF 1.3) | `ocsf.ts`, `siem.ts` | SIEM Export |
| 24 Sigma and ATT&CK/ATLAS | `sigma.ts`, `rules.ts`, `detection/mitre.ts` | Rules and Coverage |
| 25 Identity (Okta, Entra, Google) | `idp.ts`, `identity.ts` | Identity |
| 26 Ticketing and chat | `channels.ts`, `notify.ts` | Notifications |
| 27 Posture score | `posture.ts` | Posture |
| 47 Email-aware detection | `mail.ts` | Connectors > Mail |
| 48 File labels (Purview) | `labels.ts` | Connectors > Label mapping |
| 49 MDM rollout | `mdm.ts`, `core/config.ts` (managed settings) | Connectors > MDM, Deploy |
| 50 AI inventory | `inventory.ts` | AI Inventory |
| 51 Account-based policies | `accounts.ts`, `gate/policy.ts` scope resolver | Identity, session pages |

## Control paths
* **Read**: `GET /api/v2/...` with the read token (rules, coverage, posture, channels, deliveries, identity, inventory, label mappings, deploy templates, workloads; see `/api/v2/openapi.json`).
* **Change**: Electron IPC channels only (`rules.*`, `siem.*`, `connector.*`, `notify.*`, `labels.*`, `ai.*`, `identity.revoke`, `mdm.deploy`). No control action is served over local HTTP.
* **Headless control socket** (user-only, per-run token): `POST /api/v2/control/rules/import-sigma`, `/control/channels/{id}/test`, `/control/connectors/purview/sync`, and `/control/integrations/{channel_id}/callback`, which takes the provider's original headers and raw body (base64). The callback verifies the signature itself, so a forwarder cannot forge a decision.
* **Through the fleet server**: a provider cannot reach a device, so it calls `POST /v2/integrations/{type}/callback` on the fleet server. The server keeps the request for 5 minutes and the device fetches it (within about 2 seconds while an approval is open, otherwise 10) and verifies it as above. Register the URL shown under **Callback URL to register at the provider** on the channel: it carries a key for this one device, so treat it like a password.

## SIEM export (23)
`events` table is the queue: each destination keeps a cursor, so delivery is at-least-once and survives restarts; retryable failures back off, the rest go to a dead-letter store; lag over `export.max_lag_alert_s` raises an alert. Splunk HEC, Sentinel Logs Ingestion, Elastic bulk, syslog RFC 5424 over TLS and a signed webhook are built; Google SecOps, Kafka and Security Lake are contract types reported as "not available in this build" (use the webhook or syslog).

## Sigma (24)
`ruleToSigma` exports every built-in rule (logsource `product: cortextrace`, ATT&CK ids as `attack.tNNNN`, ATLAS and OWASP under `cortextrace.*` tags). `importSigma` accepts a safe Sigma subset and compiles it to closures: field modifiers `contains startswith endswith all re i m s cased exists lt lte gt gte`, `and or not`, `1 of x*`, `all of them`. Unsupported modifiers, aggregations and timeframes are **rejected with a reason**. A rule using fields Cortextrace does not know imports as `needs_mapping` (disabled) with the unmapped names. Regexes must pass the RE2-subset check. Imported rules produce detections `sigma.<uuid>` carrying their ATT&CK ids. The coverage matrix covers the techniques the rules reference (`detection/mitre.ts`).

## Identity and accounts (25, 51)
`IdentityService` syncs users, groups, managers and risk (full sync every `identity.sync_interval_h`, signals every 5 minutes). A user with HIGH identity risk makes the gate treat their risky actions as higher risk; a cloud API, cloud CLI or issued credential within `identity.signal_window_s` of an impossible-travel, risky-user, MFA-failure or high-risk sign-in raises `identity.risky_signin_token_use`. Revoking sessions needs connector write scopes, the responder or admin role, a reason and step-up; refused attempts are audited too. Service and shared accounts are marked and excluded from manager escalation.

`AccountService` binds each session to a person (agent account email, git identity, then OS user to the IdP user; fallback `os:<user>`) and records the agent's account as `<domain>:<hash>` with a company/personal/unknown type from `accounts.company_domains`. A policy `scope.users` entry may be `group:<name>` or `account:<company|personal|unknown>`. A personal account in a company repository (`accounts.company_repo_patterns`) is a MEDIUM finding, or CRITICAL for the gate when `accounts.personal_account_action` is `block` (denied when the gate enforces).

## Notifications (26)
Routing rules match severity, rule prefix, ATT&CK id, agent type and hours. Tickets and pages are per **incident** (idempotent: Jira by label, ServiceNow by `correlation_id`, PagerDuty and Opsgenie by dedup key), chat is per alert. Digest mode summarises LOW and MEDIUM once per `notify.digest_interval_min`; quiet hours hold anything below HIGH; each channel has a rate limit (default 30 per minute). A channel that fails permanently is marked broken, raises `notify.channel_broken` and falls back to an email channel. Messages are redacted and use the three lines What happened, Why it matters, Next step; severity is text.

Two-way sync: closing a Jira or ServiceNow ticket acknowledges the incident's alerts; acknowledging the last open alert resolves the ticket or page. Chat approvals: Slack and Teams cards carry single-use tokens (only SHA-256 hashes are stored) bound to the `notify.chat_approvers` list at issue time. Nobody can decide from chat until approvers are configured. The gate's own rules still apply (reason requirements, self-approval, a CRITICAL action needs the desktop confirmation). Slack callbacks verify the v0 signature with a 5-minute window; Teams verifies the Bot Framework JWT against its JWKS. Google Chat cards use link buttons only (decide in the console). On a managed device self-approval is `low_only` by default and a chat decision counts as one made on the device, so chat can approve LOW actions only: decide anything higher in the fleet console.

## Posture (27)
Score = 100 minus the sum of factor penalties; each factor is capped at 40 points; weights are in `posture.ts` (`FACTORS`) with bounds, overridable by `posture.weights` within them, and versioned (`weights_version`). Suppressed alerts count at half weight and are listed. Computed on demand and snapshotted every 60 s for the tenant, the device, each person and each group; kept 90 days. With no agents seen the score is hidden.

## Mail and labels (47, 48)
Mail correlation flags a session that read mail (mail MCP tools, Graph or Gmail API reads, local mail stores) and then, within `email.correlation_window_s`, contacted a destination that is not in `email.allowed_destinations` or the company domains, mailed an external recipient, or posted to chat. The detection is `email_exfil` (frozen detail schema; subject hash and sender domain only) and is CRITICAL when the mail carried a confidential or restricted label. `email.external_domains_policy` makes the gate ask (`ask`), deny (`deny`) or ignore (`allow`). Mail connectors (Microsoft 365, Gmail) return hashes and domains only; bodies exist in memory inside `scan()`. `mail.remediation` caps what `remediate()` may do (default tag only).

Labels are read from metadata only (Office `docProps/custom.xml` through the zip central directory, PDF `MSIP_Label_*` properties, `<file>.cortextrace-label` sidecars); encrypted files record the access only. A mapping table (Purview sync adds name-guessed defaults, admins edit) sets the event's classification; unmapped labels are treated as confidential. A session that read a classification listed in `labels.block_public_llm_for` (default restricted) is held or denied when it contacts a public LLM endpoint not in `labels.internal_llm_hosts`.

## MDM and deployment (49)
Intune (Graph), Jamf Pro and Kandji connectors read devices and compliance (read-only by default); a device in two MDMs is one row by serial. Deploying through Intune or Jamf creates an install script that downloads, **verifies the package SHA-256**, and installs silently; it needs write scopes, admin, a reason and step-up and is audited (the token never appears in the audit log). Kandji Library items are created in its console from the generated templates. The MSI installs per computer. `GET /api/v2/deploy/packages` returns a Windows install script, the macOS configuration profile (managed preferences `io.cortextrace.agent`, system and network extension, full disk access), Linux package commands, Ansible and Puppet. The generated scripts write the server address, the fingerprint of the server's root certificate and a file with the enrolment token; the engine enrols on its next start and empties the token file. The MSI itself takes no settings as properties. Settings pushed by MDM are written to `managed.json` (Windows `%ProgramData%\Cortextrace`, macOS `/Library/Application Support/Cortextrace`, Linux `/etc/cortextrace`, or `CORTEXTRACE_MANAGED_CONFIG`); they win over local settings and cannot be changed locally (`managed_setting_locked`).

## AI inventory (50)
`inventory.ts` scans installed apps (registry and MSIX, `/Applications`, dpkg, rpm, flatpak, snap), IDE and browser extensions, CLIs on PATH, MCP servers, Ollama, LM Studio and Hugging Face models, and AI packages in the active Python environment and global npm. Only AI-relevant items are stored, with metadata only. Known tools come from the catalogue; others matched by name are "possible AI". Approve or block per item; a block is recorded and needs privileged enforcement or MDM to take effect. The shadow AI report lists unapproved tools by device.

## CI, containers, Kubernetes (22)
`cortextrace ci -- <command>` starts a throw-away headless engine, applies `CORTEXTRACE_POLICY_FILE`, runs the command through the egress proxy, flushes with a hard cap (`ci.flush_timeout_s`), uploads events when `CORTEXTRACE_SERVER_URL` is set and exits 3 when the gate denied an action and `ci.fail_on_deny` is on (the child's own non-zero exit code wins). A failed upload is printed and never changes the job's result. The fleet server's `POST /v2/ci/token-exchange` verifies the GitHub, GitLab or Kubernetes OIDC token (audience: the origin of the server's `public_url`) and issues a 15-minute credential that can only send events, for a repository enrolled under `ci.repos` in the server config (an empty list refuses everything). If the server uses its internal CA, set `NODE_EXTRA_CA_CERTS` to its root certificate in the job. `admissionReview` labels pods running known agents and denies blocked images and MCP servers; it fails closed only in namespaces labelled `cortextrace/enforce=true`. `cortextrace admission --tls-cert FILE --tls-key FILE --block-list FILE` serves it; `IMAGE=<your image> deploy/k8s/webhook.sh [block-list.json]` installs it with a certificate of its own (valid for a year, run it again to renew). `deploy/k8s/daemonset.yaml` runs one engine per node; its header shows how to connect the nodes to a fleet server. Ready-made assets: `deploy/ci/github-action/action.yml`, `deploy/ci/gitlab-ci-template.yml`, `deploy/docker/Dockerfile`, `deploy/k8s/daemonset.yaml`, `deploy/k8s/webhook.sh`.

No npm package and no container image is published. The CI templates run Cortextrace from its source at the tag you pin; build the images yourself and push them to your registry. Do not install `cortextrace` from npm: that name is not ours.

```yaml
# GitHub Actions
permissions: { id-token: write, contents: read }
steps:
  - uses: actions/checkout@v7
  - uses: manjunatha552355-rgb/cortextrace/deploy/ci/github-action@v2.0.0-beta.2
    with: { run: make test, server-url: https://fleet.example.com:8443, policy-file: policy/cortextrace.yaml }
```

## Defaults worth knowing
`gate.mode` stays `observe` (v1 behaviour); the CRITICAL hits from labels, personal accounts and mail policy `deny` are **blocks only when the gate enforces**, and are held or recorded otherwise. Real-tenant checks are listed in `docs/V2_MANUAL_CHECKS.md` under WS-E.
