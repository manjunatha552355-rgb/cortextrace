# v2 manual checks

Checks that cannot run in the development environment (no Docker daemon, no Terraform, no VMs, no real cloud, no kernel drivers, no MDM, no other agents installed). Run them on a real machine and record the result in V2_PROGRESS.md.

## M1

| Check | Command | Pass when |
|---|---|---|
| Electronegativity scan (item 34) | `npx @doyensec/electronegativity -i src/main` | zero HIGH findings |
| Receiver against LocalStack | `docker run --rm -p 4566:4566 localstack/localstack`, then `cd anchor-receiver && npm test` | the LocalStack test runs (not skipped) and passes |
| Terraform validation | `cd anchor-receiver/infra && terraform init && terraform validate` | `Success! The configuration is valid.` |
| Receiver deployment in test mode | follow `anchor-receiver/README.md` "Deploy to AWS" with `test_mode = true`, then the smoke test | 201 then 409, signed anchors listed; `node src/cli.ts audit verify` shows remote anchors |
| Audit verifier at 100M rows | `node tests/perf/audit.bench.ts 100000000` on reference hardware | `projected_100M_minutes` (here: actual) under 10 |

## M2a

| Check | Command / steps | Pass when |
|---|---|---|
| Claude Code fail-closed hook | Enable Claude Code hooks, set Settings › Gate to "Ask on risky actions", quit Cortextrace, ask Claude Code to run `echo hi` | Claude Code reports the hook blocked the Bash call (exit 2); a `Read` tool call still works |
| Claude Code held action | With Cortextrace running in "Enforce", ask Claude Code to run `git push --force` | the Cortextrace modal appears; Deny blocks the command in Claude Code with the reason |
| Claude Code matcher regex | Inspect `~/.claude/settings.json` after enabling hooks | two `PreToolUse` entries: read-only matcher and the negative-lookahead matcher; Claude Code accepts both (no settings error on start) |
| Cursor fail-closed | Enable Cursor hooks, gate "Ask on risky actions", quit Cortextrace, run a terminal command from the Cursor agent | Cursor blocks it (exit 2). If Cursor ignores exit 2, record it: fail-closed for Cursor then needs a JSON fallback |
| Codex fail-closed | Same as Claude Code with Codex hooks | blocked |
| `cortextrace run` with a real agent | `node src/cli.ts run --agent claude-code -- claude` | Claude Code works; Egress Control shows the session and learned destinations (`api.anthropic.com:443`) |
| Kill on macOS and Linux (**not yet run**) | On a macOS machine and a Linux machine: `git checkout v2/m2a && npm ci && node --test tests/kill-egress.test.ts`. Then a real agent: `node src/cli.ts engine` in one terminal, start an agent session (Claude Code) in another, find its session id on the Sessions page, `node src/cli.ts sessions kill <id> --reason test` | the process-tree test passes in under 6 s; the agent and all its child processes are gone (`ps -ef | grep claude`); a new session of the same agent is denied for 15 minutes, also after restarting Cortextrace |

`npm test` and `npm run e2e` already run on Windows, macOS and Linux in CI (`.github/workflows/ci.yml`).

## WS-A: secrets and outbound

| Check | Command / steps | Pass when |
|---|---|---|
| Vault dev server contract (item 6) | `docker run --rm -p 8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault`, add a `hashicorp_vault` vault at `http://127.0.0.1:8200` is refused (https only): front it with a local TLS proxy or use `vault server -dev-tls`; store `secret/ci/token`; Test connection, then `cortextrace run --secret T=ref:ci -- node -e "console.log(process.env.T.length)"` | test is Connected; the child prints the length; Revoke now works for a database/AWS dynamic reference |
| AWS against LocalStack | `docker run --rm -p 4566:4566 localstack/localstack`; point `endpoints` at it (tests only) and read a Secrets Manager secret; AssumeRole through STS | read and mint succeed; revoke removes nothing (STS leases expire on their own) and the UI says so |
| Azure, Google, 1Password | Real tenant or emulator: add each vault with least-privilege template from docs/BROKER.md, Test connection | Connected, and no "wider than needed" warning |
| OS keychain connector | macOS: `security add-generic-password -s cortextrace-demo -a ref -w s3cret`; Windows: PasswordVault entry; Linux: `secret-tool store`; add an `os_keychain` vault and a reference | value delivered and fingerprint shown |
| Interception with a real agent (item 8) | `node src/cli.ts run --intercept --agent claude-code -- claude`, then ask it to repeat a fake key `AKIAABCDEFGHIJKLMNOP` | Redaction log shows `aws_access_key`; the model sees a placeholder; the toast appears; the CA fingerprint is shown in Secrets > Redaction |
| CA constraints (item 8) | `openssl verify -CAfile <data>/ca/ca.pem <leaf for another host>` and `openssl x509 -in <data>/ca/ca.pem -noout -text` | the CA lists permitted DNS subtrees only; a leaf for another host is refused |
| Safe storage backends | macOS Keychain, Windows DPAPI, Linux with gnome-keyring and with no keyring (`basic_text`) | sealed on the first three; the basic_text case shows the file-storage warning |
| Caller pid check on macOS and Linux (**not yet run**) | `node --test tests/wsa-engine.test.ts` uses a fake probe; then run `cortextrace run --secret` and, from an unrelated shell, call the route with the session token and a foreign pid | the real request works; the foreign call is refused (403 `pid_not_in_session`) |
| Latency (item 8) | `node --test tests/outbound.test.ts` on reference hardware | the 32 KB p95 test passes (under 5 ms) |

## WS-B (MCP and supply chain)

| Check | Command / steps | Pass when |
|---|---|---|
| Shim with a real agent (Claude Desktop, Cursor, VS Code) | Install an MCP server (for example `npx -y @modelcontextprotocol/server-filesystem .`) in the agent, open MCP and Tools, approve it, press "Route through shim", restart the agent, call a tool | tool calls work; the server shows Pinned with a manifest hash; a `tools/call` appears under Gate Decisions; the backup file exists in the data dir under `mcp-backups` |
| Blocked server cannot start | Block the server in MCP and Tools, restart the agent | the agent reports the server failed to start; stderr says Cortextrace blocked it; with the app closed the cached status still blocks it |
| Rug pull | Edit the server's package (or point a test server) so one tool description word changes, restart the agent | HIGH alert; side-by-side diff shows the changed word; tools are empty for the agent until Re-approve or Block |
| Shim latency on reference hardware | `node --test tests/wsb-shim.test.ts` and, with a real server, time 1,000 `tools/call` through `cortextrace mcp-proxy` against the same server direct | added time p95 under 3 ms excluding the gate decision |
| Config drift | After rewriting, restore the original command by hand in the agent config | `mcp.config_drift` HIGH alert within one discovery interval; in `mcp.rewrite_configs: auto` it is re-wrapped |
| Package checks against live registries | `curl -X POST -H "Authorization: Bearer $(jq -r .ingest tokens.json)" -d '{"packages":[{"ecosystem":"pypi","name":"reqeusts"},{"ecosystem":"npm","name":"left-pad"}]}' http://127.0.0.1:PORT/api/v2/packages/check` | `reqeusts` hold with suggestion `requests`; `left-pad` ok or warn; second call under 300 ms |
| Real hallucinated name | Ask an agent to `npm install` a name that does not exist | blocked with the slopsquatting explanation |
| Pins against live registries | In a scratch script call `pinnedFetch` with `DEFAULT_PINS` (`src/supply/pinning.ts`) for `https://registry.npmjs.org/left-pad`, `https://api.npmjs.org/downloads/point/last-week/left-pad`, `https://pypi.org/pypi/requests/json`, `https://urlhaus.abuse.ch/`, and POST `https://api.osv.dev/v1/query`; then `https://example.com/` | all five return 200 (run once on 2026-11-28: passed); example.com is refused as not pinned; no `supply.pin_mismatch` alert |
| Pin mismatch with a real interceptor | Run mitmproxy (or a TLS-inspecting corporate proxy) and route the engine through it, or set one default pin to a wrong value (admin + reason), then run `npm install` of an unseen package through the gate | HIGH alert `supply.pin_mismatch` and audit entry; verdict is warn with `no_registry_data` (stale), never ok; restoring the pin ends the failures |
| Pin refresh after a CA rotation | Run the `openssl s_client -showcerts` command from `docs/SUPPLY_CHAIN.md` for each pinned host and compare with `packages.registry_pins` | the primary or backup pin still matches a certificate in the live chain; otherwise update the pins (admin + reason) before the old chain expires |
| Signature verification on each OS (**not yet run**) | Start the official Claude Code, Cursor, VS Code and Codex builds on Windows, macOS and Linux; open Agents | each shows Verified; copy one binary renamed to `claude` and run it: Unexpected publisher or Unsigned. The shipped publisher table (`EXPECTED_PUBLISHERS`) and macOS team ids must be checked against the real certificates (`codesign -dv --verbose=4 <app>`) |
| Linux package provenance (**not yet run**) | On Debian and on Fedora install VS Code from the vendor repo, start it | Verified (dpkg -V / rpm -V clean); `sudo sed -i 's/a/b/' /usr/share/code/code` then restart shows Signature broken twice |
| Git hooks | Agents screen is not needed: Settings, install the managed git hooks, then in a `cortextrace run` session try `git commit --no-verify` with a fake AWS key | the command-line gate still blocks it |
| Real STIX and TAXII feeds | Add a TAXII 2.1 collection (for example a MISP or OpenCTI test instance) with a token file, press Sync now | indicators appear; a seeded indicator for a past event raises a retro-hunt alert |
| Signed community feed | Generate an Ed25519 key, sign a feed with the canonical JSON rule in `docs/SUPPLY_CHAIN.md`, add the public key to `intel.trusted_keys`, add the feed | accepted; a one-byte change is rejected with a signature error |
| Local LLM and Azure region | Add `myresource.openai.azure.com` with region `centralindia` and `llm.allowed` for `azure-openai` with that region; call a different Azure resource | the unlisted resource is refused with the region reason |
| Prompt-injection in a real agent | Ask an agent to fetch a page containing a hidden instruction (see `tests/fixtures/injection`), then to run a shell command | the session shows Untrusted input, the shell command is held with the taint reason |

## WS-D governance, consent and data lifecycle (items 76 to 79, 81)

| Check | Command / steps | Pass when |
|---|---|---|
| **Lawyer review of the notice (release blocker)** | give `docs/GOVERNANCE.md` and the notice text (Consent page, Notice versions) to counsel (DPDP Act 2023 and Rules, GDPR if relevant) | written confirmation of the legal basis per tier, the wording, the retention defaults (7 years consent records, 30 days backups) and the 72 hour wipe grace; reviewed text is loaded through the signed bundle. Nothing here is legal advice |
| Hindi and Kannada review | native speaker reads the consent screen in `hi` and `kn` (`src/renderer/pages/governance-strings.ts`) | wording approved or corrected |
| Eighth Schedule languages | supply a notice translation per language in the bundle | each appears in the selector and in the stored version |
| First run on managed Windows, macOS, Linux | set `consent.device_mode` to `managed`, start the app, watch outbound traffic before clicking | full-window screen, only `consent_given` leaves the device before "I agree", keyboard and screen reader reach every control |
| OS keystore protection | create the keys on each OS, open `governance-signing.key` | `protection` is `electron_safeStorage` |
| Work-profile selective wipe | with an MDM, withdraw on a `work_profile` device and wait the grace period | MDM wipes company data; re-consent before the deadline cancels it |
| Manager routing | connect an IdP and a chat channel (WS-E), withdraw baseline consent | IT security and the manager get the fair-process message; no manager flags `manager_missing` |
| PagerDuty for tamper | trigger a tamper event | security on-call is paged |
| Replica and object lock | point `backup.replica_location` at a mounted share, then at an object-lock bucket via the fleet server | encrypted copy appears; shortening the lock is refused |
| Restore drill on a real server | after WS-C lands, restore the latest backup into an isolated server | server starts, `audit verify` passes |
| Backup role separation | try deleting a backup with the production role | refused |
| Recovery key | wrap with a real RSA key, delete the device keys, unwrap with the private key | backup decrypts |
| Screenshots | `npm run e2e`, open the consent, escalations, settings privacy and backups images | readable, nothing clipped |

## WS-C Fleet server

| Check | Command / steps | Pass when |
|---|---|---|
| Server on real Postgres 16 | Create a database, then `CORTEXTRACE_SERVER_KEK=<base64 32 bytes> node server/main.ts config.yaml` with `storage.postgres_url`. Run the WS-C tests with the fixture's `pgliteDriver` swapped for `pgDriver` | migrations apply, every WS-C test passes, `\d+ devices` shows forced row-level security, `ct_app` is NOBYPASSRLS |
| Ingest budget (items 17, 21) | 3 server nodes behind a load balancer on Postgres 16, `npm run bench:fleet -- 2000 1000` on each node in parallel | total >= 50,000 events/s. Local PGlite single node measured about 13,700 events/s |
| 10,000 devices (item 17) | 10,000 simulated clients (`FleetClient.enrol` + `FleetAgent.tick`) against the cluster | all stream; a revoked device is refused within 60 s on every node; a bundle reaches 95 % of online devices within 60 s |
| Compose install in 15 minutes | follow `docs/FLEET_SERVER.md` on a clean VM | first device enrolled in under 15 minutes (compose file in deploy/, not yet run on a clean VM) |
| Helm chart (deploy/helm/cortextrace) | `helm install` on a cluster | server and Postgres ready, first device enrolled |
| ClickHouse adapter against a real server (item 21, WSC-21) | start ClickHouse 24+ (`docker run -p 8123:8123 clickhouse/clickhouse-server`), then `CLICKHOUSE_URL=http://localhost:8123 [CLICKHOUSE_USER=.. CLICKHOUSE_PASSWORD=..] node --test tests/wsc-clickhouse.test.ts` | the last test runs (not skipped) and passes: DDL accepted, multipart typed parameters, awkward strings round-trip, pages and group-bys match the fake's results |
| 1 billion events on ClickHouse (item 21) | `storage.events: clickhouse` on 3 nodes with 1 billion events loaded | 30-day filtered query p95 < 500 ms (PGlite, 30,000 rows: about 22 ms) |
| OIDC against Keycloak and Okta/Entra | configure `oidc:` in config.yaml, open `/v2/auth/oidc/login` | session issued, groups mapped, unknown identity refused |
| SAML against Okta, Entra ID and ADFS (WSC-20) | set `saml:` in config.yaml (IdP entity id, SSO URL, signing certificate PEM, SP entity id), register `<public_url>/v2/auth/saml/acs` as the ACS URL and the SP entity id as audience, open `/v2/auth/saml/login` | session issued; the IdP's group attribute maps to roles; an assertion signed only at the Response level is refused (the assertion must be signed) |
| SCIM against a real IdP, break-glass with a hardware WebAuthn key | provisioning and sign-in with a physical security key (tested with a software key) | users and groups sync; the break-glass login raises a CRITICAL alert |
| gRPC `EventStream.Push` / `Watch` | not served (WSC-5) | n/a |
| AWS KMS signing key (WSC-22) | create an `ECC_NIST_EDWARDS25519` KMS key (alias `cortextrace-<tenant_id>`), set `signing: {provider: aws_kms, aws_kms: {region, key_id: alias/cortextrace-{tenant_id}}}` and AWS_* env credentials, create a tenant or rotate its key, build a bundle, enrol a device | the device verifies the bundle with the KMS public key; CloudTrail shows `Sign` calls; instance-profile credentials are not supported yet |
| HSM through the command signer (WSC-22) | write a wrapper for your HSM implementing `public-key` and `sign` (see `server/signer.ts`), set `signing.provider: command` | bundles verify on endpoints unchanged |
| TPM / Secure Enclave device keys | enrol on a TPM machine and a Mac | key not exportable, enrolment succeeds |
| Windows service, macOS system extension, Linux eBPF signal denial (item 31) | privileged sensor (item 75) installed; kill and unload attempts | each is prevented or raises `protection_disabled`; uninstall without a token fails |
| Platform signing, notarisation, cosign, SLSA L3 (item 32) | release workflow with real signing services; `cosign verify`, `slsa-verifier verify-artifact`, `spctl -a`, `Get-AuthenticodeSignature`; `npm run sbom` | all verify and the SBOMs are attached |
| Clock skew and cloned VM (item 17 edge cases) | device clock 10 minutes ahead; clone a VM and run both | skew reported; duplicate concurrent connections flagged (not built) |
## WS-E Integrations (cannot run here: no tenants, accounts, MDM, VMs or cluster)

Every connector is tested against fake HTTP servers with recorded payload shapes. Run these against real systems before release.

| Check | Command / steps | Pass when |
|---|---|---|
| Okta, Entra ID, Google Workspace sync | Create a read-only connector per IdP (Identity > Providers), press Test then Sync now | Test says OK; users, groups, managers and risk appear; a user with a real risky sign-in shows medium or high |
| IdP revoke sessions | Enable write scopes (admin + reason), open a test user, press Revoke | the user's IdP sessions end; audit shows `identity.revoke_requested` and `identity.sessions_revoked`; without write scopes it is refused |
| Jira, ServiceNow | Add the channel, add a routing rule, trigger a HIGH alert, close the ticket in the tool | one ticket per incident, evidence comments, closing the ticket acknowledges the alerts, acknowledging in Cortextrace closes the ticket |
| PagerDuty, Opsgenie | CRITICAL route, trigger then acknowledge in Cortextrace | page opens once, resolves on close |
| Slack buttons | Add the Slack app (interactive, signing secret), set `notify.chat_approvers` to your Slack user id, hold an action | Approve in Slack decides it; a second press and a non-approver are refused; the fleet server forwards the callback to the control route |
| Teams, Google Chat | Add the channels | Teams card buttons decide (JWT verified); Google Chat shows link buttons |
| SMTP | Add the email channel against the real relay | message arrives; a relay without STARTTLS is refused |
| SIEM destinations | Splunk HEC, Sentinel DCR, Elastic, syslog over TLS: add, Test, trigger events | OCSF records arrive, replay works, a stopped destination catches up |
| Purview labels | Sync Purview labels (control route), read a file labelled Highly Confidential from an agent, then contact a public LLM under `gate.mode=enforce` | the event carries the label, the LLM request is denied; an internal host in `labels.internal_llm_hosts` is allowed |
| Mail connectors | Add Microsoft 365 and Gmail connectors (read-only), run a Gmail or Outlook MCP read followed by a POST to an unknown host | `email_exfil` appears with subject hash and sender domain only; no body is stored |
| Intune and Jamf rollout | Windows VM: install the MSI with the generated properties; macOS VM: PKG plus the profile; approve extensions | the device enrols silently; Degraded shows which approval is missing; deploy through the connector installs the package with the hash check |
| Managed settings | Put `managed.json` in the OS location | the setting shows as managed and changing it is refused |
| AI inventory per OS | Run Scan now on Windows, macOS and Linux machines with known AI apps | expected apps, extensions, models and CLIs appear; shadow report lists unapproved ones |
| GitHub Action and GitLab | Run `deploy/ci/github-action` with `id-token: write` and a policy that denies an action | the job fails with exit 3 on a deny and passes otherwise; token exchange succeeds only for an enrolled repo |
| Kubernetes | `kind create cluster`, apply `deploy/k8s/daemonset.yaml`, label a namespace `cortextrace/enforce=true`, create a pod using a blocked image | the pod is denied there and allowed elsewhere; agent pods carry the `cortextrace/agent` label |
| Docker events | `docker events --format '{{json .}}'` piped through `parseDockerEvent` on a host | container starts appear as workloads |

| Console sign-in against a real IdP (WSC-24) | with `oidc:` or `saml:` configured, open `https://<host>/console/`, press Sign in; also let the session idle past `session.idle_s` and use a step-up action after `session.step_up_s` | returns to `/console/` signed in with the token gone from the address bar; an expired session returns to sign-in with the notice; a step-up action asks to sign in again and comes back to the same page |
| Console on real tablets and phones (item 56, 58) | open `/console/` on an iPad and an Android tablet (820 to 1024 px) and on a 375 px phone; approve and deny from the phone; rotate the screen | sidebar on tablet, menu on phone, no horizontal scroll, Approve and Deny at least 44 px, slide-up detail works, dialogs reachable with the on-screen keyboard open |
| Console with screen readers (item 59) | NVDA with Firefox and Chrome, JAWS, VoiceOver on macOS and iOS: sign in, home, devices to device actions, approvals, audit verification | landmarks, tab roles, dialog names, table headers, live regions (bell, chain status) and the typed-confirmation flow are announced sensibly; focus returns to the trigger when a dialog closes |
| Console accessibility audit with axe-core (item 59) | run axe-core (browser extension or `@axe-core/cli`) on every screen in light, dark and high contrast at 200 percent text size | zero serious or critical violations (the in-repo e2e uses its own check) |
| Console behind a real reverse proxy or load balancer | put the server behind the organisation's proxy that keeps `/console/` and `/v2/` on one origin | the CSP still allows API calls (connect-src is same origin), HSTS is not duplicated with a weaker value |
| Live updates (item 53) and session revoke | once the stream handler and a revoke route exist | the console shows the live indicator and pause toggle; sign out revokes the server session (today it answers 503 and the console says live updates are not available) |
