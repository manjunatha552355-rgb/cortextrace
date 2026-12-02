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
| Console sign-in against a real IdP (WSC-24) | with `oidc:` or `saml:` configured, open `https://<host>/console/`, press Sign in; also let the session idle past `session.idle_s` and use a step-up action after `session.step_up_s` | returns to `/console/` signed in with the token gone from the address bar; an expired session returns to sign-in with the notice; a step-up action asks to sign in again and comes back to the same page |
| Console on real tablets and phones (item 56, 58) | open `/console/` on an iPad and an Android tablet (820 to 1024 px) and on a 375 px phone; approve and deny from the phone; rotate the screen | sidebar on tablet, menu on phone, no horizontal scroll, Approve and Deny at least 44 px, slide-up detail works, dialogs reachable with the on-screen keyboard open |
| Console with screen readers (item 59) | NVDA with Firefox and Chrome, JAWS, VoiceOver on macOS and iOS: sign in, home, devices to device actions, approvals, audit verification | landmarks, tab roles, dialog names, table headers, live regions (bell, chain status) and the typed-confirmation flow are announced sensibly; focus returns to the trigger when a dialog closes |
| Console accessibility audit with axe-core (item 59) | run axe-core (browser extension or `@axe-core/cli`) on every screen in light, dark and high contrast at 200 percent text size | zero serious or critical violations (the in-repo e2e uses its own check) |
| Console behind a real reverse proxy or load balancer | put the server behind the organisation's proxy that keeps `/console/` and `/v2/` on one origin | the CSP still allows API calls (connect-src is same origin), HSTS is not duplicated with a weaker value |
| Live updates (item 53) and session revoke | once the stream handler and a revoke route exist | the console shows the live indicator and pause toggle; sign out revokes the server session (today it answers 503 and the console says live updates are not available) |
