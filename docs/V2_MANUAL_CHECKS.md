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
