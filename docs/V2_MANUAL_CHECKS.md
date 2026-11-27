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

## WS-G: advanced detection

### Sandbox on Linux (item 39)
Needs `bwrap`. Run `cortextrace sandbox run --profile standard -- sh -c 'cat ~/.ssh/id_rsa; curl -m 3 https://example.com'`. Pass: both fail (no such file, no network); a write inside the project works. `--profile strict` merges only the files you accept.
### Sandbox on macOS (item 39)
Run the same command with `sandbox-exec` present. Pass: `~/.ssh` unreadable, non-proxy hosts unreachable, project writable. Strict mode in a VM (Virtualization framework) is not implemented: check the documented limit.
### Sandbox on Windows (item 39)
Automated (tests/wsg-sandbox.test.ts, runs on Windows only): `~/.ssh` denied, project writable, loopback blocked.
### Canary service callback and DNS (item 38)
With a real canary service: relay a signed callback to `/api/v2/control/canaries/callback` using `canary-callback.secret`. Pass: CRITICAL alert and audit entry. DNS-lookup triggers need the sensor (M8).
### Browser extension (item 43)
Load `extension/` unpacked in Chrome/Edge/Firefox, register `extension/native-host.json` pointing at `cortextrace native-host`. Pass: a Playwright login on a configured sensitive domain is blocked; CDP detection with `chrome --remote-debugging-port=9222` raises browser automation events on each OS.
### Air-gapped network namespace (item 46)
`unshare -n` run of `npm test` on Linux. Pass: green; tampered bundle rejected.
### Rollback on large trees (item 44)
Snapshot a 2 GB workspace; pass: cap respected (`rollback.max_bytes_per_session`), restore byte-identical. APFS/Btrfs/ReFS copy-on-write snapshots are not used.
