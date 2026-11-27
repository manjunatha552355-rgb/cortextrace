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

