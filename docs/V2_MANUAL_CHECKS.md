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

## WS-F: UI screens (items 52 to 61)

These need a person, a screen reader or a real display. Record the date, the build and who ran them.

| Check | Command or steps | Pass when |
|---|---|---|
| NVDA pass on the five main flows (item 59) | Windows with NVDA (current release) and the packaged app. Flows: 1 home and top actions, 2 approval inbox (J, K, A, D, Enter), 3 incident page with chain and replay, 4 policy builder, 5 health check and self-test. Browse with Tab, arrows and the NVDA elements list | every control is announced with a name and role; severity is read as text; new critical alerts are announced once; dialogs trap and restore focus; no keyboard trap |
| VoiceOver pass (item 59) | macOS with VoiceOver, same five flows | same as NVDA; chain nodes read "type: label, severity, how connected" |
| Contrast in all themes (item 59) | Open Home, Approvals, Incident, Gate policies in Light, Dark and High contrast (Settings, General). Use the DevTools contrast picker or Accessibility Insights on text and severity chips | text 4.5:1, large text and UI parts 3:1; every severity shows icon and text as well as colour |
| axe DevTools full pass (item 59) | Install the axe DevTools browser extension, open the app renderer in DevTools (or the console build), run on each page | zero serious or critical violations (the in-house e2e check is not a replacement) |
| 200 percent text and zoom (item 59) | Set the OS text size to 200 percent, then zoom the console to 200 percent | no clipped or overlapping text; every function reachable |
| Reduced motion and transparency | Turn on "Reduce motion" and "Reduce transparency" in the OS | no animation beyond a fade; panels solid |
| Keyboard only | Unplug the mouse. Ctrl+K opens the palette, `?` the sheet, `g h`, `g f`, `g a`, `g i` navigate, arrow keys move in the live feed and the inbox, Esc closes dialogs | every action in the five flows works; focus is always visible |
| Phone width (item 56) | Open the approval inbox in a 375 px wide window (DevTools device mode) | single column, large Approve and Deny buttons, detail slides up, nothing scrolls sideways |
| Export dialogs | Home and Reports: save Markdown, CSV, HTML and print to PDF; Incident: export Markdown; chain: PNG and SVG | the save dialog appears each time; files open; the PDF shows the report only (no sidebar) |
| Usability test, new install to first protected session (item 60) | Five people, fresh install, no help | median under 5 minutes to a connected agent plus a passed self-test |
| Executive report golden files (item 61) | With the fleet server (WS-C): generate the weekly, monthly, quarterly, compliance and post-mortem PDF and PPTX for the fixture tenant | match the golden files; the schedule fires at the right local time in two time zones |
| First meaningful paint (item 52) | Console with 10,000 devices (WS-C data), Chrome Performance panel | home first meaningful paint under 1.5 seconds |
| Live feed at 100,000 rows (item 53) | Load 100,000 rows in the console list, scroll with the Performance panel | 60 frames per second scrolling |
| Visual regression snapshots (item 52) | Take screenshots of Home in light, dark and high contrast and compare with the approved set | no unintended differences |
