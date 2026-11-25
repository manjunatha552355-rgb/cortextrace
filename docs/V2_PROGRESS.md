# v2 progress

One short report per milestone: items done, tests, open questions, known limits.

## Status

| Milestone | Status | Items done / total | Tests passing | Last e2e streak | Open issues |
|---|---|---|---|---|---|
| M1 Foundations | done | 5 / 5 | 123 / 123 (1 POSIX-only skip) | 5 runs (pre-streak rule) | none |
| M2a Enforcement core (1, 2, 3, 4, 15) | done | 5 / 5 | 152 / 152 (1 POSIX-only skip) | 20 / 20 consecutive (0 uncaught, 0 retries) | macOS/Linux kill not yet run (manual) |
| M2b Secrets and outbound (8, 5, 6, 7) | in progress (started early, held outside the M2a tree) | 0 / 4 | — | — | — |
| M3 to M9 | not started | 0 / 61 | — | — | — |

Decisions are in [V2_DECISIONS.md](V2_DECISIONS.md), checks that need real hardware or services in [V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md).

## M1 Foundations (branch `v2/m1`)

**Items:** schema v2 + migration, config conventions, 34 (locked-down API/IPC), 28 (hash-chained audit log), 80 (governance logging), plus the remote anchor receiver (owner addition).

**Tests:** 123 (122 pass, 1 POSIX-only skipped on Windows). e2e green. Receiver: 8 (LocalStack test skipped without Docker).

**Known limits:**
- Without the remote receiver, the audit log detects accidents, not a same-user attacker.
- Socket peer-credential checks move to the sensor (M8).
- The audit verifier is projected at 8.6 min per 100M rows, from a 200k-row run.

## M2a Enforcement core: gate, policies, approvals, kill, egress (branch `v2/m2a`)

**Items done:**

| Item | What | Acceptance (spec) | Result |
|---|---|---|---|
| 1 Pre-execution gate | hooks (Claude Code, Codex, Cursor) and `POST /api/v2/gate/decide` wait for allow/deny/held; modes observe / ask_on_risky / enforce; cache; fatigue; fail-closed hooks | `rm -rf ~` denied before execution; read-only `ls` < 15 ms p99; gate crash → fail closed for risky; e2e drives all four modal buttons | pass (`tests/gate.test.ts`; e2e) |
| 2 Policy-as-code + dry run | YAML v2 policies, all operators, RE2-subset regexes, shadowing, backtest, versions with SHA-256 integrity, promote/rollback, UI, CLI | table-driven operators; shadowed-rule detection; signature tamper (local: hash tamper; signing in M4); dry run never blocks; promote flow | pass (`tests/gate-policy.test.ts`); signature part → M4 |
| 3 Approval queue | local approvals (modal + page), reason rules, CRITICAL second confirmation, first-write-wins, bulk for identical LOW | routing/escalation with fake timers; concurrent race; Slack signature; e2e ask→approve→continue | race, timeout (fake timers) and ask→approve pass; escalation tiers, Slack/Teams → M4/M5 |
| 4 Kill switch (local) | process tree kill, session killed, respawn block, proxy revoke, audited | kill agent and children < 6 s on all three OSes; fleet kill to 100 endpoints; tokens fail immediately | Windows pass here; **macOS/Linux: not yet run** (manual steps in V2_MANUAL_CHECKS.md; CI matrix runs it once pushed); fleet kill → M4; respawn block persisted across restarts (pass); broker tokens → M2b (proxy credential fails immediately: pass) |
| 15 Egress allowlists | loopback proxy via `cortextrace run`, learn/enforce, templates, DNS-aware, DoH, Request access | blocked host + Request access card; learning proposes the observed set; raw IP to allowed host passes | pass (`tests/kill-egress.test.ts`) |

**Tests:** 152 (151 pass, 1 POSIX-only skipped). e2e: 20 consecutive green runs (22 pages, modal driven through all four buttons, kill verified, 0 uncaught main-process errors); receiver 8.

**Open questions:** none needing the owner. Implementation decisions M2a-1 … M2a-18 are logged.

**Known limits:**
- In observe mode (personal default) hooks are fail-open by design.
- Agents that ignore proxy settings are not egress-controlled until the sensor (M8).
- Hook sessions are matched to processes by agent type and working directory.
- Cursor's handling of exit code 2 is to be verified on a real install (V2_MANUAL_CHECKS.md).
- Bug found and fixed (root cause, with regression tests): on quit, the final flush in `engine.stop()` emitted a batch whose deferred tray update queried the closed database; the uncaught error opened a modal dialog and the app never exited. Present since v0.1, made frequent by M2a events at shutdown. A held gate action could do the same through its timeout. Fix: `engine.stopped` set first, the gate resolves held actions before anything closes, the store refuses use after close with a clear error, the desktop timers check `stopped`. e2e now fails on any uncaught main-process error.
