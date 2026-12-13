# Pre-execution gate, policies, approvals and kill switch (items 1–4)

The gate decides agent actions **before they run**: allow, deny, or hold for a human. Code: `src/gate/`.

## Where actions come from

| Interception point | Waits for the decision | Covered actions |
|---|---|---|
| Claude Code hooks (`PreToolUse`, `PermissionRequest`) | yes | commands, file read/write/delete, MCP calls, web fetches |
| Codex hooks (`PreToolUse`) | yes | as Claude Code |
| Cursor hooks (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`) | yes | commands, MCP calls, file reads |
| `POST /api/v2/gate/decide` (SDK, scripts) | yes (long-poll) | any `ActionRequest` |
| Egress proxy (`cortextrace run`) | no: an `ask` is a block with "Request access" | network |
| MCP shim (M3), SDK `guard()` (M9), sensor (M8) | | later milestones |

Process, network-table and file-watch collectors stay observe-only.

Every action is normalised to an `ActionRequest` (`src/gate/action.ts`): kind (`command`, `file_write`, `file_read`, `file_delete`, `network`, `mcp_call`, `package_install`, `secret_request`, `git_push`, `browser_action`), target, arguments, agent, session, workspace. `action_hash` = SHA-256 of kind, target and arguments.

## How a decision is made

1. Killed session, or an agent type blocked after a kill → **deny**.
2. Rules (the existing rule engine) and gate policies (enforce mode) are evaluated. The decision is the most restrictive of:
   - the winning policy: highest priority wins; ties go to deny over ask over allow;
   - the rule decision for the agent's gate mode:

| Gate mode | Rule-based decision |
|---|---|
| `observe` (personal default) | allow (records `would_decision` as `ask_on_risky` would) |
| `ask_on_risky` (recommended) | risky action with a HIGH/CRITICAL finding → ask |
| `enforce` | CRITICAL → deny; risky HIGH/MEDIUM → ask |

3. "Allow always" cache (per agent, session and `action_hash`, `gate.cache_hours`) turns an `ask` into allow. Not offered for HIGH/CRITICAL.
4. v1 `require_approval` policies keep asking through the agent's own prompt, as in v0.1.
5. A held `ask`:
   - More than `gate.fatigue_max_asks` identical asks in `gate.fatigue_window_s` → deny plus a HIGH alert (approval fatigue).
   - No approver here (a headless engine that is not connected to a fleet server) → `gate.default_on_timeout` immediately.
   - Otherwise an approval is created and the desktop app shows the modal and an OS notification. The hook waits until an answer, the timeout (`gate.timeout_s`, monotonic clock, default deny), or the agent disconnecting (`abandoned`).

Every decision is a `gate_decisions` row (decision, `would_decision`, decided by, rules, policies, latency) and, except quiet allows in observe mode, a `gate_decision` event. Human decisions are audited before they take effect.

**Who can answer:** the desktop UI (IPC `gate.respond`), a verified chat callback, and the fleet console through a verdict signed with the tenant's key. All three end in `Gate.respond`, and the first one wins. The agent-facing API can submit actions but never answer them, and the headless CLI has no approve command. An approver can also ask a question: it appears on the held action and pauses its timeout once.

## Answering

| Button | Effect | Requirements |
|---|---|---|
| Allow once | allow | reason for HIGH/CRITICAL; **CRITICAL: second confirmation** |
| Allow always for this agent | allow + cache | not available for HIGH/CRITICAL |
| Deny | deny | reason |
| Deny and kill session | deny + kill switch | reason |

`approvals.self_approval`: `all` (personal), `low_only`, `none`. Two approvers at once: first write wins. Bulk decisions only for identical LOW requests.

## Fail mode

| Gate mode | Risky pre-execution hook when Cortextrace is unreachable or errors | Read-only hook |
|---|---|---|
| `observe` | runs (fail open, v0.1 behaviour) | runs |
| `ask_on_risky`, `enforce` | blocked: `curl -f … \|\| exit 2` | runs |

Changing the gate mode rewrites Cortextrace's own hook entries (backup first, audited), never anyone else's.

## Gate policies (item 2)

```yaml
apiVersion: cortextrace.io/v2
kind: Policy
metadata: { id: block-prod-creds, name: Block production credentials }
spec:
  mode: dry_run            # enforce | dry_run | disabled
  priority: 100
  scope: { agents: ["*"] }
  match: { action: [file_read], target: ["**/.env.production"] }
  conditions:
    - any:
        - { field: target, op: glob, value: "**/prod/**" }
        - { field: arguments.size, op: gt, value: 1000 }
  decision: ask
```

- Operators: `eq neq in not_in glob regex gt lt contains exists`, nested with `any` / `all`. `match.target` accepts globs or `regex:<pattern>`.
- Regexes must be in the RE2-compatible subset: no backreferences, no lookaround, no nested quantifiers. Inputs are capped at 4 KB.
- Validation on save: strict schema, regex safety, shadowed-rule warnings, and a backtest against the last 7 days of events.
- Storage: immutable versions in SQLite with a SHA-256 per version. A version whose YAML no longer matches its hash, or no longer parses, is never loaded: the last good version keeps applying, and a CRITICAL alert is raised.
- **Policies are loaded only from the database.** Files in `policy.dir` are authored and linted there, then applied with the UI or `cortextrace policy apply`.
- `dry_run` never blocks and records `would_decision`. Promote turns it into `enforce`.
- Weakening a policy (leaving enforce mode, a less restrictive decision, removal) needs the admin role and a reason. Every change is audited.
- Signing: with `policy.require_signature` (set and locked on managed devices) only policies from a signed fleet bundle are used. Policies made on the device stay stored but are marked "Not used", and creating, changing or removing policies on the device is refused. A policy that a newer bundle no longer contains is removed.

CLI: `cortextrace policy lint <file>`, `cortextrace policy test <file> --event '<json>'`, `cortextrace policy apply <file> --comment …` (headless engine).

## Kill switch (item 4)

`Kill session` (session page, the modal's "Deny and kill", or `cortextrace sessions kill <id> --reason …` on a headless engine) does the following, in this order:
1. The kill is audited.
2. The session is marked `killed`; the gate denies everything it asks from then on.
3. Its proxy credential and open tunnels are revoked.
4. Its agent type is blocked for `kill.respawn_block_min` (15).
5. Its process tree is terminated: SIGTERM, then SIGKILL after `kill.grace_s`; `taskkill /T /F` on Windows.

Hook-only sessions are matched to process roots by agent type and working directory. When no process is found, the kill is gate-level only. For many devices at once see Fleet kill in `docs/FLEET_SERVER.md`; to undo file changes see Rollback in `docs/WSG_ADVANCED_DETECTION.md`.
