# Advanced detection (WS-G)

Items 30 (replay), 37 (behaviour baselines), 38 (canaries), 39 (sandbox), 41 (usage and cost), 43 (browser automation), 44 (rollback), 46 (offline mode). Decisions: WSG-1 to WSG-13 in V2_DECISIONS.md. Code: `src/core/advanced.ts` (engine glue), `src/detection/{anomaly,canary,usage,browser}.ts`, `src/rollback/snapshots.ts`, `src/sandbox/`, `src/replay/`, `src/offline/`, routes in `src/api/wsg-routes.ts`, screens in `src/renderer/pages/advanced.tsx`.

## Security model
- Control actions (rollback, canary deploy/retire, budget changes, resume, bundle import, sandbox merge, mark expected) exist only as Electron IPC and on the headless control socket; each needs admin and a reason and is audited. Audit entries hold counts and ids, never secret values, file names or content.
- Canary keys and decoy contents are fake; only sha256 fingerprints are stored. A tripped canary is CRITICAL (an agent), HIGH (a human), ignored (indexer allowlist).
- The sandbox fails closed and scrubs the environment. It is defence in depth, not a guarantee.
- Gate inputs are never truncated: over-long fields are denied by the existing gate rule.

## Config keys
`anomaly.*`, `canaries.*`, `sandbox.*`, `cost.*`, `browser.*`, `rollback.*`, `replay.*`, `mode.air_gapped`, `mode.internal_hosts`, `offline.trusted_keys`. Every weakening is in `weakenings()`.

## Tables (migration block "WS-G")
behaviour_baselines, anomaly_feedback, canaries, usage, budgets, snapshots, snapshot_files, sandbox_runs, offline_bundles, plus `sessions.sandbox_profile`.

## Routes
Read: `/api/v2/{baselines,usage,budgets,canaries,sandbox/status,offline/bundles}`, `/api/v2/sessions/{id}/{snapshots,replay}`. Ingest: `POST /api/v2/browser/actions`. Control (socket only): `/api/v2/control/...` rollback, resume, canaries deploy/retire/callback, budgets, detections/feedback, offline/import, sandbox merge/changes/record. See OpenAPI.

## CLI
`cortextrace sandbox run`, `rollback`, `canaries deploy|retire`, `offline import`, `native-host`.

## Offline bundles
Signed JSON (`signBundle` in `src/offline/bundle.ts`), types rules, intel, osv, price_table, app. Newer version required; unsigned, tampered or unpinned-key bundles are rejected and audited.

## Known limits
Proxy response bodies are not parsed for usage (TLS is not terminated); usage comes from telemetry. Snapshots are not copy-on-write or git refs. Sandbox seccomp filtering and a macOS VM strict mode are not implemented. Windows/Linux sandboxes have no network inside.
