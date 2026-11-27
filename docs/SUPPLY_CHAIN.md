# MCP and agent supply chain (WS-B)

Items 9 to 14, 16, 40, 42 and 45 of the v2 spec. Decisions: WSB-1 to WSB-30 in `V2_DECISIONS.md`. Manual checks: `V2_MANUAL_CHECKS.md`, heading WS-B.

## Where things live
| Area | Code |
|---|---|
| MCP inventory, manifests, diff, config rewrite | `src/supply/mcp.ts` |
| MCP shim (`cortextrace mcp-proxy`) | `src/supply/shim.ts`, `src/cli.ts` |
| Packages | `src/supply/packages.ts`, `src/supply/data/top-packages.ts` |
| Prompt injection | `src/supply/injection.ts`, corpus `tests/fixtures/injection/` |
| Classification, git, LLM, identity, intel | `src/supply/{classify,git,llm,identity,intel}.ts` |
| Engine glue (gate checks, event hook, shim endpoints) | `src/supply/service.ts`, `Engine.supply` |
| Screens | `src/renderer/pages/supply.tsx` |

## How it plugs in
- The gate calls `SupplyService.gateChecks` for every action; findings join the rule hits and may force `ask` or `deny` (not in observe mode, where they only shape `would_decision`).
- Every stored event passes `SupplyService.onEvent`: classification label, untrusted-content scan, install badges, lockfile checks, identity verification of started agents, MCP process discovery, intel matching.
- Personal mode keeps v1 behaviour by default: observe gate, unknown MCP servers warn only.

## MCP shim
`cortextrace mcp-proxy --server-id ID --client NAME -- <command> [args]` (or `--url URL` for streamable HTTP). The app rewrites an agent config entry to this form after consent (backup kept, original after `--`). The shim validates JSON-RPC strictly, caps messages at 4 MB, probes the manifest after `initialize`, holds `tools/*` until the verdict, gates every `tools/call` and sends results for injection scanning. When the engine is unreachable it reads `mcp-status.json`.

Ingest-token endpoints (observations in, verdict out): `POST /api/v2/mcp/shim/{hello,manifest,call,result}`.

## Local API
Read: `GET /api/v2/mcp/servers[/{id}[/manifests|/diff]]`, `packages`, `classifications`, `llm-endpoints`, `shadow-ai`, `intel/feeds`, `intel/indicators`, `agents/identities`, `injection/chain/{session}`, `detections?type=prompt_injection`.
Ingest: `POST /api/v2/packages/check`, `injection/scan`, `classify`, `llm/check`.
Control socket (headless): `POST /api/v2/control/mcp/servers/{id}/status`, `.../manifests/{sha}/approve|block`. Everything else that changes state is Electron IPC (`mcp.*`, `classification.*`, `llm.*`, `intel.*`, `identity.*`, `git.hooks_*`, `injection.false_positive`).

## Signed feed format
`{ "key_id": "k1", "signed": { "indicators": [ { "type", "value", "confidence", "expires_at"? } ] }, "signature": "<base64 Ed25519>" }`. The signature covers the canonical JSON of `signed` (object keys sorted at every level, no whitespace). Public key: base64 SPKI DER in `intel.trusted_keys`.

## Config keys
`mcp.{unknown_server_action,rewrite_configs,pin_manifests,on_manifest_change,auto_approve_no_new_permissions}`, `packages.{block_new_under_days,osv_sync,private_registries,registry_lookups}`, `injection.{taint_threshold,classifier,raise_window,research_repos}`, `classification.default`, `git.{protected_branches,allowed_remotes,attribution_trailer,scan_commits}`, `llm.{allowed,restricted_data_local_only}`, `identity.block_unsigned`, `intel.{feeds,sync_interval_min,min_confidence,trusted_keys}`. Weakenings need an admin and a reason.

## Known limits
- The optional ONNX injection classifier (`injection.classifier: on`) is not implemented; the setting is accepted and has no effect.
- Model-field checks need a visible body; the egress proxy does not terminate TLS.
- Paginated `tools/list` is verified on the complete set; sigstore provenance is not checked; Codex TOML and SSE-only servers are not rewritten.
- Fleet-wide views and server-side manifest comparison belong to the fleet server (WS-C).
