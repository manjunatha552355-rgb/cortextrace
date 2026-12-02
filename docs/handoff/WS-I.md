# WS-I handoff
Done: items 35, 29, 36 (engine, API, IPC, CLI, UI, docs, tests, decisions WSI-1..21).

- Contract change WSI-CR1 applied (additive, WSI-18): `rule_pack` and `evidence_pack` are in `SIGNED_PAYLOAD_TYPES`; pins and `docs/V2_CONTRACTS.md` updated together.
- SDKs (Python, TypeScript) have `guard`, events, OTel, `secret()` and `scan_untrusted()` / `scanUntrusted()` (WSI-19). Engine routes `POST /api/v2/sdk/secret` (local env-backed broker, config `secrets.refs`, fails closed) and `POST /api/v2/sdk/scan-untrusted` (`content.*` rules, verdict clean|suspicious|block). Vault-backed leases remain item 5 (WS-A); signed event batches and workload identity remain item 13.
- Marketplace content types: gate policies, Sigma-like detection rules, compliance mappings, `mcp_reputation` and `egress_template` (WSI-20). Declarative adapters are still deferred (the adapter store belongs to another workstream).
- Release key: `src/marketplace/release-key.ts` holds a marked placeholder (`null`); nothing is pinned and no private key exists. The owner must generate and pin the real key (docs/V2_MANUAL_CHECKS.md, WSI-21).

Remaining at integration:
- Renumber the WS-I migration in `src/storage/db.ts` against the other workstreams.
- Pin the real release key (owner, manual).
- Item 14 (injection defence) may replace the `content.*` scan with its own engine; the SDK route and response shape stay.
- Items 5 and 13 plug into `src/core/sdk-broker.ts` (vault leases) and the SDK event path.
