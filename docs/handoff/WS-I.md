# WS-I handoff
Done: items 35, 29, 36 (engine, API, IPC, CLI, UI, docs, tests, decisions WSI-1..21).

- Contract change WSI-CR1 applied (additive, WSI-18): `rule_pack` and `evidence_pack` are in `SIGNED_PAYLOAD_TYPES`; pins and `docs/V2_CONTRACTS.md` updated together.
- SDKs (Python, TypeScript) have `guard`, events, OTel, `secret()` and `scan_untrusted()` / `scanUntrusted()` (WSI-19). `secret()` runs on the WS-A broker and `scan_untrusted()` on the WS-B scanner (WSI-22); signed event batches and workload identity remain item 13.
- Marketplace content types: gate policies, Sigma-like detection rules, compliance mappings, `mcp_reputation` and `egress_template` (WSI-20). Declarative adapters are still deferred (the adapter store belongs to another workstream).
- Release key: `src/marketplace/release-key.ts` holds a marked placeholder (`null`); nothing is pinned and no private key exists. The owner must generate and pin the real key (docs/V2_MANUAL_CHECKS.md, WSI-21).

Remaining at integration:
- Done at pre-integration: WS-I migration appended after the M1-M5 blocks in `src/storage/db.ts`; SDK secret and scan moved onto the WS-A broker and WS-B scanner (WSI-22).
- Pin the real release key (owner, manual).
- Item 13 plugs into the SDK event path.
