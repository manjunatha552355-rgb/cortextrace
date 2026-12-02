# WS-B handoff
Done: items 9-14, 16, 40, 42, 45 (engine, gate, API, IPC, UI, docs, decisions WSB-1..30, manual checks).
Remaining: full `npm test`, `npm run e2e` x3, OpenAPI entries for the WS-B routes (src/api/openapi.ts V2_PATHS), ONNX classifier (not built).
Follow-up done: TLS pinning for registry, OSV and feed fetches (`src/supply/pinning.ts`, `packages.registry_pins`, decisions WSB-31..38, tests `tests/wsb-pinning.test.ts`, docs in SUPPLY_CHAIN.md). Pins are CA keys captured 2026-11; refresh them when a CA rotates.
