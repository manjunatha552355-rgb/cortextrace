# WS-C handoff

Done: PKI + envelopes, Postgres schema with RLS (PGlite in tests), server pipeline (server/app.ts), routes (devices, identity+OIDC, policy+bundles+rollout, commands, ingest+query, audit, approvals), mTLS listener (server/server.ts), workers (rollout tick, expiry, silent devices), endpoint client/agent/link (src/fleet), enrol and verify CLI, uninstall-token service, artefact verification, docs/FLEET_SERVER.md, decisions WSC-1..16, manual checks, changelog.

Tests: tests/wsc-*.test.ts (fixture in tests/wsc-fixture.ts). Benchmark: npm run bench:fleet.

Not built (see decisions WSC-5, 6, 14): gRPC, SAML, SCIM, break-glass, ClickHouse, Compose/Helm, KMS, uninstall-token routes (contract change request), console screens (item 17/18/19/20/21 UI belongs to the console workstream; the data routes exist), consent/escalation/backups/legal-hold/CI-token/integration/stream routes (other workstreams, answer 503).
