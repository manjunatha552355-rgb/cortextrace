# WS-C handoff

Done and verified (typecheck + tests green at start of session 2): PKI + envelopes (src/fleet), Postgres schema with RLS (server/db.ts), config/event stores, app pipeline (server/app.ts), device routes (server/routes/devices.ts).

In progress: handlers for the remaining ops in server/routes/*.ts (identity, policy+bundles, commands, ingest+query, approvals, audit), server/server.ts (assembly), server/listen.ts (mTLS), endpoint client in src/fleet/client.ts, docs, decisions WSC-*, manual checks.

Rules: PGlite for tests (tests/wsc-*.test.ts); ops with no handler answer 503 (consent, escalations, backups, legal holds, CI token, integrations, stream belong to other workstreams).
