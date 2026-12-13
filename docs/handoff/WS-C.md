# WS-C handoff (fleet server) - current state

Done: PKI and signed envelopes, Postgres schema with forced RLS (PGlite in tests), request pipeline (server/app.ts), routes (devices, enrolment, identity + OIDC + SAML, policy, bundles, rollout, commands, ingest, query, audit, approvals), mTLS listener (server/server.ts), workers (rollout tick, expiry, silent devices, retention), endpoint client/agent/link/buffer (src/fleet), enrol and verify CLI, docs/FLEET_SERVER.md, decisions WSC-1..22, manual checks, changelog.

Second and third pass, all built and tested:
- Identity: SCIM 2.0 users and groups, custom and deny roles with CRUD routes and a last-administrator guard (WSC-19), sealed break-glass account with WebAuthn, SAML 2.0 SP login (WSC-20, @node-saml/node-saml), shared sign-in tail with OIDC.
- Self-protection: signed-manifest integrity monitor, watchdog with heartbeat, offline event buffer.
- Retention archive (sealed export to the BlobStore, verify, then delete).
- Uninstall-token routes (WSC-17), bundle long-poll (WSC-18).
- ClickHouse EventStore and `storage.events` switch (WSC-21), Signer interface with local, command and AWS KMS providers (WSC-22).
- Packaging: deploy/ (Dockerfile, Compose, Helm chart, example config).
- Web console (`console/`, served under `/console/`, `docs/CONSOLE.md`, WSC-23 to WSC-27): every screen of items 17 to 21, 52, 56, 58, 60 and 69 to 70 that the existing routes allow, `npm run build:console`, `npm run e2e:console`.

Tests: tests/wsc-*.test.ts, tests/console-vm.test.ts (fixture tests/wsc-fixture.ts; fakes: tests/clickhouse-fake.ts, tests/kms-fake.ts, tests/saml-idp.ts, tests/signer-command-stub.ts). Benchmark: npm run bench:fleet. The one test skipped by design runs against a real ClickHouse when CLICKHOUSE_URL is set.

Contract changes made after the freeze are all additive and logged: WSC-17 to WSC-20 (routes, schemas, optional `FleetRoute.form`); pins.json and docs/fleet-openapi.json regenerated.

Not built: gRPC streaming (WSC-5); AWS KMS instance-profile/web-identity credentials; ClickHouse archive-before-delete (TTL only); console gaps listed in WSC-25 (no session-revoke, bundle-list, incident, dashboard or onboarding routes; custom roles cannot be bound through the API; no reason on DELETE routes; no live WebSocket feed); consent, escalation, backups, legal-hold, CI-token, integration callback and stream routes (other workstreams, answer 503). Needing real infrastructure (manual checks): real Postgres, ClickHouse, KMS/HSM, SAML IdPs, SCIM IdP, hardware WebAuthn key, Helm/Compose installs, TPM device keys, platform signing.
