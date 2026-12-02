# WS-A handoff (secrets and outbound, items 5 to 8)

Status: complete for the M2b scope. Spec numbering: 5 broker, 6 vault connectors, 7 correlation, 8 redaction.
Code: src/broker/ (broker, hub, connectors, credentials, rawkeys, sigv4), src/egress/ (proxy, outbound, ca), src/detection/correlation.ts,
engine wiring in src/core/engine.ts (hub, exposure, brokerRequest, blockDestination), UI src/renderer/pages/secrets.tsx.
Tests: tests/wsa-engine.test.ts plus broker/ca/connectors/correlation/outbound/pii tests.
Open: GitHub App installation tokens (WSA-12); real-vault and cross-OS checks are in docs/V2_MANUAL_CHECKS.md (WS-A section);
the gate p99 latency test (tests/gate.test.ts) can fail under heavy machine load (passes alone and on a quiet machine).
