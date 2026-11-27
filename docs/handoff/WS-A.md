# WS-A handoff (secrets and outbound, items 5 to 8)

Spec numbering: 5 broker, 6 vault connectors, 7 correlation, 8 redaction.

Done and tested: redaction/PII/CA/correlator/connector libraries; broker class; SecretsHub (src/broker/hub.ts) wired into Engine
(proxy deps, kill, session end, shutdown, correlation facts from events); API routes (broker/request, broker/tokens,
control revoke, redactions, redaction/test); tests/wsa-engine.test.ts.

Next: IPC channels (channels.ts + main.ts zod), CLI `run --secret/--intercept` (root_pid), UI Secrets page, docs/BROKER.md +
REDACTION page, CHANGELOG, V2_DECISIONS WSA-*, V2_MANUAL_CHECKS, THREAT_MODEL note, licenses, e2e page id.
