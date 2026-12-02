# WS-E handoff
Done (committed, green): item 23 (OCSF/SIEM), 24 (rules.ts, sigma.ts), 25 (idp.ts, identity.ts), 26 (channels.ts, notify.ts), 51 (accounts.ts).
Hub: src/integrations/index.ts (engine.connectors). Connector store: connectors.ts (wse_connectors).
Next: 27 posture.ts, 47 mail.ts, 48 labels.ts, 49 mdm.ts, 50 inventory.ts, 22 ci.ts; then API read routes, IPC channels, UI pages, docs/INTEGRATIONS.md, OpenAPI, CHANGELOG, WSE decisions, manual checks.
Notes: tests use tests/wse-helpers.ts fakeVendor; write files with the Write tool (heredocs with quotes break in this shell).
