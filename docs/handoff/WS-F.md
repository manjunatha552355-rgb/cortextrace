# WS-F handoff (UI screens, items 52 to 61)

Branch `v2/ws-f-ui`. Read `docs/V2_UI.md` first.

## Done
- Pure models with unit tests (`tests/wsf-ui.test.ts`, `tests/wsf-engine.test.ts`): chain, replay steps, format, export, policy model, posture, nav, shortcuts, a11y contrast, health, report, incident.
- Screens wired in `src/renderer/App.tsx`: home, live feed, incident, approvals inbox, policy builder, health check with self-test, reports, help, role views, palette, shortcuts, skip link, live region.
- e2e runs the a11y check on every page and the incident page.
- Docs, decisions WSF-1 to WSF-17, manual checks.

## Open
- Strings: page-level English in `src/renderer/pages/*.tsx` is partly inline (the component library is fully externalised).
- Console build (WS-C) must import `@cortextrace/ui` and feed the inbox, live feed and incident screens with fleet data.

## Next concrete step
Run `npm run typecheck`, `npm test`, `npm run e2e` three times; then the manual checks in `docs/V2_MANUAL_CHECKS.md` (WS-F).
