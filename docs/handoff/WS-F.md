# WS-F handoff (UI screens, items 52 to 61)

Branch `v2/ws-f-ui`. Read `docs/V2_UI.md` first; decisions are WSF-1 to WSF-24 in `docs/V2_DECISIONS.md`.

## Done
- Pure models with unit tests (`tests/wsf-ui.test.ts`, `tests/wsf-engine.test.ts`): chain, replay, format, export, policy model, posture, nav, shortcuts, a11y contrast, health, report, incident.
- Screens wired in `src/renderer/App.tsx`: home, live feed, incident, approvals inbox, policy builder, health check with self-test, reports, help, role views, palette, shortcuts, skip link, live region.
- Item 61, complete on the desktop: five report types, live preview, Markdown, CSV appendix, HTML and print to PDF, PPTX (hand-written OOXML, `ui/report-pptx.ts`, WSF-18), logo and accent colour with text kept at 4.5:1 (WSF-19), scheduled delivery to a folder run by the engine and audited (`core/report-schedule.ts`, config `reports.schedules`, WSF-20). Golden files for the report model (model JSON, Markdown, CSV, HTML, slide text) are in `tests/golden/` (`WRITE_GOLDEN_IF_MISSING=1` creates missing ones, `WRITE_GOLDEN=1` rewrites all; read `git diff tests/golden` before committing).
- Strings rule: all page copy is in `src/renderer/ui/strings-pages.ts`; `tests/wsf-strings.test.ts` scans every page file (WSF-21).
- Global UI rules on every screen (WSF-22 to WSF-24): `queryGate` for loading and failed first loads, empty states with a button, offline banner, `ConfirmDialog` with reason and typed phrase for destructive actions; `tests/wsf-rules.test.ts` guards them.
- e2e runs the a11y check on every page (26 pages) and the incident page.

## Open
- Console build (WS-C) must import `@cortextrace/ui`, feed the inbox, live feed and incident screens with fleet data, and add email recipients, sent-report history and tenant-wide branding for reports (`POST /v2/reports`, `/v2/report-schedules`).
- Gaps that need a person or another workstream are listed in `docs/V2_MANUAL_CHECKS.md` ("WS-F: global UI rules, gaps that could not be fixed in code"): `RiskMeter` has no visible level (frozen component), English inside template literals and `App.tsx` shell labels, no posture trend in engine-built reports.
- Manual checks (screen readers, PPTX opening in PowerPoint, Keynote and LibreOffice, schedule firing in real time) are in the same file.

## Next concrete step
Run `npm run typecheck`, `npm test`, `npm run e2e`; then the WS-F manual checks. When adding a Hindi or Kannada catalogue, translate the keys in `strings.ts` and `strings-pages.ts` and extend the strings guard to template literals.
