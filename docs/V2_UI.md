# v2 UI screens (items 52 to 61)

The shared screens of the desktop app and the web console. Both use `@cortextrace/ui` (`src/renderer/ui/`): tokens and
components are frozen (contract 7); the screens and the pure models below are WS-F. Decisions are WSF-1 to WSF-24 in
[V2_DECISIONS.md](V2_DECISIONS.md); checks that need a person or a screen reader are in
[V2_MANUAL_CHECKS.md](V2_MANUAL_CHECKS.md).

## Global rules, and where each is met

| Rule | How |
|---|---|
| Loading, empty, error, offline, permission denied | `StateView` (`screens.tsx`) renders all five. Polled pages gate on `queryGate(query)`: skeleton, then error with support log id and Retry. Empty states carry a next-step button. The app shows the offline state when the window goes offline. Permission denied names the role (WSF-22, WSF-24) |
| Severity is colour, icon and text | `SeverityLabel` and `SevBadge`; chain nodes, ring, health rows and SLA badges always add text |
| All strings through `strings.ts` | component copy in `strings.ts`, page copy in `strings-pages.ts`; `tests/wsf-strings.test.ts` fails when any page holds inline English (WSF-21); "Known limits" lists what it cannot see |
| Confirmation, reason and typed phrase for critical or destructive actions | `ConfirmDialog` / `useConfirm`: kill session, promote and remove policy, egress enforce and rule removal, delete evidence, remove integration (WSF-23); `tests/wsf-rules.test.ts` fails on a destructive call outside the dialog |
| Time in the user's zone, UTC on hover | `Time` and `format.ts` |
| Keyboard | skip link, command palette (Ctrl or Cmd plus K), `?` sheet, `g h` `g f` `g a` `g i` `g s`, arrow keys in lists, chain and tabs, J K A D Enter in the inbox |
| WCAG 2.2 AA | `a11y.ts` runs on every page in e2e (zero serious violations); screen-reader and contrast passes are manual |
| Export | CSV and JSON on the live feed and lists, Markdown and CSV and print layout on reports, Markdown on incidents, SVG and PNG on the chain; every save goes through the save dialog (`export.save`) |

## Screens

| Item | Screen | Files |
|---|---|---|
| 52 | Home: posture ring, change since yesterday and 7 days, top 5 actions with fix buttons, tiles (hide and reorder), detections per day, posture trend, latest critical and high alerts, new agents | `pages/home.tsx`, `pages/use-posture.ts`, `ui/posture.ts` |
| 53 | Live feed: filters in the URL, saved views, pause with buffer count, auto-pause on scroll, group by session, rate cap with notice, side panel (replay, kill session, block destination, exception) | `pages/live.tsx` |
| 54 | Attack chain: layered DAG, node shapes, critical path in red, collapse of repeated reads, path highlight, time slider, SVG and PNG, keyboard navigation | `ui/chain.ts`, `ui/chain-view.tsx`; used on the incident and session pages |
| 55 | Policy builder: sentence builder, All and Any groups, duplicate, delete, reorder, YAML synchronised both ways, "Edited in code" blocks, plain-words problems, templates, last 20 matching events, dry run by default | `ui/policy-model.ts`, `pages/policy-builder.tsx` (Gate policies page) |
| 56 | Approval inbox: urgency order, full context, J K A D I Enter, filters, slide-up detail and large buttons at 375 px, expired and decided-elsewhere states | `ui/inbox.tsx`, `pages/gate.tsx` |
| 57 | Incident page: header, SLA, three-line summary, chain, replay, timeline, entities, response, notes, Markdown and PDF export | `pages/incident.tsx`, `ui/incident.ts`, `ui/replay.tsx` |
| 58 | Role views: five views, navigation per view, view switcher, permission-denied page naming the role | `ui/nav.ts`, `App.tsx` |
| 59 | Themes (light, dark, high contrast), density, shortcuts, palette, sheet, live region, skip link, reduced motion, language setting (English now) | `ui/screens.tsx`, `ui/screens.css`, `ui/shortcuts.ts`, `ui/a11y.ts`, Settings |
| 60 | Health check with fix paths, safe self-test, onboarding step 4 | `ui/health.ts`, `pages/health-check.tsx`, `pages/settings.tsx` |
| 61 | Reports: five types, live preview, Markdown, CSV, HTML and print to PDF, PPTX, logo and accent colour (4.5:1 text), scheduled delivery to a folder | `ui/report.ts`, `ui/report-pptx.ts`, `pages/reports.tsx`, `pages/report-settings.tsx`, `core/report-schedule.ts` (engine), golden files in `tests/golden/` |

Pages added to the desktop: `home`, `incident` (`#/incident?id=<incident id>`), `reports`, `help`. The e2e page list in
`runE2E()` includes them and the incident page.

## What the desktop cannot do alone

These need the fleet server (WS-C) or other workstreams and are shown as unavailable, with the reason, not as dead controls:
fleet tiles (devices online, business-unit risk), response actions beyond kill session (isolate, revoke, rotate, disable,
roll back, ticket), the contained incident state and incidents across devices (the fleet console has both), email delivery of reports to recipients and the history of sent reports, push notifications for the console
PWA, step-up re-authentication for approvals, tenant-level role scoping. The screens take the frozen fleet types
(`src/contracts/fleet.ts`) at the boundary, so the console can feed them without changes.

## IPC added

| Channel | Purpose |
|---|---|
| `selftest.run` | safe self-test (synthetic events, demo detection, demo approval when the gate is not observe), audited |
| `export.save` | save a generated file through the save dialog, 0600, size capped, audited as `export.report` |

Config added: `reports.branding` (`accent`, `logo_data_url`) and `reports.schedules[]` (`type`, `cadence`, `hour`, `formats`, `folder`, `enabled`). `policy.promote` and `maintenance.retention` accept an optional `reason`. The engine writes scheduled reports (audit actions `report.scheduled`, `report.schedule_failed`) and keeps its progress in `report-schedules.json`.

`system` also returns `disk_free_mb`. `policy.lint` back-test items include `samples` (last 20 matching events).

## Known limits

- The strings guard is line based. It does not see English inside template literals (for example `${n} sent`) or in `App.tsx` (shell labels such as "Monitoring paused"); those are in the manual checks. Hindi and Kannada catalogues are added with the console build.
- Right-to-left is ready through `dir` and logical spacing in new styles, but no RTL language ships yet.
- The in-house a11y check cannot replace a screen-reader pass (manual checks).
- The chain layout minimises crossings only by first-seen order.
