# Web console (v2, WS-C)

The fleet server's browser console: a React 19 single-page app in `console/`, built by Vite into `dist/console` and served by the fleet server as static files under `/console/`. It uses the shared `@cortextrace/ui` components, tokens (light, dark, high contrast) and strings mechanism, and calls only the `/v2` routes of the fleet contract. It adds no runtime dependency.

## Build, serve, test

```
npm run build:console          # vite build -> dist/console (checks: text assets only, no inline script or style)
node server/main.ts config.yaml    # then open https://<host>/console/
npm run e2e:console            # builds the console, starts the fleet server in-process, loads every screen in Electron
```

`npm run build` (desktop) empties `dist/`, so build the console after it; `e2e:console` builds it itself.

Server config (all optional):

```yaml
console: { enabled: true, dir: dist/console }   # dir is relative to the repository root unless absolute
```

When `dist/console/index.html` does not exist the server answers `503` at `/console/` with the build command; `enabled: false` answers `404`.

### Serving rules (`server/console-static.ts`)

- `GET` and `HEAD` only (`405` otherwise); `/console` redirects to `/console/`; a path without a file extension that is not a file is a client-side route and answers `index.html`; a path with an extension that is missing or not a text type answers `404`; `..`, `\`, NUL and escapes of them answer `400`.
- Text assets only, because `Res.body` is a string. The build fails when the output holds anything else (fonts, PNG). The logo and icons are inline SVG.
- Strict CSP on every response, including errors: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`. No inline script, no inline style element, no eval; API calls go to the same origin only. Inline `style=` attributes set by React go through the CSSOM, which this policy allows. HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP and CORP `same-origin` are sent with the page (the TLS listener adds HSTS to everything as well).
- Hashed files under `assets/` are cached for a year (`immutable`); everything else is `no-cache`.
- Serving the page needs no sign-in: it holds no data. Every data route keeps its own guard (`tests/wsc-console.test.ts` checks that).

## Sign-in and sessions

No new authentication mechanism. The sign-in screen links to the existing `/v2/auth/oidc/login` and `/v2/auth/saml/login` with `return_to=/console/...` (a path under `/console/`, no open redirect). Both flows end in the shared tail (`finishSignIn`), which redirects to `<public_url>/console/...#token=cts_...`. The console takes the token out of the URL fragment (never sent to a server), removes it from the address bar and history, keeps it in `sessionStorage` (this tab only, gone when the tab closes) and sends it as `Authorization: Bearer` on every call.

CSRF: the console has no cookie. A session is a bearer token the browser never attaches by itself, so a cross-site page cannot ride it; every state-changing call also carries a fresh `Idempotency-Key`. Nothing was added (the task said to add a cookie plus token only if nothing existed). An expired or revoked session (`401`) returns to the sign-in screen with a notice. Routes that need a recent sign-in (`step_up_required`: device actions, tenants, API keys, role bindings, roles) show "sign in again, then repeat the action" with links that come back to the same page. Sign out clears the token in the browser and ends the session on the server (`POST /v2/auth/logout`, WSC-37); switching tenant ends the session it leaves in the same way. If the server cannot be reached at that moment, the session ends by its own lifetime and idle limits.

## Layout and shared states

Left sidebar (grouped Operate, Govern, Administer, filtered by what `GET /v2/me` says the person may call), top bar with tenant switcher (`POST /v2/auth/switch-tenant`, then everything reloads in the new tenant), search (devices, policies, events, screens), notification bell (pending approvals, high and critical events in 24 hours, silent devices, refreshed every 30 seconds) and user menu (theme: system, light, dark, high contrast; view switcher; sign out). Tablet width keeps the sidebar; below 900 px it becomes a menu; below 700 px or on touch screens every control is at least 44 px and dialogs slide up from the bottom.

Every screen has: a loading skeleton; an empty state with a call to action; an error state with Retry and the support log ID (the failing request's `X-Request-Id`); an offline banner with the last sync time; a permission-denied state naming the required role (taken from the server's `403` message, or from the console's role table); and a "Not available on this server yet" state for an older server that answers `503` for a route. Nothing is faked for those.

Lists (`DataList`): search, filter controls, sortable columns, CSV and JSON export, cursor pagination ("Load more", pages merged without duplicates). Search and sorting act on the rows loaded so far (the list says so); export loads every remaining page first and then applies the same search, filters and sort. CSV cells that start with `= + - @` tab or CR are prefixed with `'` so spreadsheets do not run them.

Destructive and weakening actions open `ConfirmDialog`: impact in plain words, a mandatory reason, a typed confirmation for critical actions (the exact device name for isolate, wipe and revoke), and the note that it is audited. Confirm stays disabled until both are right; a server refusal appears inside the dialog.

## Screens

| Screen | Route | Server routes |
| --- | --- | --- |
| Home: posture ring and band, top actions, tiles (online, silent, approvals, isolated, alerts by severity with icon and label), latest high and critical events; each tile loads and fails on its own | `/` | listDevices, listApprovals, query, listEvents |
| Devices list (server-side status, OS, health filters) | `/devices` | listDevices |
| Device detail, tabs Overview, Activity, Risk, Policies, History, Audit log; actions lock, wipe, isolate, release, uninstall token, revoke. The Audit log tab shows what was done to the device, and the device's own log with a check of its chain | `/devices/:id?tab=` | getDevice, listEvents, query, listAudit, createDeviceAction, issueUninstallToken, revokeDevice |
| Enrolment tokens (token and install commands shown once) | `/enrolment` | listEnrolmentTokens, createEnrolmentToken |
| Policies: list, versions, dry-run test, promote, restore a version, new policy; Bundles tab: build and sign, staged rollout, status, roll back | `/policies` | listPolicies, listPolicyVersions, testPolicy, promotePolicy, rollbackPolicy, createPolicies, buildBundle, rolloutBundle, getBundleStatus, rollbackBundle |
| Approvals inbox (item 56): urgency-ordered cards, detail pane, J K A D I keys, reason rules, mobile single column with large buttons and a slide-up detail | `/approvals` | listApprovals, approve, deny, askInfo |
| Events (filters, cursor pages, text search through the query route, detail drawer) | `/events` | listEvents, getEvent, query |
| Alerts (events at MEDIUM and above in the what, why, next pattern) | `/alerts` | listEvents |
| Incidents (item 57): list by status, severity and owner with the time left to acknowledge | `/alerts?tab=incidents` | listIncidents |
| Incident: summary, facts, timeline with the alerts pinned, attack chain, replay, notes, status with a closing note, owner, ticket link, stop session, isolate and release, merge, split, Markdown report | `/alerts/incidents/:id?view=chain\|replay\|timeline` | getIncident, updateIncident, addIncidentNote, incidentAction, mergeIncidents, splitIncident, incidentReport |
| Users, groups, roles (built-in, custom and deny CRUD), role bindings (a binding for a new email address invites the person), API keys (the key is shown once) | `/access?tab=` | listRoleBindings, createRoleBinding, deleteRoleBinding, listRoles, createRole, updateRole, deleteRole, listApiKeys, createApiKey, revokeApiKey |
| Tenants (list, create, switch) | `/tenants` | listTenants, createTenant, switchTenant |
| Audit log with chain verification and the signed 24-hour export | `/audit` | listAudit, verifyAudit, exportAudit |
| Setup checklist (item 60) computed from server state | `/onboarding` | listAudit, listRoleBindings, listEnrolmentTokens, listDevices, listPolicies |
| Consent, Escalations, Backups and legal holds | `/consent`, `/escalations`, `/backups` | listConsents, listEscalations, acknowledge and resolve, listBackups, verifyBackups, legal holds |
| My sessions (developer): own sessions and why something was blocked | `/sessions` | listEvents (scoped by the server) |
| Search results | `/search?q=` | listDevices, listPolicies, query |

### Role views (item 58)

`/v2/me` returns the operations a person may call and a default view. Navigation shows a page only when every operation it needs is allowed (`console/src/vm/nav.ts`); the view switcher offers the views the person's roles allow. Analyst: everything they may read. Developer: home, devices, my sessions and approvals; the server limits devices and events to the person's own. Executive: home only. Opening a page by URL that the role cannot use shows the permission-denied state with the required role. The server enforces every permission; hiding is never the only control.

### Posture score (item 52)

Computed in the browser (`console/src/vm/posture.ts`) from devices, pending approvals and the last 24 hours of events by severity: 100 minus the cost of each factor (silent devices, devices below health 80, approvals waiting over 15 minutes, critical and high events, devices without a bundle, MDM non-compliance), each capped. Bands: 90 and up Strong, 70 to 89 Fair, 50 to 69 At risk, below 50 Critical. There is no history on this server, so "change since yesterday" says it is not available. An executive has no device access on this server, so their home shows the permission-denied state.

## Tests

| Test | Covers |
| --- | --- |
| `tests/wsc-console.test.ts` (server) | static serving (index, assets, SPA fallback, HEAD, redirect), strict CSP and security headers on pages and errors, traversal and binary refusal, 405, not-built 503, disabled 404, no cookie ever set, every data route still 401 without a token |
| `tests/console-vm.test.ts` (unit) | CSV injection, times, error to state mapping, permission table against the frozen route table, posture, navigation per role, onboarding, device action plans, list search, sort and paging, event summaries and the three-line alert, approvals rules and keys, token parsing and return paths, strings catalogue completeness, no unsafe constructs in `console/` |
| `npm run e2e:console` (`scripts/e2e-console.mjs`, `scripts/e2e-console-main.cjs`) | the in-process fleet server (PGlite, real TLS listener) seeded through the real routes; Electron loads every screen as owner (light), three screens in dark and high contrast, tablet 820 px and mobile 375 px, analyst, developer, executive and signed-out; fails on any console error or warning (CSP violations included), any accessibility or contrast problem, and any failed flow: token from the fragment removed from the URL, device actions with typed confirmation and reasons, uninstall token, approvals with keyboard, audit chain verification, enrolment, policy dry run and promote, tenant switch, search, sign out, denied states, mobile layout. Afterwards it checks the server's audit log holds the actions with their reasons and the chain still verifies |
| `scripts/console-a11y.cjs` | the in-page check: accessible names, one h1, main landmark, lang, unique ids, valid aria references, table header scope, text contrast against the composited background (4.5:1, 3:1 for large text), 24 px minimum targets, no horizontal overflow. The repo has no axe-core, so this stays in-house |

## Limits and manual checks

See decisions WSC-23 to WSC-27 in `docs/V2_DECISIONS.md` and the console rows of `docs/V2_MANUAL_CHECKS.md`. Short list: sign-in against a commercial IdP (Keycloak 26 was tested); tablet and phone hardware; NVDA, JAWS and VoiceOver passes over the main flows; no user-directory or bundle-list route on this server; delete routes carry no reason field; the checklist cannot see whether a SIEM export or a compliance framework is set up, because that happens on the devices.
