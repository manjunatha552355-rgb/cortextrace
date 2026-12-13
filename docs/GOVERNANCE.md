# Governance: consent, escalation, backups and retention (WS-D, items 76 to 79 and 81)

Legal wording, the legal basis per tier and every default retention period are **templates**: the deployer adapts them to its jurisdiction (decision LEGAL-1; see [docs/legal/](legal/README.md)). Nothing here is legal advice. Item 80 (audit categories) is reused from `src/storage/audit.ts` and `src/core/governance.ts`, not duplicated.

## Device modes (`consent.device_mode`)
| Mode | Behaviour |
|---|---|
| `personal` (default) | v1 behaviour. Onboarding records an acknowledgement for the user's own history; it never gates collection and never leaves the device. Backups are off unless enabled. |
| `managed` | Company-owned device. Only consent and protection events are recorded, and collectors do not run, until the notice is acknowledged. Withdrawal moves the device to restricted mode and escalates. |
| `work_profile` | Personal device with a work profile (item 74). Withdrawal turns the work profile off; company data is removed after `consent.byod_wipe_grace_h` (72) hours unless the user re-consents. |
| `headless` | Servers and CI. An admin accepts for the service account: `cortextrace consent accept --reason TEXT` over the user-only control socket (recorded as `admin_on_behalf`). |

Leaving a managed mode is a weakening (admin role plus reason). Fleet enrolment (WS-C) sets the mode.

## Notice (item 76)
`src/governance/notice.ts` builds the notice from the live configuration: categories, purpose and retention per category, who can view, storage region, grievance contact, and the right to complain to the Data Protection Board of India. Optional capabilities appear only while enabled, so the text changes when one is turned on. Each version is hashed, stored in `ws_d_notice_versions` and audited. Managed devices show the organisation's reviewed text from the signed policy bundle (`setFleetNotice`, called by WS-C after signature verification), so it cannot be altered locally. The screen is full-window, no optional box is pre-ticked, and "I agree" and "Not now" are equally visible. English ships; Hindi and Kannada cover the screen labels (need native review); notice body languages come from the bundle.

## Records (item 77)
Each consent, withdrawal and supersession writes one signed row to `ws_d_consents` (append-only trigger) and one audit entry in the same transaction. The signature is Ed25519 over the canonical record; the JSONL export ends with a trailer holding the public key so signatures verify offline. Managed records queue in `ws_d_outbox` and ship to the fleet, surviving offline periods.

## Withdrawal (item 78)
Only from the desktop app window (IPC `consent.withdraw`). `POST /api/v2/consent/withdraw` always answers 403 `consent_ui_only`. One change per 10 minutes (`consent.withdraw_rate_limit_min`); refused attempts are audited. Optional capability: turns off at once (content capture falls back to metadata) and data collected since consent is anonymised unless a legal hold applies. Baseline on a managed device: restricted mode (collection off, gate denies risky actions) plus escalation.

## Escalation (item 79)
`src/governance/escalation.ts`. Triggers: baseline or personal-device consent withdrawn, optional consent withdrawn (information only), protection turned off in settings, tamper, device silent. Routing is a pure function shared with the fleet server: IT security always; the reporting manager unless `escalation.notify_manager` is off, missing, or the actor; security on-call for tamper and repeats; system-caused events notify IT only and group into one record per hour. Messages are fair-process (who, device, what, when, state, next step; no comment unless shared; no blame wording). IT must acknowledge within `escalation.ack_sla_h` (24) hours or the IT manager is added once. Exceptions need an expiry and reopen when it passes. Re-consent resolves the related escalation. Personal-mode devices never escalate.

## Backups and retention (item 81)
`src/governance/backup.ts`. A backup holds the SQLite snapshot (events, audit chain, consent records), the anchor file and `config.json`, gzip then AES-256-GCM with a random data key per backup, wrapped by the device backup key (Electron safeStorage on the desktop, a user-only file otherwise) and optionally by the organisation's RSA recovery key. Copies go to a local store (newest `backup.keep_local`) and an off-device replica (`backup.replica_location`, or the fleet object store through `BlobStore`). A restore drill decrypts the latest backup in a temp directory and verifies the audit chain. A failed backup alerts and never deletes audit data. No human role can delete a backup; only the retention job does, never under a legal hold. Audit retention deletes an old prefix only behind a signed cut that the verifier accepts. Server-side Postgres WAL, ClickHouse and object lock belong to WS-C.

## Surfaces
- IPC: `consent.status|give|defer|withdraw|list|export`, `notice.versions`, `escalation.list|ack|resolve`, `backup.status|run|verify`, `hold.create|release`.
- Read-only HTTP: `GET /api/v2/consent/notice`, `/consent/history`, `/consents`, `/escalations`, `/backups`, `/legal-holds`, `/audit`.
- UI: first-run consent screen, Settings > Privacy and Backups, Consent page, Escalations page.
- Config: `consent.*`, `escalation.*`, `backup.*`; weakenings are in `weakenings()`.
