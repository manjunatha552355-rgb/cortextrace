# Privileged endpoint sensor (v2, items 62 to 75)

The sensor is a separate, signed package that adds process, file, network and DNS telemetry and enforcement on company-owned devices. It does nothing until an admin enables privileged mode for a device group and the employee has accepted the notice. **Personal mode never runs it** (`sensor.enabled` is false by default), and the core app keeps its v1 promise of no elevated privileges.

> **Status.** The engine side (this page's "Engine" sections) is built and covered by tests. The native sensor in `sensor/` (Rust core, Windows minifilter, ETW and WFP, Linux eBPF, macOS Endpoint Security) is source for review: it was **not compiled, signed, loaded or run** where it was written. Build, load and acceptance checks are in `docs/V2_MANUAL_CHECKS.md`, "WS-H".

## Trust model

| Who | Trusted for | How it is checked |
| --- | --- | --- |
| The sensor (privileged) | Telemetry and applying commands | OS peer check of the socket owner, then an Ed25519 signature over both nonces and the engine pid, verified against the sensor install key pinned in the signed bundle. A bad or unpinned signature is refused, alerted (`sensor.untrusted`) and audited |
| The engine (user level) | Forwarding, never deciding | The sensor checks the engine with the OS (signed binary, interactive user) and re-checks every command itself |
| The console / fleet | Authority | Activation needs a fleet-signed bundle that enables privileged mode plus the user's device-signed consent record for that notice version. Isolate, release and restore need a fleet-signed command; other kinds need a fleet-signed command or a rule of the applied bundle |

The sensor can never send a control command to the engine: the channel has no such frame. Frames are length-prefixed protobuf (`proto/cortextrace/sensor/v1`), gap-free per direction, and the sensor collects nothing before activation.

## Engine side (`src/sensor/`)

| File | What it does |
| --- | --- |
| `codec.ts`, `client.ts` | proto3 codec, peer check, signed hello, gap-free sequence, heartbeat watchdog (three missed = `protection_disabled`, route `heartbeat_lost`) |
| `authority.ts` | The authority rules the sensor applies, used by the simulator and the engine-side gate (`gateActivation`, `authorizeCommand`) |
| `manager.ts` | `SensorManager` (`engine.sensor`): activation gate, telemetry to events and alerts, fleet-signed device actions (isolate, release, process kill, lock, selective wipe), fail-closed behaviour |
| `link.ts`, `attack-map.ts` | Telemetry to engine events; 81 Atomic Red Team techniques mapped to endpoint rules with ATT&CK ids |
| `controls.ts` | Application allowlisting (audit, block, allow-only after 7 days of audit), device control, DLP decisions, work-profile scope |
| `ransomware.ts` | Ransomware guard (stops within 5 files) and the bounded rollback cache (5 GB, 24 hours) |
| `posture.ts` | Compliance checks per OS, health score, vulnerability matching, browser extension risk and policy documents |
| `mail.ts` | Phishing and attachment scoring from metadata (content never stored) |
| `investigate.ts` | Process tree, hunt, restorable quarantine |
| `privileged.ts` | Privileged-mode settings validation and plain-words status |
| `simulator.ts` | A sensor simulator that speaks the real protocol, for tests and labs |

### Device actions

`engine.sensor.handleFleetCommand(envelope)` is the hook for the fleet client. A command is accepted only while a verified, active sensor is connected, and only after the engine re-verifies: the pinned key may sign commands, the tenant, the device or tag addressing, expiry, replay, a reason, and for wipes a second approver who is not the issuer. Each action is audited before and after. Results: `applied`, `rejected`, `failed`, `unsupported` or `deferred` (a selective wipe waits out the 10-minute cancel window). A full wipe is the MDM's job and is reported `unsupported`.

Isolation, release and process kill go to the sensor, which checks the signed command again. Lock and selective wipe call handlers the host supplies. Without a verified sensor every action is rejected and the rejection is audited.

Ransomware auto-isolation asks the console to isolate (`isolation_requested`) because isolation is fleet-signed only.

### DNS canary trigger (item 38)

Every DNS lookup the sensor reports calls `engine.canaryDns(host, pid, at)`. The canary matcher (WS-G) sets that hook and treats it as a `network_connection_metadata` event with `host` and no `url`, which maps to trigger `dns`.

### Config (all under `sensor`)

| Key | Default | Notes |
| --- | --- | --- |
| `sensor.enabled` | `false` | Weakening to turn off (admin + reason) |
| `sensor.edr.prevention` | `detect_only` | `prevent` allows bundle-authorised kills |
| `sensor.edr.compat_mode` | `auto` | Detection only when another EDR is present |
| `sensor.apps.mode` | `audit` | `block`, `allow_only` (needs 7 days of audit) |
| `sensor.isolation.allow_hosts` | `[]` | Added to the hosts in the signed isolate command |
| `sensor.ransomware.cache_gb` / `cache_hours` / `auto_isolate` | `5` / `24` / `true` | |
| `sensor.dlp.content_inspection` | `off` | The only setting that reads file content; needs a notice that says so |
| `sensor.actions.wipe_requires_two_person` | `true` | |
| `sensor.devices.stale_after_days` | `7` | |
| `sensor.checks.patch_max_age_days` | `30` | |
| `sensor.mail.remediation` | `tag_only` | |
| `sensor.extension_mode` | `audit` | |
| `sensor.work_profile.*` | empty | folders, repos, browser profile |

### Read-only routes

`GET /api/v2/sensor/status` and `GET /api/v2/sensor/commands`. There is no control route over HTTP.

### Tables

`sensor_quarantine`, `sensor_ransomware_events`, `sensor_file_cache_entries`, `sensor_compliance_checks`, `sensor_vulnerabilities`, `sensor_browser_extensions`, `sensor_dlp_events`, `sensor_mail_verdicts`, `sensor_commands`.

## Not built here

Live NVD and OSV feed pulls (the advisory import and the daily CISA KEV sync are built) and everything native: the sensor binaries, the signed driver and the sensor-side restore of quarantined files and the ransomware cache. See decisions WSH-24 to WSH-27 in `docs/V2_DECISIONS.md`; WSH-17 is superseded.

## Fleet side (WSH-24 to WSH-27)

The fleet server stores what devices report and what admins decide, in `server/routes/sensor.ts`. Console screens: Hunt, Quarantine, Ransomware, Applications, Device control, Data loss prevention, Vulnerabilities, Browser extensions, Email security, Device compliance and Privileged mode, plus the Health, Software, Processes and Network tabs of a device. The desktop app has a read-only Endpoint protection page. Rules, extension decisions and privileged mode travel in the signed bundle; restores and process kills are signed commands (`restore_files`, `process_kill`). Without a verified sensor every list says so and stays empty.
