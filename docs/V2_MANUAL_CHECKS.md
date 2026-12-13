# v2 manual checks

Checks that cannot run in the development environment (no Terraform, no VMs, no real cloud, no kernel drivers, no MDM, no other agents installed). Run them on a real machine and record the result here and in V2_PROGRESS.md. A check that was run says so in its last column, with the date.

## M1

| Check | Command | Pass when |
|---|---|---|
| Electronegativity scan (item 34) | `npx @doyensec/electronegativity -i src/main` | zero HIGH findings. **Run 2026-12-13: passed**, 0 high; the other findings were reviewed, no change needed. |
| Receiver against LocalStack | `docker run --rm -p 4566:4566 localstack/localstack`, then `cd anchor-receiver && npm test` | the LocalStack test runs (not skipped) and passes. **Run 2026-12-13: passed**, 9 tests, none skipped. |
| Terraform validation | `cd anchor-receiver/infra && terraform init && terraform validate` | `Success! The configuration is valid.` |
| Receiver deployment in test mode | follow `anchor-receiver/README.md` "Deploy to AWS" with `test_mode = true`, then the smoke test | 201 then 409, signed anchors listed; `node src/cli.ts audit verify` shows remote anchors |
| Audit verifier at 100M rows | `node tests/perf/audit.bench.ts 100000000` on reference hardware | `projected_100M_minutes` (here: actual) under 10 |

## M2a

| Check | Command / steps | Pass when |
|---|---|---|
| Claude Code fail-closed hook | Enable Claude Code hooks, set Settings › Gate to "Ask on risky actions", quit Cortextrace, ask Claude Code to run `echo hi` | Claude Code reports the hook blocked the Bash call (exit 2); a `Read` tool call still works. **Run 2026-12-13 on Windows with Claude Code 2.1.119 and 2.1.346: passed** (throwaway profile, local stand-in for the model service). |
| Claude Code held action | With Cortextrace running in "Enforce", ask Claude Code to run `git push --force` | the Cortextrace modal appears; Deny blocks the command in Claude Code with the reason. **Run 2026-12-13, same setup: passed**: denied (reason shown in Claude Code), approved (the command ran). A force-push to `main` is refused at once, so use another branch to see the question. The dialog itself is checked by `npm run e2e`. |
| Claude Code matcher regex | Inspect `~/.claude/settings.json` after enabling hooks | two `PreToolUse` entries: read-only matcher and the negative-lookahead matcher; Claude Code accepts both (no settings error on start). **Run 2026-12-13: passed** (same setup). |
| Cursor fail-closed | Enable Cursor hooks, gate "Ask on risky actions", quit Cortextrace, run a terminal command from the Cursor agent | Cursor blocks it (exit 2). If Cursor ignores exit 2, record it: fail-closed for Cursor then needs a JSON fallback |
| Codex fail-closed | Same as Claude Code with Codex hooks | blocked |
| `cortextrace run` with a real agent | `node src/cli.ts run --agent claude-code -- claude` | Claude Code works; Egress Control shows the session and learned destinations (`api.anthropic.com:443`) |
| Kill on macOS and Linux (**not yet run**) | On a macOS machine and a Linux machine: `git checkout v2/m2a && npm ci && node --test tests/kill-egress.test.ts`. Then a real agent: `node src/cli.ts engine` in one terminal, start an agent session (Claude Code) in another, find its session id on the Sessions page, `node src/cli.ts sessions kill <id> --reason test` | the process-tree test passes in under 6 s; the agent and all its child processes are gone (`ps -ef | grep claude`); a new session of the same agent is denied for 15 minutes, also after restarting Cortextrace |

`npm test` and `npm run e2e` already run on Windows, macOS and Linux in CI (`.github/workflows/ci.yml`).

## WS-J red team
- Electron IPC trust: launch the app, open DevTools in the renderer, run `location.href='file:///C:/Windows/win.ini'`; expect navigation refused (will-navigate) and any IPC call from a foreign file:// page rejected with "untrusted sender".



## WS-H

Everything native in `sensor/` (Rust core, Windows minifilter, ETW, WFP, Linux eBPF, macOS Endpoint Security) has **never been signed, loaded or run on a real device**. The Rust code compiles without warnings and its tests pass in CI on Windows and Linux (decisions WSH-31, WSH-32); the kernel driver and the macOS part have not been built (no WDK, Swift, driver signing, VMs or MDM on the build machine). The engine side (protocol, authority, simulator, fail-closed behaviour, rules, response handling) is built and tested in TypeScript. Run these on real machines and record the result in `docs/V2_PROGRESS.md`.

Lab setup used by all checks below: a signed policy bundle with `privileged_mode.enabled` for the lab group, a device-signed consent record for the lab user, the lab fleet key pinned at enrolment, the sensor install public key pinned in the bundle, and `sensor.enabled: true` on the engine. Use throwaway VMs with snapshots; never run the soak on a machine that holds real data.

### Build, sign, load

| Check | Command | Pass when |
|---|---|---|
| WS-H-1 Rust core builds and its parity test passes | on a machine with Rust 1.78+: `cd sensor && cargo build --release -p cortextrace-sensor-core && cargo test -p cortextrace-sensor-core` | build succeeds; `matches_typescript_verdicts` passes (the Rust authority rules give the verdict `scripts/gen-sensor-parity.ts` recorded for every activation and command case). Regenerate the fixture with `node scripts/gen-sensor-parity.ts` after any change to `src/sensor/authority.ts`; a diff means the two implementations drifted |
| WS-H-2 Licences and SBOM | `cd sensor && cargo install cargo-cyclonedx cargo-deny && cargo cyclonedx --format json --all && cargo deny check licenses` | an SBOM per crate is written; only MIT, ISC, BSD, Apache-2.0, 0BSD, Unlicense and Unicode licences appear (the GPL-2.0 `ctsensor.bpf.c` is a data object for the kernel, not linked) |
| WS-H-3 Windows driver builds | Visual Studio 2022 + WDK: `msbuild sensor\windows\driver\ctfilter.vcxproj /p:Configuration=Release /p:Platform=x64` (write the vcxproj and INF from the WDK minifilter template: class `ActivityMonitor`, altitude from Microsoft's request form) | builds with zero warnings at /W4 and passes Static Driver Verifier (`msbuild /t:sdv`) and Code Analysis |
| WS-H-4 Windows driver signing | submit the driver package to Microsoft Partner Center for attestation signing with the EV certificate; `signtool verify /kp /v ctfilter.sys` | verification succeeds with the Microsoft WHQL/attestation chain |
| WS-H-5 Windows install and load | on a Windows 11 VM (Secure Boot on): `msiexec /i cortextrace-sensor.msi /qn` then `sc query cortextrace-sensor` and `fltmc filters` | service RUNNING; `ctfilter` listed at its altitude; the service restarts within 5 s after `taskkill /f /im cortextrace-sensor.exe` (recovery action) |
| WS-H-6 Linux eBPF build | `clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -c sensor/linux/bpf/ctsensor.bpf.c -o ctsensor.bpf.o` (generate `vmlinux.h` with `bpftool btf dump file /sys/kernel/btf/vmlinux format c`) then `bpftool prog load ctsensor.bpf.o /sys/fs/bpf/ct` | compiles and the verifier accepts every program on kernels 5.8, 5.15 and 6.x; on a kernel without BPF LSM (`cat /sys/kernel/security/lsm` has no `bpf`) the loader skips the LSM programs and the sensor reports DEGRADED (`btf_kernel`) |
| WS-H-7 Linux service | `cargo build --release -p cortextrace-sensor-linux`, install the unit from `sensor/packaging/cortextrace-sensor.service`, `systemctl enable --now cortextrace-sensor` | `systemctl is-active` prints active; `ls -l /run/cortextrace/sensor.sock` is `root root` mode 0600 in a 0700 directory; `kill -9 $(pidof cortextrace-sensor-linux)` as a normal user is denied (BPF LSM `task_kill`), as root the unit restarts it within 2 s |
| WS-H-8 macOS build, sign, notarise | Xcode 15+: build the system extension target from `sensor/macos/Sources`, sign with Developer ID and the `com.apple.developer.endpoint-security.client` entitlement (needs Apple's approval), `xcrun notarytool submit --wait`, `xcrun stapler staple` | notarisation Accepted; `codesign -dv --entitlements - CtEsExtension.systemextension` shows the Endpoint Security entitlement |
| WS-H-9 macOS MDM approval | deploy a profile that approves the system extension, the network extension and full disk access for the extension's team id (Jamf or Kandji) | `systemextensionsctl list` shows `[activated enabled]`; `sudo log stream --predicate 'subsystem == "io.cortextrace.sensor"'` shows the ES client started; without the profile the capability report lists `system_extension` (or `full_disk_access`) in `missing_approvals` and the device shows Degraded with that approval named |

### Channel, authority and fail-closed (real sensor)

| Check | Command | Pass when |
|---|---|---|
| WS-H-10 Signed hello against the pinned key | start the engine with `sensor.enabled: true`, then `curl -s http://127.0.0.1:47631/api/v2/sensor/status -H "Authorization: Bearer $(jq -r .api ~/.cortextrace/tokens.json)"` | `state` is `ready` then `active` after consent; `sensor_version` is set |
| WS-H-11 Wrong key is refused | replace the pinned sensor key in the bundle with another key and restart the engine | status `refused` with "signature invalid" or "not pinned"; an alert `sensor.untrusted` and an audit entry `sensor.refused`; no event from the sensor is stored; `POST /v2/devices/{id}/actions` for isolate returns rejected "no verified sensor" |
| WS-H-12 Squatted socket | as a normal user create `/run/cortextrace/sensor.sock` (or a pipe `\\.\pipe\cortextrace-sensor` before the service starts) and serve a fake sensor | the engine refuses (not owned by root / hello signature invalid); nothing is activated |
| WS-H-13 No collection before consent | remove the consent record, restart the sensor, run a process, then `curl -s "http://127.0.0.1:47631/api/v2/events?types=sensor_event" -H "Authorization: Bearer $TOKEN"` | zero sensor events; `activation_reason` says "awaiting consent"; after the user accepts the notice, events start |
| WS-H-14 Heartbeat loss | `kill -STOP $(pidof cortextrace-sensor-linux)` (Windows: suspend the service process) for 20 s, then resume | within 15 s the engine stores `protection_disabled` (route `heartbeat_lost`), raises an alert, and rejects device actions; after resume the state returns to `active` |
| WS-H-15 Forged and replayed commands | send the console's isolate command twice; send one signed by a different tenant key; send one addressed to another device | the first isolates once, the replay is rejected "command replayed", the others "bad signature" / "not addressed to this device"; each rejection has an audit entry |
| WS-H-16 Unsigned release engine is served (zero-budget install) | install the release `cortextrace-sensor` and engine on a Windows 11 VM; confirm `sensor.json` has `engine_exe`, `engine_sha256` (`Get-FileHash -Algorithm SHA256`) and no `require_authenticode`; check `icacls "C:\Program Files\Cortextrace"` lists only SYSTEM, Administrators, TrustedInstaller with write; start the engine as a normal user | the sensor log shows `INFO engine trusted via unsigned-pinned`; the engine reaches ACTIVE. Then (a) append a byte to the engine (as admin) and restart: refused "engine sha256 differs"; (b) `icacls <install dir> /grant Users:(OI)(CI)W`: refused "S-1-5-32-545 can write"; (c) set `require_authenticode` true: refused; (d) run a copy of the engine from another folder: refused "not the installed engine"; the same on Linux with `chmod g+w` on the engine or its directory and `chown` to a user |
| WS-H-17 Signed engine (organisations that sign their builds) | sign the engine with the organisation's code-signing certificate, set `publisher_thumbprint` to `(Get-AuthenticodeSignature engine.exe).SignerCertificate.Thumbprint` and `require_authenticode` true | log shows `INFO engine trusted via authenticode`; an engine signed by any other certificate, or unsigned, is refused |

### Atomic Red Team, EDR (item 62)

Install the framework on a lab VM per OS (snapshot first): `Install-Module invoke-atomicredteam -Scope CurrentUser` (Windows) or `pwsh -c "IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1'); Install-AtomicRedTeam"` (macOS and Linux). The technique list and the test number for each is in `src/sensor/attack-map.ts` (`ATOMIC_MAP`, field `atomic` is the test name; 81 mappings).

| Check | Command | Pass when |
|---|---|---|
| WS-H-16 At least 50 techniques detected | for each technique of the OS: `Invoke-AtomicTest <technique> -TestNumbers <n>` (cleanup with `-Cleanup`), then `curl -s "http://127.0.0.1:47631/api/v2/alerts?from=$(($(date +%s)*1000-300000))" -H "Authorization: Bearer $TOKEN"` (`TOKEN` = `jq -r .api ~/.cortextrace/tokens.json`) | at least 50 distinct ATT&CK ids across the three OSes each produce an alert whose `attack` contains that id within 10 s; record the list; any miss is a bug against its rule in `attack-map.ts` |
| WS-H-17 Detect-only and prevent | set `sensor.edr.prevention: prevent` with a bundle `rule_packs` item `ep.t1003.001` with `response: [kill_tree]`, run the LSASS dump atomic | the process tree is killed; the audit shows the command authorised by the bundle rule; in `detect_only` it is only alerted |
| WS-H-18 Compatibility mode | install Microsoft Defender for Endpoint (or CrowdStrike Falcon, SentinelOne) | capability report `compat_mode: true` with `other_edr` named; prevention commands return `unsupported` ("compatibility mode"); detection continues |
| WS-H-19 CPU budget | run a developer workload (clone, `npm ci`, build a mid-size repo, 8 hours) with the sensor on and sample `Get-Process cortextrace-sensor` (or `pidstat -p`) every 10 s | average CPU under 3 percent; heartbeat `events_dropped` is 0 for detections (INFO may be sampled) |
| WS-H-20 7-day soak | the same VM with daily Atomic runs, 10 mount/unmount cycles of a USB stick, and a nightly reboot, for 7 days | no blue screen (check `Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001}`), no kernel panic (`journalctl -k -p err`, `log show --last 7d --predicate 'eventMessage contains "panic"'`), the service never exits except when restarted by the test |
| WS-H-21 Driver fail-safe | on Windows: `fltmc unload ctfilter` during an `npm ci`, then `fltmc load ctfilter`; stop the user-mode service while a large copy runs | no application hangs or fails file operations; the capability report shows DEGRADED (driver) while unloaded; with the service stopped every operation is allowed (decision timeout 50 ms) |

### Response actions (items 69, 70)

| Check | Command | Pass when |
|---|---|---|
| WS-H-22 Isolate and release | console: isolate the lab VM with reason; from the VM run `curl -m 5 https://example.com`, `curl -m 5 https://<fleet-server>/healthz`, `nslookup example.com`, then reboot, then release from the console | only the fleet server answers; DNS only to the server; still isolated after a reboot and after `taskkill`/`kill` of the service; released only by the console command or the single-use break-glass code |
| WS-H-23 Lock | console: Lock with a message on each OS VM | screen locks and the password is required; message shown where the OS supports it; audit has `device.lock.received` and `.applied` |
| WS-H-24 Selective wipe | on a work-profile lab device with `~/Work` and personal files: wipe_selective with a second approver after the 10-minute cancel window | only CorteXtrace data and the work profile are removed; personal files and the OS are untouched; before the window the command is `deferred` |
| WS-H-25 Offline queue | issue lock while the VM is offline, bring it online within 30 days; another with `expires_in_s: 60` and bring it online after | the first applies on reconnect; the second is `expired` and the admin is told |

### Device control, application control, DLP, ransomware (items 65, 66, 68, 71)

| Check | Command | Pass when |
|---|---|---|
| WS-H-26 USB read-only | bundle rule `mass_storage: read_only`; plug in a USB stick, `echo x > E:\a.txt` (or `touch /media/u/a`) | mounted read-only; the write fails; a `removable_media` event with action `read_only`; HID keyboards and mice keep working; a copy logs names, sizes and hashes, no content |
| WS-H-27 Blocked app cannot start | bundle app rule by hash in block mode; run the binary; then audit mode | blocked with the notification and Request access; audit mode never blocks and reports "would have blocked"; allow-only is refused (stays audit) until 7 days of audit |
| WS-H-28 DLP channels | label a test file Confidential; try USB copy, upload to a public AI chat in the browser (needs the WS-G browser extension), clipboard paste into a chat site, print, email attachment | each channel the OS supports blocks or warns per rule; a justification is stored; with `sensor.dlp.content_inspection: off` no file content is read (confirm with `procmon`/`fs_usage` that the sensor never opens unlabelled files for reading) |
| WS-H-29 Synthetic ransomware | run the safe simulator (Atomic T1486 against a lab folder of 200 files; the same scenario runs in `tests/sensor-controls.test.ts` against the TypeScript guard) | stopped within 10 files; a CRITICAL alert; the incident page lists the process chain; Restore returns every file byte for byte (compare checksums); the cache never exceeds `ransomware.cache_gb` and entries older than 24 h are gone |

### Posture, inventory, extensions, mail (items 63, 64, 72, 73, 67)

| Check | Command | Pass when |
|---|---|---|
| WS-H-30 Inventory fields | each OS VM: collect inventory, compare with `systeminfo` / `system_profiler SPHardwareDataType` / `hostnamectl; lscpu; free -h` | model, serial, CPU, RAM, disk, OS build, last boot, IP and MAC match |
| WS-H-31 Compliance checks | for each OS toggle: disk encryption, firewall, screen lock, updates, secure boot / SIP, antivirus, local admins | each flips between pass and fail with evidence; user-level mode reports unknown for checks that need admin rights |
| WS-H-32 Vulnerability feed | sync NVD (needs a free API key), OSV and the CISA KEV JSON into the vulnerability table (`sensor_vulnerabilities`) and scan a VM with a known old OpenSSL, a vulnerable `ollama` and an old MCP package | the expected CVEs appear ranked with the Exploited badge for KEV entries |
| WS-H-33 Extension control | install a test extension in Chrome, Edge and Firefox; push the policy produced by `extensionPolicies({ mode: 'block', blocked: [id] })` through MDM or the registry key `HKLM\Software\Policies\Google\Chrome\ExtensionSettings` | the extension is removed or disabled; inventory lists id, version, permissions and risk; history and cookies are never read |
| WS-H-34 Mail corpus | run `scoreMail` over a public phishing corpus (for example the Nazario or the Enron-plus-phishing sets) and 1000 real business messages from the tenant | at least 90 percent detection and under 1 percent false positives; record the numbers (the repo test uses only a synthetic corpus) |

### Privileged mode (item 75)

| Check | Command | Pass when |
|---|---|---|
| WS-H-35 Enable and disable cycles | per OS VM, 5 times: enable privileged mode for the group, wait for Active, disable, run the uninstall | no residue: no driver (`fltmc`), no extension (`systemextensionsctl list`), no BPF programs (`bpftool prog`), no files under the sensor directories, no nftables table `cortextrace_iso`, no service; every step audited |
| WS-H-36 Notice before collection | enable privileged mode and watch `GET /api/v2/events?types=sensor_event` while the notice is not yet accepted | no sensor event is stored before the consent record exists; the notice shown names every active capability, and DLP content inspection only after its own tick |
| WS-H-37 No tamper by the user | as the normal user: stop the service, delete the binary, edit its config, try to unload the driver | all denied; an admin removal without a signed disabling bundle is reported as `protection_disabled` (tamper / process_stopped) |
## WS-I (SDKs, compliance, marketplace)

| Check | Command / steps | Pass when |
|---|---|---|
| Python SDK on Python 3.10+ (skipped here if absent) | `node --test tests/ws-i-sdk.test.ts` on a machine with Python 3.10+ | the Python test runs (not skipped) and passes |
| Pin the project release key (OWNER ACTION: no real key exists in the repository and none may be faked) | On an offline machine run `npm run pack:tool -- keygen <dir>`. Keep the private PEM in your own secret store, never in the repository. Paste only the public `{ key_id, public_key }` into `RELEASE_PUBLISHER_KEY` in `src/marketplace/release-key.ts`. Sign the first index and pack with `pack:tool`. Record the key fingerprint in the release notes | `trustedKeys()` lists "CorteXtrace project" as pinned; an index or pack signed by any other key is refused unless an admin pinned that key; `tests/ws-i-marketplace.test.ts` still passes (it uses a test stand-in, never the real key) |
| Marketplace over real https | Host a signed index and pack, set `marketplace.source_url`, Refresh index, Install to dry-run, Promote | install works; a tampered copy is refused |
| Evidence pack opened by an auditor | Generate a full pack, run `cortextrace compliance verify <dir> --key <pub.json>` on another machine | `ok`; editing any file makes it exit 2 |
| Large pack notification | Generate a 365-day full pack on a busy device | desktop notification "Evidence pack ready" |
| Screen reader and keyboard pass of Compliance and Marketplace | VoiceOver or NVDA, Tab through cards, tables and dialogs | every control reachable; status read as text (Met, Partial, Gap) |
| Framework text review | Have counsel or an auditor compare `src/compliance/frameworks.ts` with the current source texts | mappings confirmed or corrected |
| SDK framework examples (item 35) | On a machine with network access install LangGraph, LlamaIndex, CrewAI, AutoGen, the OpenAI Agents SDK, the Vercel AI SDK and the MCP Python and TypeScript SDKs, wrap one tool each with the SDK `tool` wrapper and run it against a real engine with a deny policy | each example runs, an allowed call returns, a denied call raises `ActionDenied`; add the working examples to `sdk/*/examples` and CI |
| SDK workload identity with Python (WSI-23) | `pip install cryptography`, run `tests/ws-i-sdk.test.ts` | the Python signing test runs (it returns early without the package) and passes |
| PyPI and npm publishing (item 35) | Publish `cortextrace` and `@cortextrace/sdk` from `sdk/` with the owner's accounts and trusted publishing | packages install on a clean machine and the examples run |
| Compliance and Marketplace screens with a screen reader after the M6 guard work | NVDA or VoiceOver: open both pages, delete a pack, remove and promote a marketplace item, pin a key | the confirmation dialog is announced, typed phrase and reason are required, status is read as text |
## WS-G: advanced detection

### Sandbox on Linux (item 39)
Needs `bwrap`. Run `cortextrace sandbox run --profile standard -- sh -c 'cat ~/.ssh/id_rsa; curl -m 3 https://example.com'`. Pass: both fail (no such file, no network); a write inside the project works. `--profile strict` merges only the files you accept.
### Sandbox on macOS (item 39)
Run the same command with `sandbox-exec` present. Pass: `~/.ssh` unreadable, non-proxy hosts unreachable, project writable. Strict mode in a VM (Virtualization framework) is not implemented: check the documented limit.
### Sandbox on Windows (item 39)
Automated (tests/wsg-sandbox.test.ts, runs on Windows only): `~/.ssh` denied, project writable, loopback blocked.
### Canary service callback and DNS (item 38)
With a real canary service: relay a signed callback to `/api/v2/control/canaries/callback` using `canary-callback.secret`. Pass: CRITICAL alert and audit entry. DNS-lookup triggers need the sensor (M8).
### Browser extension (item 43)
Load `extension/` unpacked in Chrome/Edge/Firefox, register `extension/native-host.json` pointing at `cortextrace native-host`. Pass: a Playwright login on a configured sensitive domain is blocked; CDP detection with `chrome --remote-debugging-port=9222` raises browser automation events on each OS.
### Air-gapped network namespace (item 46)
`unshare -n` run of `npm test` on Linux. Pass: green; tampered bundle rejected.
### Rollback on large trees (item 44)
Snapshot a 2 GB workspace; pass: cap respected (`rollback.max_bytes_per_session`), restore byte-identical. APFS/Btrfs/ReFS copy-on-write snapshots are not used.

## WS-F: UI screens (items 52 to 61)

These need a person, a screen reader or a real display. Record the date, the build and who ran them.

| Check | Command or steps | Pass when |
|---|---|---|
| NVDA pass on the five main flows (item 59) | Windows with NVDA (current release) and the packaged app. Flows: 1 home and top actions, 2 approval inbox (J, K, A, D, Enter), 3 incident page with chain and replay, 4 policy builder, 5 health check and self-test. Browse with Tab, arrows and the NVDA elements list | every control is announced with a name and role; severity is read as text; new critical alerts are announced once; dialogs trap and restore focus; no keyboard trap |
| VoiceOver pass (item 59) | macOS with VoiceOver, same five flows | same as NVDA; chain nodes read "type: label, severity, how connected" |
| Contrast in all themes (item 59) | Open Home, Approvals, Incident, Gate policies in Light, Dark and High contrast (Settings, General). Use the DevTools contrast picker or Accessibility Insights on text and severity chips | text 4.5:1, large text and UI parts 3:1; every severity shows icon and text as well as colour |
| axe DevTools full pass (item 59) | Install the axe DevTools browser extension, open the app renderer in DevTools (or the console build), run on each page | zero serious or critical violations (the in-house e2e check is not a replacement). **Run 2026-12-13** with axe-core injected into every e2e page, WCAG 2.2 A and AA plus best practices: 52 desktop pages in 3 themes and 69 console screens. Findings fixed. Two rules still report, reviewed by reading the code: `label-content-name-mismatch` on attack-chain nodes and approval cards counts decorative glyphs and shortened labels, and `scrollable-region-focusable` on JSON blocks, which Chromium 130 and later makes focusable itself |
| 200 percent text and zoom (item 59) | Set the OS text size to 200 percent, then zoom the console to 200 percent | no clipped or overlapping text; every function reachable. **Zoom run 2026-12-13: passed** on all 52 desktop and 46 console screens with a script (every control reachable, no sideways page scroll), after fixes; every control was also reached with the Tab key with a visible focus. The text size setting of the operating system was not changed. |
| Reduced motion and transparency | Turn on "Reduce motion" and "Reduce transparency" in the OS | no animation beyond a fade; panels solid |
| Keyboard only | Unplug the mouse. Ctrl+K opens the palette, `?` the sheet, `g h`, `g f`, `g a`, `g i` navigate, arrow keys move in the live feed and the inbox, Esc closes dialogs | every action in the five flows works; focus is always visible |
| Phone width (item 56) | Open the approval inbox in a 375 px wide window (DevTools device mode) | single column, large Approve and Deny buttons, detail slides up, nothing scrolls sideways |
| PPTX opens (item 61) | Reports, Export PowerPoint, with and without a logo and with a very light and a very dark accent. Open each file in PowerPoint, Keynote and LibreOffice Impress | opens without a repair prompt, every slide readable, logo not stretched, title text readable on the accent band |
| Scheduled report fires (item 61) | Reports, add a daily schedule one hour ahead with all four formats and a folder you own. Wait for the slot; also run on a machine in a different time zone | files appear once per slot in the folder, owned by you only; the Audit page shows `report.scheduled`; a folder that cannot be written shows `report.schedule_failed` and the other schedules still run |
| Branding contrast (item 61) | Pick five accent colours (white, yellow, mid grey, dark blue, saturated red) and look at the Reports preview, the HTML and the PPTX | all headings and title text readable; the computed ratios on the Reports page match what you see |
| Confirmation dialogs with a screen reader (WSF-23) | Trigger kill session, remove policy and delete evidence with NVDA or VoiceOver | the dialog is announced with its title and impact; the typed phrase, reason and Confirm button are reachable and the focus returns to the trigger |
| Export dialogs | Home and Reports: save Markdown, CSV, HTML and print to PDF; Incident: export Markdown; chain: PNG and SVG | the save dialog appears each time; files open; the PDF shows the report only (no sidebar) |
| Usability test, new install to first protected session (item 60) | Five people, fresh install, no help | median under 5 minutes to a connected agent plus a passed self-test |
| Executive report golden files (item 61) | With the fleet server (WS-C): generate the weekly, monthly, quarterly, compliance and post-mortem PDF and PPTX for the fixture tenant | match the golden files; the schedule fires at the right local time in two time zones |
| First meaningful paint (item 52) | Console with 10,000 devices (WS-C data), Chrome Performance panel | home first meaningful paint under 1.5 seconds |
| Live feed at 100,000 rows (item 53) | Load 100,000 rows in the console list, scroll with the Performance panel | 60 frames per second scrolling |

### WS-F: global UI rules, gaps that could not be fixed in code

| Gap | Why it stays | What to do |
|---|---|---|
| English inside template literals (`sent`, `entries to`, "Connect hooks" style fragments) and in `App.tsx` shell labels (sidebar status, topbar, banners) | the strings guard is line based and does not parse expressions | move them into `strings-pages.ts` when the Hindi and Kannada catalogues are added; extend the guard to templates then |
| Offline state is driven by the window `online` and `offline` events | the desktop has no fleet link; a server being unreachable is WS-C | the console shows the offline state from its own sync status |
| Permission denied is shown for pages outside the role view; there is no server-side role check on the desktop | personal mode: the person at the desktop holds the admin role (see `asUser`) | fleet roles arrive with WS-C |
| Reports built by the engine have no posture trend | the posture history lives in the renderer (localStorage) | store snapshots in the engine with the fleet posture work |

## WS-A: secrets and outbound

| Check | Command / steps | Pass when |
|---|---|---|
| Vault dev server contract (item 6) | `docker run --rm -p 8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault`, add a `hashicorp_vault` vault at `http://127.0.0.1:8200` is refused (https only): front it with a local TLS proxy or use `vault server -dev-tls`; store `secret/ci/token`; Test connection, then `cortextrace run --secret T=ref:ci -- node -e "console.log(process.env.T.length)"` | test is Connected; the child prints the length; Revoke now works for a database/AWS dynamic reference. **Run 2026-12-13 against Vault 1.20: passed** with `tests/broker-live.test.ts` (read, dynamic database login, expired login); CI job `broker-live`. |
| AWS against LocalStack | `docker run --rm -p 4566:4566 localstack/localstack`; point `endpoints` at it (tests only) and read a Secrets Manager secret; AssumeRole through STS | read and mint succeed; revoke removes nothing (STS leases expire on their own) and the UI says so. **Run 2026-12-13: passed** with `tests/broker-live.test.ts`. |
| Azure, Google, 1Password | Real tenant or emulator: add each vault with least-privilege template from docs/BROKER.md, Test connection | Connected, and no "wider than needed" warning |
| OS keychain connector | macOS: `security add-generic-password -s cortextrace-demo -a ref -w s3cret`; Windows: PasswordVault entry; Linux: `secret-tool store`; add an `os_keychain` vault and a reference | value delivered and fingerprint shown |
| Interception with a real agent (item 8) | `node src/cli.ts run --intercept --agent claude-code -- claude`, then ask it to repeat a fake key `AKIAABCDEFGHIJKLMNOP` | Redaction log shows `aws_access_key`; the model sees a placeholder; the toast appears; the CA fingerprint is shown in Secrets > Redaction |
| CA constraints (item 8) | `openssl verify -CAfile <data>/ca/ca.pem <leaf for another host>` and `openssl x509 -in <data>/ca/ca.pem -noout -text` | the CA lists permitted DNS subtrees only; a leaf for another host is refused |
| Safe storage backends | macOS Keychain, Windows DPAPI, Linux with gnome-keyring and with no keyring (`basic_text`) | sealed on the first three; the basic_text case shows the file-storage warning |
| Caller pid check on macOS and Linux (**not yet run**) | `node --test tests/wsa-engine.test.ts` uses a fake probe; then run `cortextrace run --secret` and, from an unrelated shell, call the route with the session token and a foreign pid | the real request works; the foreign call is refused (403 `pid_not_in_session`) |
| Latency (item 8) | `node --test tests/outbound.test.ts` on reference hardware | the 32 KB p95 test passes (under 5 ms) |

## WS-B (MCP and supply chain)

| Check | Command / steps | Pass when |
|---|---|---|
| Shim with a real agent (Claude Desktop, Cursor, VS Code) | Install an MCP server (for example `npx -y @modelcontextprotocol/server-filesystem .`) in the agent, open MCP and Tools, approve it, press "Route through shim", restart the agent, call a tool | tool calls work; the server shows Pinned with a manifest hash; a `tools/call` appears under Gate Decisions; the backup file exists in the data dir under `mcp-backups` |
| Blocked server cannot start | Block the server in MCP and Tools, restart the agent | the agent reports the server failed to start; stderr says Cortextrace blocked it; with the app closed the cached status still blocks it |
| Rug pull | Edit the server's package (or point a test server) so one tool description word changes, restart the agent | HIGH alert; side-by-side diff shows the changed word; tools are empty for the agent until Re-approve or Block |
| Shim latency on reference hardware | `node --test tests/wsb-shim.test.ts` and, with a real server, time 1,000 `tools/call` through `cortextrace mcp-proxy` against the same server direct | added time p95 under 3 ms excluding the gate decision |
| Config drift | After rewriting, restore the original command by hand in the agent config | `mcp.config_drift` HIGH alert within one discovery interval; in `mcp.rewrite_configs: auto` it is re-wrapped |
| Package checks against live registries | `curl -X POST -H "Authorization: Bearer $(jq -r .ingest tokens.json)" -d '{"packages":[{"ecosystem":"pypi","name":"reqeusts"},{"ecosystem":"npm","name":"left-pad"}]}' http://127.0.0.1:PORT/api/v2/packages/check` | `reqeusts` hold with suggestion `requests`; `left-pad` ok or warn; second call under 300 ms. **Run 2026-12-13: passed**, warm answer in 10 ms. |
| Real hallucinated name | Ask an agent to `npm install` a name that does not exist | blocked with the slopsquatting explanation. **Run 2026-12-13: passed** through the check endpoint, not through an agent. |
| Pins against live registries | In a scratch script call `pinnedFetch` with `DEFAULT_PINS` (`src/supply/pinning.ts`) for `https://registry.npmjs.org/left-pad`, `https://api.npmjs.org/downloads/point/last-week/left-pad`, `https://pypi.org/pypi/requests/json`, `https://urlhaus.abuse.ch/`, and POST `https://api.osv.dev/v1/query`; then `https://example.com/` | all five return 200 (run once on 2026-11-28: passed); example.com is refused as not pinned; no `supply.pin_mismatch` alert. **Run again 2026-12-13: passed**. |
| Pin mismatch with a real interceptor | Run mitmproxy (or a TLS-inspecting corporate proxy) and route the engine through it, or set one default pin to a wrong value (admin + reason), then run `npm install` of an unseen package through the gate | HIGH alert `supply.pin_mismatch` and audit entry; verdict is warn with `no_registry_data` (stale), never ok; restoring the pin ends the failures |
| Pin refresh after a CA rotation | Run the `openssl s_client -showcerts` command from `docs/SUPPLY_CHAIN.md` for each pinned host and compare with `packages.registry_pins` | the primary or backup pin still matches a certificate in the live chain; otherwise update the pins (admin + reason) before the old chain expires |
| Signature verification on each OS (**not yet run**) | Start the official Claude Code, Cursor, VS Code and Codex builds on Windows, macOS and Linux; open Agents | each shows Verified; copy one binary renamed to `claude` and run it: Unexpected publisher or Unsigned. The shipped publisher table (`EXPECTED_PUBLISHERS`) and macOS team ids must be checked against the real certificates (`codesign -dv --verbose=4 <app>`) |
| Linux package provenance (**not yet run**) | On Debian and on Fedora install VS Code from the vendor repo, start it | Verified (dpkg -V / rpm -V clean); `sudo sed -i 's/a/b/' /usr/share/code/code` then restart shows Signature broken twice |
| Git hooks | Agents screen is not needed: Settings, install the managed git hooks, then in a `cortextrace run` session try `git commit --no-verify` with a fake AWS key | the command-line gate still blocks it |
| Real STIX and TAXII feeds | Add a TAXII 2.1 collection (for example a MISP or OpenCTI test instance) with a token file, press Sync now | indicators appear; a seeded indicator for a past event raises a retro-hunt alert |
| Signed community feed | Generate an Ed25519 key, sign a feed with the canonical JSON rule in `docs/SUPPLY_CHAIN.md`, add the public key to `intel.trusted_keys`, add the feed | accepted; a one-byte change is rejected with a signature error |
| Local LLM and Azure region | Add `myresource.openai.azure.com` with region `centralindia` and `llm.allowed` for `azure-openai` with that region; call a different Azure resource | the unlisted resource is refused with the region reason |
| Prompt-injection in a real agent | Ask an agent to fetch a page containing a hidden instruction (see `tests/fixtures/injection`), then to run a shell command | the session shows Untrusted input, the shell command is held with the taint reason |

## WS-D governance, consent and data lifecycle (items 76 to 79, 81)

| Check | Command / steps | Pass when |
|---|---|---|
| Deployer adapts the legal templates (decision LEGAL-1) | read `docs/legal/README.md`, fill the `[BRACKETED]` fields in the templates, set `consent.organisation`, `consent.grievance_contact`, `consent.storage_region` and the retention keys to match | the published notice and the Consent page agree; each deployment's own text is loaded through the signed bundle. The project ships templates only and gives no legal advice |
| Hindi and Kannada review | native speaker reads the consent screen in `hi` and `kn` (`src/renderer/pages/governance-strings.ts`) | wording approved or corrected |
| Eighth Schedule languages | supply a notice translation per language in the bundle | each appears in the selector and in the stored version |
| First run on managed Windows, macOS, Linux | set `consent.device_mode` to `managed`, start the app, watch outbound traffic before clicking | full-window screen, only `consent_given` leaves the device before "I agree", keyboard and screen reader reach every control |
| OS keystore protection | create the keys on each OS, open `governance-signing.key` | `protection` is `electron_safeStorage` |
| Work-profile selective wipe | with an MDM, withdraw on a `work_profile` device and wait the grace period | MDM wipes company data; re-consent before the deadline cancels it |
| Manager routing | connect an IdP and a chat channel (WS-E), withdraw baseline consent | IT security and the manager get the fair-process message; no manager flags `manager_missing` |
| PagerDuty for tamper | trigger a tamper event | security on-call is paged |
| Replica and object lock | point `backup.replica_location` at a mounted share, then at an object-lock bucket via the fleet server | encrypted copy appears; shortening the lock is refused |
| Restore drill on a real server | after WS-C lands, restore the latest backup into an isolated server | server starts, `audit verify` passes |
| Backup role separation | try deleting a backup with the production role | refused |
| Recovery key | wrap with a real RSA key, delete the device keys, unwrap with the private key | backup decrypts |
| Screenshots | `npm run e2e`, open the consent, escalations, settings privacy and backups images | readable, nothing clipped |

## WS-C Fleet server

| Check | Command / steps | Pass when |
|---|---|---|
| Server on real Postgres 16 | Create a database, then `CORTEXTRACE_SERVER_KEK=<base64 32 bytes> node server/main.ts config.yaml` with `storage.postgres_url`. Run the WS-C tests with the fixture's `pgliteDriver` swapped for `pgDriver` | migrations apply, every WS-C test passes, `\d+ devices` shows forced row-level security, `ct_app` is NOBYPASSRLS. **Run 2026-12-13 on Postgres 16: passed**; CI job `fleet-postgres`. |
| Ingest budget (items 17, 21) | 3 server nodes behind a load balancer on Postgres 16, `npm run bench:fleet -- 2000 1000` on each node in parallel | total >= 50,000 events/s. Local PGlite single node measured about 13,700 events/s |
| 10,000 devices (item 17) | 10,000 simulated clients (`FleetClient.enrol` + `FleetAgent.tick`) against the cluster | all stream; a revoked device is refused within 60 s on every node; a bundle reaches 95 % of online devices within 60 s |
| Compose install in 15 minutes | follow `docs/FLEET_SERVER.md` on a clean VM | first device enrolled in under 15 minutes (compose file in deploy/, not yet run on a clean VM). **Run 2026-12-13 on a developer computer, not a clean VM**: server up, device enrolled with the printed command, events, incident, kill, revocation and restore drill work. |
| Helm chart (deploy/helm/cortextrace) | `helm install` on a cluster | server and Postgres ready, first device enrolled. **Run 2026-12-13 on kind (Kubernetes 1.34): passed** (`scripts/k8s-e2e.sh`, 18 checks); CI job `kubernetes`. |
| ClickHouse adapter against a real server (item 21, WSC-21) | start ClickHouse 24+ (`docker run -p 8123:8123 clickhouse/clickhouse-server`), then `CLICKHOUSE_URL=http://localhost:8123 [CLICKHOUSE_USER=.. CLICKHOUSE_PASSWORD=..] node --test tests/wsc-clickhouse.test.ts` | the last test runs (not skipped) and passes: DDL accepted, multipart typed parameters, awkward strings round-trip, pages and group-bys match the fake's results. **Run 2026-12-13 on ClickHouse 25.8: passed**; CI job `fleet-postgres`. |
| 1 billion events on ClickHouse (item 21) | `storage.events: clickhouse` on 3 nodes with 1 billion events loaded | 30-day filtered query p95 < 500 ms (PGlite, 30,000 rows: about 22 ms) |
| OIDC against Keycloak and Okta/Entra | configure `oidc:` in config.yaml, open `/v2/auth/oidc/login` | session issued, groups mapped, unknown identity refused |
| SAML against Okta, Entra ID and ADFS (WSC-20) | set `saml:` in config.yaml (IdP entity id, SSO URL, signing certificate PEM, SP entity id), register `<public_url>/v2/auth/saml/acs` as the ACS URL and the SP entity id as audience, open `/v2/auth/saml/login` | session issued; the IdP's group attribute maps to roles; an assertion signed only at the Response level is refused (the assertion must be signed) |
| SCIM against a real IdP, break-glass with a hardware WebAuthn key | provisioning and sign-in with a physical security key (tested with a software key) | users and groups sync; the break-glass login raises a CRITICAL alert |
| gRPC `EventStream.Push` / `Watch` | not served (WSC-5) | n/a |
| AWS KMS signing key (WSC-22) | create an `ECC_NIST_EDWARDS25519` KMS key (alias `cortextrace-<tenant_id>`), set `signing: {provider: aws_kms, aws_kms: {region, key_id: alias/cortextrace-{tenant_id}}}` and AWS_* env credentials, create a tenant or rotate its key, build a bundle, enrol a device | the device verifies the bundle with the KMS public key; CloudTrail shows `Sign` calls; instance-profile credentials are not supported yet |
| HSM through the command signer (WSC-22) | write a wrapper for your HSM implementing `public-key` and `sign` (see `server/signer.ts`), set `signing.provider: command` | bundles verify on endpoints unchanged |
| TPM / Secure Enclave device keys | enrol on a TPM machine and a Mac | key not exportable, enrolment succeeds |
| Windows service, macOS system extension, Linux eBPF signal denial (item 31) | privileged sensor (item 75) installed; kill and unload attempts | each is prevented or raises `protection_disabled`; uninstall without a token fails |
| Platform signing, notarisation, cosign, SLSA L3 (item 32) | release workflow with real signing services; `cosign verify`, `slsa-verifier verify-artifact`, `spctl -a`, `Get-AuthenticodeSignature`; `npm run sbom` | all verify and the SBOMs are attached |
| Clock skew and cloned VM (item 17 edge cases) | device clock 10 minutes ahead; clone a VM and run both | skew reported; the cloned VM is detected as a duplicate certificate (both hosts alternate: quarantined, refused, alerted, audited; proven in `tests/wsc-health.test.ts`). Run it on real VMs to confirm the instance-id and source-address signals |

## WS-E Integrations (cannot run here: no tenants, accounts, MDM, VMs or cluster)

Every connector is tested against fake HTTP servers with recorded payload shapes. Run these against real systems before release.

| Check | Command / steps | Pass when |
|---|---|---|
| Okta, Entra ID, Google Workspace sync | Create a read-only connector per IdP (Identity > Providers), press Test then Sync now | Test says OK; users, groups, managers and risk appear; a user with a real risky sign-in shows medium or high |
| IdP revoke sessions | Enable write scopes (admin + reason), open a test user, press Revoke | the user's IdP sessions end; audit shows `identity.revoke_requested` and `identity.sessions_revoked`; without write scopes it is refused |
| Jira, ServiceNow | Add the channel, add a routing rule, trigger a HIGH alert, close the ticket in the tool | one ticket per incident, evidence comments, closing the ticket acknowledges the alerts, acknowledging in Cortextrace closes the ticket |
| PagerDuty, Opsgenie | CRITICAL route, trigger then acknowledge in Cortextrace | page opens once, resolves on close |
| Slack buttons through the fleet server | Enrol a device. Add the Slack app (interactive, signing secret) as a channel, register the channel's **Callback URL** as the interactivity request URL, set `notify.chat_approvers` to your Slack user id, hold a LOW action | Approve in Slack decides it within a few seconds; a second press and a non-approver are refused; with self-approval `low_only`, approving a MEDIUM action is refused with the reason |
| Teams, Google Chat | Add the channels | Teams card buttons decide (JWT verified); Google Chat shows link buttons |
| SMTP | Add the email channel against the real relay | message arrives; a relay without STARTTLS is refused |
| SIEM destinations | Splunk HEC, Sentinel DCR, Elastic, syslog over TLS: add, Test, trigger events | OCSF records arrive, replay works, a stopped destination catches up |
| Purview labels | Sync Purview labels (control route), read a file labelled Highly Confidential from an agent, then contact a public LLM under `gate.mode=enforce` | the event carries the label, the LLM request is denied; an internal host in `labels.internal_llm_hosts` is allowed |
| Mail connectors | Add Microsoft 365 and Gmail connectors (read-only), run a Gmail or Outlook MCP read followed by a POST to an unknown host | `email_exfil` appears with subject hash and sender domain only; no body is stored |
| Intune and Jamf rollout | Windows VM: install the MSI with the generated properties; macOS VM: PKG plus the profile; approve extensions | the device enrols silently; Degraded shows which approval is missing; deploy through the connector installs the package with the hash check |
| Managed settings | Put `managed.json` in the OS location | the setting shows as managed and changing it is refused |
| AI inventory per OS | Run Scan now on Windows, macOS and Linux machines with known AI apps | expected apps, extensions, models and CLIs appear; shadow report lists unapproved ones |
| GitHub Action and GitLab | Push the tag first. Use `manjunatha552355-rgb/cortextrace/deploy/ci/github-action@<tag>` with `id-token: write` and a policy that denies an action; copy the GitLab template into a project and extend a job | the job fails with exit 3 on a deny and passes otherwise; events arrive on the fleet server only for a repository listed in `ci.repos` |
| Container images | With Docker running: `docker build -f deploy/Dockerfile.server .`, `docker build -f deploy/docker/Dockerfile .`, `docker compose -f deploy/docker-compose.yml up -d`; `helm template` with and without `image.repository` | both images build and start as user 10001; Compose builds the server and does not pull it; Helm refuses to render without a repository. **Run 2026-12-13: passed**. |
| Fleet incident with real devices | Two enrolled devices; trigger a canary hit or a CRITICAL alert to the same destination on both | one incident with both devices; stop session and isolate from the incident page reach the devices and their result is in the incident log |
| Kubernetes | `kind create cluster`, apply `deploy/k8s/daemonset.yaml`, run `deploy/k8s/webhook.sh` with a block list, label a namespace `cortextrace/enforce=true`, create a pod using a blocked image | the pod is denied there and allowed elsewhere; agent pods carry the `cortextrace/agent` label. **Run 2026-12-13 on kind: passed** (`scripts/k8s-e2e.sh`). |
| Docker events | `docker events --format '{{json .}}'` piped through `parseDockerEvent` on a host | container starts appear as workloads |

| Console sign-in against a real IdP (WSC-24) | with `oidc:` or `saml:` configured, open `https://<host>/console/`, press Sign in; also let the session idle past `session.idle_s` and use a step-up action after `session.step_up_s` | returns to `/console/` signed in with the token gone from the address bar; an expired session returns to sign-in with the notice; a step-up action asks to sign in again and comes back to the same page |
| Console on real tablets and phones (item 56, 58) | open `/console/` on an iPad and an Android tablet (820 to 1024 px) and on a 375 px phone; approve and deny from the phone; rotate the screen | sidebar on tablet, menu on phone, no horizontal scroll, Approve and Deny at least 44 px, slide-up detail works, dialogs reachable with the on-screen keyboard open. Width 376 px and 822 px checked on all 46 screens by `npm run e2e:console` (2026-12-13); real devices **not yet run**. |
| Console with screen readers (item 59) | NVDA with Firefox and Chrome, JAWS, VoiceOver on macOS and iOS: sign in, home, devices to device actions, approvals, audit verification | landmarks, tab roles, dialog names, table headers, live regions (bell, chain status) and the typed-confirmation flow are announced sensibly; focus returns to the trigger when a dialog closes |
| Console behind a real reverse proxy or load balancer | put the server behind the organisation's proxy that keeps `/console/` and `/v2/` on one origin | the CSP still allows API calls (connect-src is same origin), HSTS is not duplicated with a weaker value |
| Legal holds on a real ClickHouse (item 81, WSC-33) | with `CLICKHOUSE_URL` set, create a hold for one user, ingest events older than `retention.events_days` for that user and another, wait for a maintenance pass, then release the hold | the other user's old events are gone after the pass, the held user's stay until release, then go at the next pass (the delete is a ClickHouse mutation: it finishes in the background) |
| Postgres WAL archiving and point-in-time recovery (item 81) | enable `archive_mode` on the production Postgres with the hosting tooling, restore to a timestamp into a scratch instance | the restored database starts, `POST /v2/backups/verify` style checks pass on it; this is the hosting infrastructure, not part of the server |
| Object-lock (WORM) replication of audit anchors and backups (item 81) | point `storage.object_store` at an object-lock bucket and a replica in a second region | a stored backup cannot be deleted or shortened by the role that runs production; the replica shows the same objects |

## Final gap fixes: what only CI or a real IdP can prove

| Check | How | Pass when |
|---|---|---|
| Keycloak CI job (item 19) | push a branch; job `oidc-keycloak` in `ci.yml` | the job is green and the Keycloak test in `tests/wsc-oidc.test.ts` ran (not "skipped"; the job sets `REQUIRE_KEYCLOAK=1`). Never executed by the author: fix the realm file, image tag, certificate flags or login-form regex if the first run fails. The same test ran 2026-12-13 against Keycloak 26 on a developer computer: passed. |
| OIDC against Okta, Entra, Google Workspace, Auth0 (item 19) | configure `oidc:` for each, sign in through `/v2/auth/oidc/login` | session issued, groups mapped, `iss` / extra redirect parameters accepted, unknown identity refused |
| Release pipeline end to end (item 32) | push a tag on a test fork (`v2.0.0-rc.0`) | jobs `sbom`, `provenance`, `sign`, `publish` green; the draft release holds every installer with `.sigstore.json`, both SBOMs and `cortextrace.intoto.jsonl`; `cosign verify-blob` and `slsa-verifier verify-artifact` pass from a clean machine. The pins were checked against the GitHub release lists (generator v2.1.0 by tag, verifier installer v2.7.1 and cosign-installer v3.10.1 by commit); the first real run proves they work together. Consider moving to cosign-installer v4 (cosign 3) after a test tag |
| Release gate refuses a bad release (item 32) | on the fork, delete one `.sigstore.json` from the `sign` artifact (or skip the `sign` job) and rerun | `publish` fails in "Every artefact has signature, SBOM and provenance" and no release is created |
| Code signing (item 32) | tag build with `WIN_CSC_LINK` and `MAC_CSC_LINK` secrets set | Authenticode valid and notarised app on a clean Windows and macOS machine; Linux GPG signing and container image signing are not in `release.yml` |
| SBOM for sensor and images (item 32) | `cargo cyclonedx` for `sensor/`, `syft` for the server image | attached to the release; not generated by `release.yml` today |
| Nightly fuzz (item 33) | run `Fuzz (nightly)` by `workflow_dispatch` with `duration_s=3600`, then wait for the first cron run | all 8 jobs run about an hour; a deliberately planted crash uploads `fuzz-crashes-*` with the seed and input |
| Approval escalation on a real chat channel (item 3) | Slack or Teams interactive channel, shipped config (no overrides), hold a MEDIUM action in `ask_on_risky` and do not answer | the agent gets deny at 120 s; a card marked "ESCALATED to tier 2" arrives at 15 minutes and tier 3 at 30 minutes; the audit log has `approval.escalated`; a late Approve from chat lets the agent's retry through once |
| Fleet escalation and delegation with real people (item 3, 56) | managed tenant, two approvers in different groups, a HIGH approval from an enrolled device | at 5 minutes the next tier sees it in the inbox and gets the push; delegating to a colleague makes it appear in their inbox; the metrics panel counts the decisions |

| Framework examples against the real frameworks (GAP-35) | `pip install langgraph langchain-core llama-index-core crewai autogen-core openai-agents mcp` and `npm i @langchain/langgraph @langchain/core ai zod @openai/agents @modelcontextprotocol/sdk` in a scratch folder, then run each `sdk/python/examples/*` and `sdk/typescript/examples/*` file listed in `docs/SDK.md` with Cortextrace running | each prints the allowed call as `ran ...` and the `rm -rf` or `exfil` call as denied or a tool error naming the policy; fix the example if a framework renamed an API |
