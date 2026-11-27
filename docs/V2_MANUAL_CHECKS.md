# v2 manual checks

Checks that cannot run in the development environment (no Docker daemon, no Terraform, no VMs, no real cloud, no kernel drivers, no MDM, no other agents installed). Run them on a real machine and record the result in V2_PROGRESS.md.

## M1

| Check | Command | Pass when |
|---|---|---|
| Electronegativity scan (item 34) | `npx @doyensec/electronegativity -i src/main` | zero HIGH findings |
| Receiver against LocalStack | `docker run --rm -p 4566:4566 localstack/localstack`, then `cd anchor-receiver && npm test` | the LocalStack test runs (not skipped) and passes |
| Terraform validation | `cd anchor-receiver/infra && terraform init && terraform validate` | `Success! The configuration is valid.` |
| Receiver deployment in test mode | follow `anchor-receiver/README.md` "Deploy to AWS" with `test_mode = true`, then the smoke test | 201 then 409, signed anchors listed; `node src/cli.ts audit verify` shows remote anchors |
| Audit verifier at 100M rows | `node tests/perf/audit.bench.ts 100000000` on reference hardware | `projected_100M_minutes` (here: actual) under 10 |

## M2a

| Check | Command / steps | Pass when |
|---|---|---|
| Claude Code fail-closed hook | Enable Claude Code hooks, set Settings › Gate to "Ask on risky actions", quit Cortextrace, ask Claude Code to run `echo hi` | Claude Code reports the hook blocked the Bash call (exit 2); a `Read` tool call still works |
| Claude Code held action | With Cortextrace running in "Enforce", ask Claude Code to run `git push --force` | the Cortextrace modal appears; Deny blocks the command in Claude Code with the reason |
| Claude Code matcher regex | Inspect `~/.claude/settings.json` after enabling hooks | two `PreToolUse` entries: read-only matcher and the negative-lookahead matcher; Claude Code accepts both (no settings error on start) |
| Cursor fail-closed | Enable Cursor hooks, gate "Ask on risky actions", quit Cortextrace, run a terminal command from the Cursor agent | Cursor blocks it (exit 2). If Cursor ignores exit 2, record it: fail-closed for Cursor then needs a JSON fallback |
| Codex fail-closed | Same as Claude Code with Codex hooks | blocked |
| `cortextrace run` with a real agent | `node src/cli.ts run --agent claude-code -- claude` | Claude Code works; Egress Control shows the session and learned destinations (`api.anthropic.com:443`) |
| Kill on macOS and Linux (**not yet run**) | On a macOS machine and a Linux machine: `git checkout v2/m2a && npm ci && node --test tests/kill-egress.test.ts`. Then a real agent: `node src/cli.ts engine` in one terminal, start an agent session (Claude Code) in another, find its session id on the Sessions page, `node src/cli.ts sessions kill <id> --reason test` | the process-tree test passes in under 6 s; the agent and all its child processes are gone (`ps -ef | grep claude`); a new session of the same agent is denied for 15 minutes, also after restarting Cortextrace |

`npm test` and `npm run e2e` already run on Windows, macOS and Linux in CI (`.github/workflows/ci.yml`).

## WS-H

Everything native in `sensor/` (Rust core, Windows minifilter, ETW, WFP, Linux eBPF, macOS Endpoint Security) is **source for review that was never compiled, signed, loaded or run** (no Rust, clang, WDK, Swift, driver signing, VMs or MDM on the build machine). The engine side (protocol, authority, simulator, fail-closed behaviour, rules, response handling) is built and tested in TypeScript. Run these on real machines and record the result in `docs/V2_PROGRESS.md`.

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
