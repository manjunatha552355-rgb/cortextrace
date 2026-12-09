# CorteXtrace privileged sensor (items 62 to 75)

**STATUS: the Rust core and the Windows crate build and test with cargo (`cargo build && cargo test`, WSH-31). The kernel drivers, eBPF programs, macOS extension and Linux crate were NOT built, signed, loaded or run here**
(no clang, Swift or Go toolchain, no driver signing, no VMs). The engine side of the same protocol is built and
tested in TypeScript (`src/sensor/`, `tests/sensor-*.test.ts`) against a sensor simulator that implements the same
authority rules. Build, signing, load and acceptance commands are in `docs/V2_MANUAL_CHECKS.md` under "WS-H".

## Layout

| Path | What |
| --- | --- |
| `core/` | Rust core: channel server, hello signing, authority checks (mirror of `src/sensor/authority.ts`), rule engine, ransomware guard, self-protection. OS-independent. |
| `windows/` | ETW consumer and WFP isolation (Rust, `windows` crate) plus the file system minifilter driver (`driver/ctfilter.c`, C, WDK). |
| `macos/` | Endpoint Security system extension and Network Extension content filter (Swift) that feed the core over a local XPC/FFI bridge. |
| `linux/` | eBPF programs (`bpf/ctsensor.bpf.c`, CO-RE, BPF LSM) and the Rust loader (`aya`). |
| `packaging/` | systemd unit, launchd plist, MSI (WiX) fragment, SBOM command. |

## Rules the code follows (review against these)

1. The sensor is a separate, signed package with its own SBOM. The core app stays unprivileged.
2. It collects and enforces nothing until `PrivilegedActivation` passes: fleet-signed bundle with `privileged_mode.enabled`
   and the user's consent record for exactly that notice version, signed by the device key.
3. It never trusts the user-level engine for a privileged decision. Every command needs a fleet-signed command envelope
   or a rule of the applied bundle; isolate, release and restore need the fleet-signed command.
4. The engine is authenticated by OS peer check on connect (SO_PEERCRED, audit token, GetNamedPipeClientProcessId and
   publisher signature). The sensor proves itself with an Ed25519 signature by its install key (pinned in the bundle).
5. Kernel components fail safe: on a driver or program load error the sensor drops to detect-only and reports DEGRADED.
   Nothing here may crash the OS. Every blocking path has a timeout and a default of allow.
6. Compatibility mode: when another EDR is detected (Defender for Endpoint, CrowdStrike Falcon, SentinelOne) prevention
   is off and the capability report says so.
7. No file content leaves the device. Only names, sizes, hashes and rule hits do. DLP content inspection runs only when
   the consent record has its own ticked choice.
8. Tamper protection: the service restarts on kill, its binaries and config are protected by ACL or SIP, a missed
   heartbeat is raised by the engine (`protection_disabled`, route `heartbeat_lost`), uninstall needs the bundle.

## Build (once toolchains exist), summary

See `docs/V2_MANUAL_CHECKS.md`, "WS-H", for the full commands with pass criteria.
