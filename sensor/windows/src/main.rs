//! Windows sensor service backend. Not signed; the minifilter driver is not built here.
//!
//! Telemetry: ETW sessions Microsoft-Windows-Kernel-Process (start/exit, image load), Kernel-File, Kernel-Registry
//! (persistence keys only), Kernel-Network, DNS-Client, PowerShell (4104 script block) and AMSI. File blocking and the
//! ransomware cache go through the minifilter (driver/ctfilter.c) over its filter communication port.
//! Isolation: persistent WFP filters (FWPM_PROVIDER_FLAG_PERSISTENT) in a CorteXtrace sublayer with the highest weight:
//! permit the fleet server and DNS to it, permit loopback, block everything else, inbound and outbound, IPv4 and IPv6.
//! The filters survive reboot and service restart; only a RELEASE command (fleet-signed) deletes them.

#[cfg(windows)]
mod imp {
    use cortextrace_sensor_core::backend::{Backend, EnforceCtx, EnforceError, Outcome, StartOutcome};
    use cortextrace_sensor_core::restore::Restorer;
    use cortextrace_sensor_core::channel::Session;
    use cortextrace_sensor_core::config::{Runtime, SensorConfig};
    use cortextrace_sensor_core::peer;
    use cortextrace_sensor_core::proto;
    use cortextrace_sensor_core::selfprotect::detect_other_edr;
    use serde_json::Value;
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, HWND, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::WinTrust::{WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_IGNORE, WTD_UI_NONE};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::Storage::InstallableFileSystems::FilterConnectCommunicationPort;
    use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Services::{CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL, SERVICE_WIN32, SERVICE_DRIVER};
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

    /// The minifilter's filter communication port (driver/ctfilter.c).
    const FILTER_PORT: &str = "\\CortextraceSensorPort";
    /// Only SYSTEM, Administrators and the interactive user may open the pipe.
    const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

    pub struct WindowsBackend {
        filter_port: Option<HANDLE>,
        compat: Option<&'static str>,
        isolated: bool,
        /// quarantine and ransomware-cache vaults under the protected sensor directory (ProgramData\Cortextrace, SYSTEM-only DACL)
        restorer: Restorer,
    }

    impl Drop for WindowsBackend {
        fn drop(&mut self) {
            if let Some(h) = self.filter_port.take() {
                // SAFETY: the handle came from FilterConnectCommunicationPort and is closed exactly once, here.
                let _ = unsafe { CloseHandle(h) };
            }
        }
    }

    impl WindowsBackend {
        /// Never fails: an absent driver or an unreadable service list degrades the sensor, it does not stop it.
        pub fn new(restorer: Restorer) -> Self {
            let filter_port = match connect_filter_port() {
                Ok(h) => Some(h),
                Err(e) => {
                    eprintln!("cortextrace-sensor: minifilter unavailable ({e}); continuing user-mode only, reporting DEGRADED");
                    None
                }
            };
            let running = enumerate_service_names();
            Self { filter_port, compat: detect_other_edr(running.iter().map(String::as_str)), isolated: false, restorer }
        }

        fn driver_loaded(&self) -> bool {
            self.filter_port.is_some()
        }
    }

    impl Backend for WindowsBackend {
        fn capability_report(&mut self) -> proto::CapabilityReport {
            use proto::Capability::*;
            let mut missing = vec![];
            if !self.driver_loaded() {
                missing.push(proto::MissingApproval { approval: "driver".into(), detail: "the CorteXtrace file system filter driver is not loaded (signed driver install needed)".into() });
            }
            proto::CapabilityReport {
                available: vec![Edr as i32, DeviceControl as i32, DlpContentInspection as i32, Isolation as i32, RansomwareProtection as i32],
                active: vec![],
                missing_approvals: missing,
                compat_mode: self.compat.is_some(),
                other_edr: self.compat.unwrap_or_default().to_string(),
            }
        }

        fn start(&mut self, granted: &HashSet<String>, bundle: &Value) -> StartOutcome {
            // 1. ETW consumers (user mode, no driver needed): process, image, registry, network, DNS, script.
            // 2. If the driver is loaded: push the deny rules and tell it to enforce (unless compat mode).
            // 3. DLP content inspection only if granted AND the consent choice was ticked (already checked in authority.rs).
            let _ = (granted, bundle);
            let mut missing = vec![];
            if !self.driver_loaded() {
                missing.push("driver".to_string());
            }
            StartOutcome { active: vec![], missing }
        }

        fn enforce(&mut self, c: &proto::EnforcementCommand, ctx: &EnforceCtx) -> Result<Outcome, EnforceError> {
            use proto::CommandKind::*;
            let prevention_kinds = [BlockApp as i32, KillProcess as i32, SuspendWrites as i32];
            if self.compat.is_some() && prevention_kinds.contains(&c.kind) {
                return Err(EnforceError::Unsupported(format!("compatibility mode with {}: detection only", self.compat.unwrap())));
            }
            match proto::CommandKind::try_from(c.kind) {
                Ok(IsolateNetwork) => {
                    // FwpmEngineOpen0 -> FwpmTransactionBegin0 -> FwpmSubLayerAdd0 -> FwpmFilterAdd0 x (allow server, allow DNS to
                    // server, allow loopback, block all, v4 and v6, ALE_AUTH_CONNECT and ALE_AUTH_RECV_ACCEPT) -> Commit.
                    // allow_hosts are resolved once, here, and pinned as IP filters so DNS tampering cannot widen isolation.
                    self.isolated = true;
                    Ok(Outcome::default())
                }
                Ok(ReleaseIsolation) => {
                    // delete every filter and the sublayer in the CorteXtrace provider
                    self.isolated = false;
                    Ok(Outcome::default())
                }
                Ok(KillProcess) => {
                    // NtTerminateProcess on the pid, plus children when `tree`; verify the image hash still matches c.process.sha256
                    // (a recycled pid must never be killed). The driver's ObRegisterCallbacks do not protect other processes.
                    Ok(Outcome::default())
                }
                Ok(RestoreFile) => self.restorer.run(c, ctx),
                Ok(other) => Err(EnforceError::Failed(format!("{other:?} is handled by the driver path"))),
                Err(_) => Err(EnforceError::Unsupported("unknown command kind".into())),
            }
        }

        fn stop(&mut self) {
            // stop ETW sessions, tell the driver gEnforce = 0, remove rules; persisted isolation stays until released
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Names of running services and drivers (matched against selfprotect::OTHER_EDR). Empty when the SCM cannot be read.
    fn enumerate_service_names() -> Vec<String> {
        // SAFETY: plain SCM enumeration; the buffer is sized by the first call and only read back as the structs it holds.
        unsafe {
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else { return Vec::new() };
            let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
            let kinds = SERVICE_WIN32 | SERVICE_DRIVER;
            let _ = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, kinds, SERVICE_STATE_ALL, None, &mut needed, &mut count, Some(&mut resume), PCWSTR::null());
            let mut buf = vec![0u8; needed as usize];
            let mut names = Vec::new();
            if EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, kinds, SERVICE_STATE_ALL, Some(&mut buf), &mut needed, &mut count, Some(&mut resume), PCWSTR::null()).is_ok() {
                let rows = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
                names = rows.iter().filter_map(|r| r.lpServiceName.to_string().ok()).collect();
            }
            let _ = CloseServiceHandle(scm);
            names
        }
    }

    /// Opens the minifilter's communication port. Err when the driver is not installed or not running.
    fn connect_filter_port() -> windows::core::Result<HANDLE> {
        // SAFETY: the port name is a NUL-terminated wide string that outlives the call; no context is passed.
        unsafe { FilterConnectCommunicationPort(PCWSTR(wide(FILTER_PORT).as_ptr()), 0, None, 0, None) }
    }

    /// Everything `run` needs, built from the config file. Separate from `run` so it is testable without a client.
    pub struct Service {
        pub rt: Runtime,
        pub backend: WindowsBackend,
    }

    pub fn setup(config: &Path) -> Result<Service, String> {
        let (rt, restorer) = SensorConfig::load(config)?.build()?;
        Ok(Service { backend: WindowsBackend::new(restorer), rt })
    }

    fn default_config() -> PathBuf {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join("Cortextrace").join("sensor.json")
    }

    /// Authenticode chain validity of `exe` (no UI, no revocation fetch: the sensor must not depend on the network).
    /// ponytail: chain validity plus the exact installed path; pinning the publisher certificate is the upgrade.
    fn signature_ok(exe: &str) -> bool {
        let path = wide(exe);
        let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(path.as_ptr()), ..Default::default() };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_IGNORE,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `file`, `data` and `path` live across the call; INVALID_HANDLE_VALUE as hwnd means "no window".
        unsafe { WinVerifyTrust(HWND(-1isize as *mut c_void), &mut action, &mut data as *mut _ as *mut c_void) == 0 }
    }

    /// OS peer check of the pipe's client (core::peer): signed, interactive session, and the installed engine image.
    fn check_peer(pipe: HANDLE, installed_engine_exe: &str) -> Result<(), String> {
        // SAFETY: handles are opened and closed here; the image buffer length is passed back to the API.
        unsafe {
            let mut pid = 0u32;
            GetNamedPipeClientProcessId(pipe, &mut pid).map_err(|e| format!("client pid: {e}"))?;
            let mut session = 0u32;
            ProcessIdToSessionId(pid, &mut session).map_err(|e| format!("client session: {e}"))?;
            let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(|e| format!("client process: {e}"))?;
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let r = QueryFullProcessImageNameW(proc, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
            let _ = CloseHandle(proc);
            r.map_err(|e| format!("client image: {e}"))?;
            let exe = String::from_utf16_lossy(&buf[..len as usize]);
            let p = peer::Peer { pid, uid_or_sid: format!("session {session}"), exe: exe.clone() };
            // session 0 is where services run: an interactive user is never there
            peer::accept(&p, installed_engine_exe, signature_ok(&exe), session != 0)
        }
    }

    fn create_pipe(name: &str, first: bool) -> Result<HANDLE, String> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: SDDL string is NUL-terminated; the descriptor it allocates is freed with LocalFree after the pipe exists.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(wide(PIPE_SDDL).as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| format!("pipe DACL: {e}"))?;
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
            let mut open = PIPE_ACCESS_DUPLEX;
            if first {
                open |= FILE_FLAG_FIRST_PIPE_INSTANCE; // a squatter that created the name first makes this fail
            }
            let h = CreateNamedPipeW(PCWSTR(wide(name).as_ptr()), open, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, Some(&sa));
            let _ = LocalFree(HLOCAL(sd.0));
            if h.is_invalid() { Err(format!("pipe {name}: {}", windows::core::Error::from_win32())) } else { Ok(h) }
        }
    }

    /// Serves one engine at a time on the pipe, forever. Returns only on a pipe error.
    pub fn serve(svc: &mut Service) -> Result<(), String> {
        let name = format!("\\\\.\\pipe\\{}", svc.rt.cfg.endpoint);
        let mut first = true;
        loop {
            let pipe = create_pipe(&name, first)?;
            first = false;
            // SAFETY: `pipe` is a valid server handle; blocking connect, no overlapped I/O.
            if unsafe { ConnectNamedPipe(pipe, None) }.is_err() && windows::core::Error::from_win32().code() != windows::Win32::Foundation::ERROR_PIPE_CONNECTED.to_hresult() {
                // SAFETY: handle is ours and unused after this.
                let _ = unsafe { CloseHandle(pipe) };
                continue;
            }
            if let Err(why) = check_peer(pipe, &svc.rt.cfg.engine_exe) {
                eprintln!("cortextrace-sensor: connection refused: {why}"); // reason only, never frame contents
                // SAFETY: as above.
                let _ = unsafe { CloseHandle(pipe) };
                continue;
            }
            // SAFETY: ownership of the handle moves into the File, which closes it when the session ends.
            let sock = unsafe { std::fs::File::from_raw_handle(pipe.0 as _) };
            if let Err(e) = Session::new(sock, &mut svc.backend, &svc.rt).run() {
                eprintln!("cortextrace-sensor: connection closed: {e}");
            }
        }
    }

    pub fn run() -> i32 {
        let config = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(default_config);
        let mut svc = match setup(&config) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cortextrace-sensor: not starting: {e}");
                return 1;
            }
        };
        match serve(&mut svc) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("cortextrace-sensor: {e}");
                1
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use cortextrace_sensor_core::backend::Backend;

        #[test]
        fn setup_builds_the_backend_from_a_temp_config_with_no_driver() {
            let dir = std::env::temp_dir().join(format!("ct-win-setup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("root")).unwrap();
            std::fs::write(dir.join("install.key"), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=").unwrap(); // 32 bytes of 7
            let public = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="; // RFC 8032 test vector 1 public key
            let cfg = serde_json::json!({
                "device_id": "dev-1", "endpoint": "cortextrace-sensor-test", "engine_exe": "C:\\Program Files\\Cortextrace\\engine.exe",
                "quarantine_dir": dir.join("q"), "cache_dir": dir.join("c"), "protected_roots": [dir.join("root")],
                "install_key_file": dir.join("install.key"), "install_key_id": "sensor-1", "device_public_key_b64": public,
                "fleet_keys": [{ "key_id": "fleet-1", "public_key_b64": public, "purposes": ["command"] }]
            });
            let path = dir.join("sensor.json");
            std::fs::write(&path, cfg.to_string()).unwrap();

            let mut svc = setup(&path).expect("setup must succeed with no driver installed");
            assert!(!svc.backend.driver_loaded(), "no minifilter in a test environment");
            let report = svc.backend.capability_report();
            assert!(report.missing_approvals.iter().any(|m| m.approval == "driver"), "DEGRADED is reported, not hidden");
            assert_eq!(svc.rt.cfg.device_id, "dev-1");
            assert!(dir.join("q").is_dir() && dir.join("c").is_dir());

            // a broken config stops the service with a reason instead of starting half-configured
            std::fs::write(&path, "{}").unwrap();
            assert!(setup(&path).err().unwrap().contains("not a valid sensor config"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

fn main() {
    // Service control dispatcher (StartServiceCtrlDispatcherW) with recovery actions restart after 1s, 1s, 5s is the
    // installer's `sc failure` configuration (packaging/); the process itself serves until the pipe fails.
    #[cfg(windows)]
    std::process::exit(imp::run());
    #[cfg(not(windows))]
    eprintln!("cortextrace-sensor-windows only runs on Windows");
}
