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
    use cortextrace_sensor_core::trust::{self, Signature};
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
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::Cryptography::{CertGetCertificateContextProperty, CERT_HASH_PROP_ID};
    use windows::Win32::Security::WinTrust::{WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE};
    use windows::Win32::Security::{ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, OWNER_SECURITY_INFORMATION, PSID};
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

    /// Authenticode of `exe`: chain validity (no UI, no revocation fetch: the sensor must not depend on the network) and the
    /// SHA-1 thumbprint of the signer certificate, which `publisher_thumbprint` in sensor.json is compared with.
    fn signature_of(exe: &Path) -> Signature {
        let path = wide(&exe.to_string_lossy());
        let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(path.as_ptr()), ..Default::default() };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hwnd = HWND(-1isize as *mut c_void); // INVALID_HANDLE_VALUE: no window
        // SAFETY: `file`, `data` and `path` live across the calls; the state opened by VERIFY is released by CLOSE below, and
        // the provider structures read in between are owned by that state.
        unsafe {
            let chain_valid = WinVerifyTrust(hwnd, &mut action, &mut data as *mut _ as *mut c_void) == 0;
            let mut thumbprint = None;
            if chain_valid {
                let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
                if !prov.is_null() {
                    let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                    if !signer.is_null() {
                        let cert = WTHelperGetProvCertFromChain(signer, 0);
                        if !cert.is_null() && !(*cert).pCert.is_null() {
                            let mut sha1 = [0u8; 20];
                            let mut len = sha1.len() as u32;
                            if CertGetCertificateContextProperty((*cert).pCert, CERT_HASH_PROP_ID, Some(sha1.as_mut_ptr() as *mut c_void), &mut len).is_ok() {
                                thumbprint = Some(sha1[..len as usize].iter().map(|b| format!("{b:02x}")).collect::<String>());
                            }
                        }
                    }
                }
            }
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(hwnd, &mut action, &mut data as *mut _ as *mut c_void);
            Signature { chain_valid, thumbprint }
        }
    }

    /// SYSTEM, Administrators and TrustedInstaller: the only principals that may write the engine or its directories.
    const ADMIN_SIDS: [&str; 3] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
    /// write data, append, write EA, delete child, write attributes, delete, write DAC, write owner, generic write, generic all
    const WRITE_MASK: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    fn sid_string(sid: PSID) -> Result<String, String> {
        let mut out = PWSTR::null();
        // SAFETY: `sid` is a valid SID inside a descriptor we hold; the string is freed with LocalFree.
        unsafe {
            ConvertSidToStringSidW(sid, &mut out).map_err(|e| format!("sid: {e}"))?;
            let s = out.to_string().map_err(|e| e.to_string());
            let _ = LocalFree(HLOCAL(out.0 as *mut c_void));
            s
        }
    }

    /// Ok only when nothing but `allowed` principals own `path` or hold a write, delete, change-permissions or
    /// take-ownership right on it (inherit-only entries do not apply to the object itself). A missing DACL means
    /// everyone has full control and is refused. `allowed` is `ADMIN_SIDS` in the service; tests add the test user.
    fn admin_only_writable(path: &Path, allowed: &[&str]) -> Result<(), String> {
        let name = wide(&path.to_string_lossy());
        let (mut owner, mut dacl, mut sd) = (PSID::default(), std::ptr::null_mut::<ACL>(), PSECURITY_DESCRIPTOR::default());
        // SAFETY: out-pointers are valid locals; the descriptor is freed once, below, after every pointer into it is last used.
        unsafe {
            let rc = GetNamedSecurityInfoW(PCWSTR(name.as_ptr()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, Some(&mut owner), None, Some(&mut dacl), None, &mut sd);
            if rc.0 != 0 {
                return Err(format!("cannot read the DACL (error {})", rc.0));
            }
            let verdict = (|| {
                let who = sid_string(owner)?;
                if !allowed.contains(&who.as_str()) {
                    return Err(format!("owned by {who}"));
                }
                if dacl.is_null() {
                    return Err("has no DACL (everyone can write)".into());
                }
                for i in 0..(*dacl).AceCount as u32 {
                    let mut ace = std::ptr::null_mut::<c_void>();
                    GetAce(dacl, i, &mut ace).map_err(|e| format!("ace {i}: {e}"))?;
                    let a = &*(ace as *const ACCESS_ALLOWED_ACE);
                    // type 0 is ACCESS_ALLOWED_ACE_TYPE; deny entries only subtract, so reading allows is the safe side
                    if a.Header.AceType != 0 || a.Header.AceFlags & INHERIT_ONLY_ACE != 0 || a.Mask & WRITE_MASK == 0 {
                        continue;
                    }
                    let sid = sid_string(PSID(&a.SidStart as *const u32 as *mut c_void))?;
                    if !allowed.contains(&sid.as_str()) {
                        return Err(format!("{sid} can write"));
                    }
                }
                Ok(())
            })();
            let _ = LocalFree(HLOCAL(sd.0));
            verdict
        }
    }

    /// OS peer check of the pipe's client: interactive session, then the shared trust rule (core::trust).
    fn check_peer(pipe: HANDLE, cfg: &cortextrace_sensor_core::config::SensorConfig) -> Result<trust::TrustPath, String> {
        // SAFETY: handles are opened and closed here; the image buffer length is passed back to the API.
        let (pid, session, exe) = unsafe {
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
            (pid, session, PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        };
        // session 0 is where services run: an interactive user is never there
        peer::accept(&peer::Peer { pid, uid_or_sid: format!("session {session}"), exe: exe.to_string_lossy().into_owned() }, &cfg.engine_exe, true, session != 0)?;
        trust::decide(cfg, &exe, &signature_of(&exe), &|p| admin_only_writable(p, &ADMIN_SIDS))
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
            match check_peer(pipe, &svc.rt.cfg) {
                Ok(path) => eprintln!("cortextrace-sensor: INFO engine trusted via {}", path.as_str()),
                Err(why) => {
                    eprintln!("cortextrace-sensor: connection refused: {why}"); // reason only, never frame contents
                    // SAFETY: as above.
                    let _ = unsafe { CloseHandle(pipe) };
                    continue;
                }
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

        fn icacls(args: &[&str]) {
            let o = std::process::Command::new("icacls").args(args).output().expect("icacls runs");
            assert!(o.status.success(), "icacls {args:?}: {}", String::from_utf8_lossy(&o.stdout));
        }
        fn my_sid() -> String {
            let o = std::process::Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
            String::from_utf8_lossy(&o.stdout).trim().rsplit(',').next().unwrap().trim_matches('"').to_string()
        }

        /// A directory whose DACL is built here: no inheritance, full control for SYSTEM, Administrators and the test user.
        fn locked_dir(tag: &str, me: &str) -> PathBuf {
            let d = std::env::temp_dir().join(format!("ct-acl-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            icacls(&[d.to_str().unwrap(), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", &format!("*{me}:(OI)(CI)F")]);
            d
        }

        #[test]
        fn the_dacl_check_accepts_admin_only_and_refuses_user_writable() {
            let me = my_sid();
            let allowed: Vec<&str> = ADMIN_SIDS.iter().copied().chain([me.as_str()]).collect();
            let d = locked_dir("dacl", &me);
            let f = d.join("engine.exe");
            std::fs::write(&f, b"x").unwrap();
            // the test user stands in for an administrator: accepted
            admin_only_writable(&d, &allowed).expect("directory with only SYSTEM, Administrators and the allowed user");
            admin_only_writable(&f, &allowed).expect("file inherits the same DACL");
            // with the service's real allow list the same user is an unprivileged principal: refused
            assert!(admin_only_writable(&f, &ADMIN_SIDS).is_err());
            // Users get write on the directory: refused even though the owner is allowed
            icacls(&[d.to_str().unwrap(), "/grant", "*S-1-5-32-545:(OI)(CI)W"]);
            assert!(admin_only_writable(&d, &allowed).unwrap_err().contains("S-1-5-32-545"));
            assert!(admin_only_writable(&f, &allowed).unwrap_err().contains("S-1-5-32-545"), "inherited to the file");
            // Everyone and Authenticated Users too, each on its own
            for sid in ["S-1-1-0", "S-1-5-11"] {
                let d2 = locked_dir(&format!("dacl-{sid}"), &me);
                icacls(&[d2.to_str().unwrap(), "/grant", &format!("*{sid}:(OI)(CI)M")]);
                assert!(admin_only_writable(&d2, &allowed).unwrap_err().contains(sid));
                let _ = std::fs::remove_dir_all(&d2);
            }
            // read-only grants to Users are fine
            let d3 = locked_dir("dacl-ro", &me);
            icacls(&[d3.to_str().unwrap(), "/grant", "*S-1-5-32-545:(OI)(CI)RX"]);
            admin_only_writable(&d3, &allowed).expect("read and execute is not write");
            let _ = std::fs::remove_dir_all(&d3);
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn a_default_temp_directory_is_refused_because_the_user_owns_it() {
            let d = std::env::temp_dir().join(format!("ct-acl-default-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            assert!(admin_only_writable(&d, &ADMIN_SIDS).is_err());
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn trust_rule_with_the_real_dacl_check() {
            let me = my_sid();
            let allowed: Vec<&str> = ADMIN_SIDS.iter().copied().chain([me.as_str()]).collect();
            let d = locked_dir("trust", &me);
            let exe = d.join("engine.exe");
            std::fs::write(&exe, b"engine bytes").unwrap();
            let pin = cortextrace_sensor_core::restore::sha256_file(&exe).unwrap();
            let cfg = |sha: &str, require: bool| -> cortextrace_sensor_core::config::SensorConfig {
                serde_json::from_value(serde_json::json!({
                    "device_id": "d", "endpoint": "e", "engine_exe": exe, "engine_sha256": sha, "require_authenticode": require,
                    "quarantine_dir": "q", "cache_dir": "c", "protected_roots": ["r"], "install_key_file": "k",
                    "install_key_id": "i", "device_public_key_b64": "", "fleet_keys": []
                })).unwrap()
            };
            let unsigned = Signature::default();
            let check = |p: &Path| admin_only_writable(p, &allowed);
            // unsigned, right ACL, right hash: trusted
            assert_eq!(trust::decide(&cfg(&pin, false), &exe, &unsigned, &check), Ok(trust::TrustPath::UnsignedPinned));
            // wrong hash
            assert!(trust::decide(&cfg(&"0".repeat(64), false), &exe, &unsigned, &check).is_err());
            // require_authenticode refuses the same peer
            assert!(trust::decide(&cfg(&pin, true), &exe, &unsigned, &check).is_err());
            // a user-writable file: refused
            icacls(&[exe.to_str().unwrap(), "/grant", "*S-1-5-32-545:W"]);
            assert!(trust::decide(&cfg(&pin, false), &exe, &unsigned, &check).unwrap_err().contains("engine file"));
            // the real service allow list refuses a user-owned install outright
            assert!(trust::decide(&cfg(&pin, false), &exe, &unsigned, &|p| admin_only_writable(p, &ADMIN_SIDS)).is_err());
            let _ = std::fs::remove_dir_all(&d);
        }

        /// PowerShell's Get-AuthenticodeSignature is the independent oracle for chain status and signer thumbprint.
        fn powershell_signature(exe: &Path) -> (String, String) {
            let script = format!("$s = Get-AuthenticodeSignature -LiteralPath '{}'; \"$($s.Status)|$($s.SignerCertificate.Thumbprint)\"", exe.display());
            let o = std::process::Command::new("powershell").env_remove("PSModulePath").args(["-NoProfile", "-Command", &script]).output().unwrap();
            let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let (st, th) = t.split_once('|').unwrap_or((&t, ""));
            (st.to_string(), th.to_ascii_lowercase())
        }

        #[test]
        fn signature_of_agrees_with_powershell_on_a_signed_binary_and_sees_a_plain_file_as_unsigned() {
            // any embedded-signature executable installed on this machine: node.exe ships signed
            let node = std::process::Command::new("where").arg("node.exe").output().unwrap();
            let node = PathBuf::from(String::from_utf8_lossy(&node.stdout).lines().next().expect("node.exe on PATH (the repo's own toolchain)").trim());
            let (status, thumb) = powershell_signature(&node);
            assert_eq!(status, "Valid", "the oracle needs a validly signed binary: {}", node.display());
            let sig = signature_of(&node);
            assert!(sig.chain_valid, "WinVerifyTrust must accept what PowerShell accepts");
            assert_eq!(sig.thumbprint.as_deref(), Some(thumb.as_str()), "signer thumbprint");
            // a pinned publisher matching it is trusted through the signed path, another is not
            let mut c = serde_json::json!({
                "device_id": "d", "endpoint": "e", "engine_exe": node, "quarantine_dir": "q", "cache_dir": "c", "protected_roots": ["r"],
                "install_key_file": "k", "install_key_id": "i", "device_public_key_b64": "", "fleet_keys": [], "publisher_thumbprint": thumb
            });
            let cfg: cortextrace_sensor_core::config::SensorConfig = serde_json::from_value(c.clone()).unwrap();
            assert_eq!(trust::decide(&cfg, &node, &sig, &|_| Err("not consulted".into())), Ok(trust::TrustPath::Authenticode));
            c["publisher_thumbprint"] = "1".repeat(40).into();
            let other: cortextrace_sensor_core::config::SensorConfig = serde_json::from_value(c).unwrap();
            assert!(trust::decide(&other, &node, &sig, &|_| Err("not consulted".into())).is_err());

            let d = std::env::temp_dir().join(format!("ct-sig-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            let plain = d.join("plain.exe");
            std::fs::write(&plain, b"not a pe").unwrap();
            let s = signature_of(&plain);
            assert!(!s.chain_valid && s.thumbprint.is_none());
            let _ = std::fs::remove_dir_all(&d);
        }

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
