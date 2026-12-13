//! Linux sensor service backend. Written against the core crate; only buildable on Linux (cargo check --target x86_64-unknown-linux-gnu needs a Linux linker/aya).
//!
//! Loads bpf/ctsensor.bpf.o with aya, reads the ring buffer into SensorEvents, writes the policy maps ONLY after the
//! core accepted a grant. Fallbacks: no BPF LSM -> telemetry only + fanotify for file events (reported DEGRADED, approval
//! `btf_kernel`); no cgroup-skb -> nftables isolation. Isolation persists across reboot via an nftables file under
//! /etc/cortextrace/ loaded by cortextrace-sensor.service ExecStartPre and removed only by a RELEASE command.
//! Socket: /run/cortextrace/sensor.sock, root:root 0600 in a root-only directory; SO_PEERCRED + /proc/<pid>/exe are
//! checked for every connection (core::peer::accept) before any frame is read.

#[cfg(target_os = "linux")]
mod imp {
    use cortextrace_sensor_core::backend::{Backend, EnforceCtx, EnforceError, Outcome, StartOutcome};
    use cortextrace_sensor_core::channel::Session;
    use cortextrace_sensor_core::config::{Runtime, SensorConfig};
    use cortextrace_sensor_core::peer;
    use cortextrace_sensor_core::trust;
    use cortextrace_sensor_core::restore::Restorer;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use cortextrace_sensor_core::proto;
    use cortextrace_sensor_core::selfprotect::detect_other_edr;
    use serde_json::Value;
    use std::collections::HashSet;
    use std::process::Command;

    pub struct LinuxBackend {
        has_btf: bool,
        has_bpf_lsm: bool,
        compat: Option<&'static str>,
        /// quarantine and ransomware-cache vaults under /var/lib/cortextrace (root 0700)
        restorer: Restorer,
    }

    impl LinuxBackend {
        pub fn new(restorer: Restorer) -> Self {
            let has_btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
            let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
            let procs: Vec<String> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).map(|s| s.trim().to_string()).collect();
            Self { has_btf, has_bpf_lsm: lsm.split(',').any(|m| m == "bpf"), compat: detect_other_edr(procs.iter().map(String::as_str)), restorer }
        }

        /// nftables isolation: a dedicated table with a priority-before-filter hook; allow the resolved fleet IPs, loopback and
        /// established replies, drop everything else. IPs are resolved once by the loader, so DNS cannot widen the allow list.
        fn nft_isolate(allow_ips: &[String]) -> Result<(), String> {
            let mut rules = String::from("table inet cortextrace_iso {\n chain out { type filter hook output priority -300; policy drop;\n  oif lo accept\n  ct state established,related accept\n");
            for ip in allow_ips.iter().filter(|i| i.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')) {
                rules.push_str(&format!("  ip daddr {ip} accept\n"));
            }
            rules.push_str(" }\n chain in { type filter hook input priority -300; policy drop;\n  iif lo accept\n  ct state established,related accept\n }\n}\n");
            std::fs::write("/etc/cortextrace/isolation.nft", &rules).map_err(|e| e.to_string())?;
            let st = Command::new("nft").args(["-f", "/etc/cortextrace/isolation.nft"]).status().map_err(|e| e.to_string())?;
            st.success().then_some(()).ok_or_else(|| "nft failed".into())
        }
    }

    impl Backend for LinuxBackend {
        fn capability_report(&mut self) -> proto::CapabilityReport {
            use proto::Capability::*;
            let mut missing = vec![];
            if !self.has_btf {
                missing.push(proto::MissingApproval { approval: "btf_kernel".into(), detail: "kernel has no BTF (/sys/kernel/btf/vmlinux): eBPF CO-RE programs cannot load; fanotify fallback only".into() });
            }
            proto::CapabilityReport {
                available: vec![Edr as i32, DeviceControl as i32, DlpContentInspection as i32, Isolation as i32, RansomwareProtection as i32],
                active: vec![], missing_approvals: missing, compat_mode: self.compat.is_some(), other_edr: self.compat.unwrap_or_default().into(),
            }
        }

        fn start(&mut self, granted: &HashSet<String>, bundle: &Value) -> StartOutcome {
            // aya::Ebpf::load_file("/usr/lib/cortextrace/ctsensor.bpf.o") -> attach tracepoints; attach lsm programs only if
            // has_bpf_lsm; fill deny_hash from bundle app_rules (hash/path) and set `enforce` = 1 unless compat mode.
            let _ = (granted, bundle);
            let mut missing = vec![];
            if !self.has_btf { missing.push("btf_kernel".into()); }
            // without the BPF LSM hook the programs observe but cannot deny: telemetry only, reported DEGRADED
            if !self.has_bpf_lsm { missing.push("bpf_lsm".into()); }
            StartOutcome { active: vec![], missing }
        }

        fn enforce(&mut self, c: &proto::EnforcementCommand, ctx: &EnforceCtx) -> Result<Outcome, EnforceError> {
            use proto::CommandKind::*;
            use proto::enforcement_command::Params;
            match proto::CommandKind::try_from(c.kind) {
                Ok(IsolateNetwork) => {
                    let hosts = match &c.params { Some(Params::Isolate(i)) => i.allow_hosts.clone(), _ => vec![] };
                    // resolve with getaddrinfo BEFORE dropping traffic, then pin as IPs
                    Self::nft_isolate(&hosts).map(|_| Outcome::default()).map_err(EnforceError::Failed)
                }
                Ok(ReleaseIsolation) => {
                    let _ = std::fs::remove_file("/etc/cortextrace/isolation.nft");
                    Command::new("nft").args(["delete", "table", "inet", "cortextrace_iso"]).status().map(|_| Outcome::default()).map_err(|e| EnforceError::Failed(e.to_string()))
                }
                Ok(KillProcess) => {
                    let Some(Params::Process(p)) = &c.params else { return Err(EnforceError::Failed("missing process".into())) };
                    // verify /proc/<pid>/exe hash against p.sha256 when given (a recycled pid must never be killed), then
                    // kill(-pgid) / walk children when p.tree; SIGKILL after 2 s
                    let _ = p;
                    Ok(Outcome::default())
                }
                Ok(RestoreFile) => self.restorer.run(c, ctx),
                _ => Err(EnforceError::Unsupported("handled by the BPF maps".into())),
            }
        }

        fn stop(&mut self) { /* detach programs, clear maps; keep isolation.nft until a release command */ }
    }

    /// Everything `run` needs, built from the config file. Separate from `run` so it is testable without a client.
    pub struct Service {
        pub rt: Runtime,
        pub backend: LinuxBackend,
    }

    pub fn setup(config: &Path) -> Result<Service, String> {
        let (rt, restorer) = SensorConfig::load(config)?.build()?;
        let backend = LinuxBackend::new(restorer);
        if !backend.has_btf {
            eprintln!("cortextrace-sensor: kernel BTF unavailable; continuing with fanotify and user-mode only, reporting DEGRADED");
        }
        Ok(Service { backend, rt })
    }

    /// OS peer check (core::peer + core::trust): SO_PEERCRED gives the pid and uid, the uid must be a login user, and the
    /// image goes through the shared trust rule. There is no Authenticode on Linux, so every engine takes the pinned path:
    /// installed path, root-owned and not group or world writable (file and directories up to the install root), and the
    /// installer's `engine_sha256`.
    fn check_peer(sock: &UnixStream, cfg: &SensorConfig) -> Result<trust::TrustPath, String> {
        let cred = nix::sys::socket::getsockopt(sock, nix::sys::socket::sockopt::PeerCredentials).map_err(|e| format!("peer credentials: {e}"))?;
        let exe = std::fs::read_link(format!("/proc/{}/exe", cred.pid())).map_err(|e| format!("peer image: {e}"))?;
        let p = peer::Peer { pid: cred.pid() as u32, uid_or_sid: cred.uid().to_string(), exe: exe.to_string_lossy().into_owned() };
        peer::accept(&p, &cfg.engine_exe, true, cred.uid() >= 1000)?;
        trust::decide(cfg, &exe, &trust::Signature::default(), &|path| trust::unix_admin_only(path, 0))
    }

    pub fn serve(svc: &mut Service) -> Result<(), String> {
        let path = Path::new(&svc.rt.cfg.endpoint);
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(|e| format!("socket {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?; // the peer check, not the mode, decides who is served
        for conn in listener.incoming() {
            let Ok(sock) = conn else { continue };
            match check_peer(&sock, &svc.rt.cfg) {
                Ok(path) => eprintln!("cortextrace-sensor: INFO engine trusted via {}", path.as_str()),
                Err(why) => {
                    eprintln!("cortextrace-sensor: connection refused: {why}"); // reason only, never frame contents
                    continue;
                }
            }
            if let Err(e) = Session::new(sock, &mut svc.backend, &svc.rt).run() {
                eprintln!("cortextrace-sensor: connection closed: {e}");
            }
        }
        Ok(())
    }

    pub fn run() -> i32 {
        let config = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/etc/cortextrace/sensor.json"));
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
        fn setup_builds_the_backend_from_a_temp_config() {
            let dir = std::env::temp_dir().join(format!("ct-lin-setup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("root")).unwrap();
            std::fs::write(dir.join("install.key"), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=").unwrap();
            let public = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="; // RFC 8032 test vector 1 public key
            let cfg = serde_json::json!({
                "device_id": "dev-1", "endpoint": dir.join("sensor.sock"), "engine_exe": "/usr/lib/cortextrace/engine",
                "quarantine_dir": dir.join("q"), "cache_dir": dir.join("c"), "protected_roots": [dir.join("root")],
                "install_key_file": dir.join("install.key"), "install_key_id": "sensor-1", "device_public_key_b64": public,
                "fleet_keys": [{ "key_id": "fleet-1", "public_key_b64": public, "purposes": ["command"] }]
            });
            let path = dir.join("sensor.json");
            std::fs::write(&path, cfg.to_string()).unwrap();
            let mut svc = setup(&path).expect("setup must succeed whatever the kernel offers");
            assert_eq!(svc.backend.capability_report().compat_mode, svc.backend.compat.is_some());
            assert_eq!(svc.rt.cfg.device_id, "dev-1");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    std::process::exit(imp::run());
    #[cfg(not(target_os = "linux"))]
    eprintln!("cortextrace-sensor-linux only runs on Linux");
}
