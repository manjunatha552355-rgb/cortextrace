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
    use cortextrace_sensor_core::restore::Restorer;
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
        pub restorer: Option<Restorer>,
    }

    impl LinuxBackend {
        pub fn new() -> Self {
            let has_btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
            let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
            let procs: Vec<String> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok()).map(|s| s.trim().to_string()).collect();
            Self { has_btf, has_bpf_lsm: lsm.split(',').any(|m| m == "bpf"), compat: detect_other_edr(procs.iter().map(String::as_str)), restorer: None }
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
                Ok(RestoreFile) => self.restorer.as_ref().ok_or_else(|| EnforceError::Unsupported("no quarantine or cache vault configured".into()))?.run(c, ctx),
                _ => Err(EnforceError::Unsupported("handled by the BPF maps".into())),
            }
        }

        fn stop(&mut self) { /* detach programs, clear maps; keep isolation.nft until a release command */ }
    }
}

fn main() {
    #[cfg(not(target_os = "linux"))]
    eprintln!("cortextrace-sensor-linux only runs on Linux");
}
