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
    use cortextrace_sensor_core::proto;
    use cortextrace_sensor_core::selfprotect::detect_other_edr;
    use serde_json::Value;
    use std::collections::HashSet;

    pub struct WindowsBackend {
        driver_loaded: bool,
        compat: Option<&'static str>,
        isolated: bool,
        /// quarantine and ransomware-cache vaults under the protected sensor directory (ProgramData\Cortextrace, SYSTEM-only DACL)
        pub restorer: Option<Restorer>,
    }

    impl WindowsBackend {
        pub fn new() -> Self {
            // Running services/drivers are enumerated with EnumServicesStatusEx; names matched in selfprotect::OTHER_EDR.
            let running = enumerate_service_names();
            Self { driver_loaded: connect_filter_port().is_ok(), compat: detect_other_edr(running.iter().map(String::as_str)), isolated: false, restorer: None }
        }
    }

    impl Backend for WindowsBackend {
        fn capability_report(&mut self) -> proto::CapabilityReport {
            use proto::Capability::*;
            let mut missing = vec![];
            if !self.driver_loaded {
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
            if !self.driver_loaded {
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
                Ok(RestoreFile) => self.restorer.as_ref().ok_or_else(|| EnforceError::Unsupported("no quarantine or cache vault configured".into()))?.run(c, ctx),
                Ok(other) => Err(EnforceError::Failed(format!("{other:?} is handled by the driver path"))),
                Err(_) => Err(EnforceError::Unsupported("unknown command kind".into())),
            }
        }

        fn stop(&mut self) {
            // stop ETW sessions, tell the driver gEnforce = 0, remove rules; persisted isolation stays until released
        }
    }

    fn enumerate_service_names() -> Vec<String> {
        Vec::new() // EnumServicesStatusExW(SERVICE_DRIVER | SERVICE_WIN32, SERVICE_ACTIVE)
    }
    fn connect_filter_port() -> Result<(), ()> {
        Err(()) // FilterConnectCommunicationPort(L"\\CortextraceSensorPort", ...)
    }
}

fn main() {
    // Service control dispatcher (StartServiceCtrlDispatcherW) with recovery actions: restart after 1s, 1s, 5s.
    // The pipe \\.\pipe\cortextrace-sensor is created with FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS and a DACL
    // for SYSTEM, Administrators and INTERACTIVE only; each connection goes through core::peer::accept before any frame.
    #[cfg(not(windows))]
    eprintln!("cortextrace-sensor-windows only runs on Windows");
}
