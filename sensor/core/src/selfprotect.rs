//! Tamper protection and self-integrity (item 75 security; item 31 hooks). NOT COMPILED OR RUN on the authoring machine.
//!
//! What stops a user or an agent running as the user from switching the sensor off quietly:
//!  * runs as root / LocalSystem; the service is configured to restart on failure (systemd Restart=always, launchd
//!    KeepAlive, Windows SCM recovery actions) and its binaries, config and cache live in root-only locations (ACL / SIP);
//!  * the windows driver registers ObRegisterCallbacks to strip PROCESS_TERMINATE from handles to the sensor process; the
//!    macOS extension is protected by SIP + system-extension approval; Linux uses a root-owned cgroup and the BPF LSM
//!    hook `task_kill` to deny signals to the sensor from non-root;
//!  * every heartbeat carries the hash of the running binary and the applied bundle; the engine raises protection_disabled
//!    (route heartbeat_lost) after three missed heartbeats (src/sensor/client.ts), and a clean disconnect without
//!    a Goodbye is reported as route process_stopped;
//!  * uninstall requires a fleet-signed bundle that disables privileged mode (verified like any bundle), so a
//!    local user cannot remove it on a company-owned device;
//!  * policy bundles with a lower sequence than the applied one are refused (rollback protection).

use sha2::{Digest, Sha256};
use std::path::Path;

/// SHA-256 of the running executable, reported in heartbeats so the console notices a replaced binary.
pub fn self_hash(exe: &Path) -> std::io::Result<String> {
    Ok(crate::authority::hex(&Sha256::digest(std::fs::read(exe)?)))
}

/// Refuse an older bundle (rollback protection) and an unexpected tenant.
pub fn bundle_acceptable(applied_seq: u64, new_seq: u64, applied_tenant: &str, new_tenant: &str) -> Result<(), &'static str> {
    if new_tenant != applied_tenant {
        return Err("bundle is for another tenant");
    }
    if new_seq < applied_seq {
        return Err("bundle sequence is lower than the applied bundle");
    }
    Ok(())
}

/// Another EDR present: detection only. Names are matched against running services and drivers.
pub const OTHER_EDR: &[(&str, &str)] = &[
    ("MsSense", "Microsoft Defender for Endpoint"),
    ("SenseCnC", "Microsoft Defender for Endpoint"),
    ("CSFalconService", "CrowdStrike Falcon"),
    ("csagent", "CrowdStrike Falcon"),
    ("falcond", "CrowdStrike Falcon"),
    ("SentinelAgent", "SentinelOne"),
    ("sentineld", "SentinelOne"),
    ("com.crowdstrike.falcon.Agent", "CrowdStrike Falcon"),
    ("com.sentinelone.sentineld", "SentinelOne"),
    ("wdavdaemon", "Microsoft Defender for Endpoint"),
];

pub fn detect_other_edr<'a>(running: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    let names: Vec<String> = running.map(|s| s.to_lowercase()).collect();
    OTHER_EDR.iter().find(|(n, _)| names.iter().any(|r| r == &n.to_lowercase())).map(|(_, p)| *p)
}
