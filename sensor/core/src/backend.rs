//! What an OS backend provides to the core. Backends: windows/ (ETW + minifilter + WFP), macos/ (Endpoint Security +
//! Network Extension via the bridge), linux/ (eBPF + nftables). NOT COMPILED OR RUN on the authoring machine.
//!
//! Fail-safe contract for every backend:
//!  * `start` never panics and never blocks the OS: a component that cannot load (unsigned driver, missing BTF, user
//!    declined a system extension) is returned in `missing` and the sensor runs DEGRADED with what it has;
//!  * blocking decisions have a hard deadline (default 50 ms) and default to ALLOW on timeout or internal error;
//!  * compatibility mode (another EDR present) disables prevention and keeps detection.

use crate::proto;
use serde_json::Value;
use std::collections::HashSet;

pub struct StartOutcome {
    pub active: Vec<i32>,       // proto::Capability values now collecting
    pub missing: Vec<String>,   // plain names of missing approvals: "driver", "system_extension", "btf_kernel", ...
}

pub enum EnforceError {
    Unsupported(String),
    Failed(String),
}

pub trait Backend {
    /// Capabilities this OS and install can offer, missing approvals, and whether another EDR is present.
    fn capability_report(&mut self) -> proto::CapabilityReport;
    /// Begin collecting and enforcing exactly the granted capabilities, with the rules of the applied bundle.
    fn start(&mut self, granted: &HashSet<String>, bundle: &Value) -> StartOutcome;
    /// Apply one ALREADY AUTHORISED command (authority.rs ran first).
    fn enforce(&mut self, c: &proto::EnforcementCommand) -> Result<(), EnforceError>;
    /// Stop collecting (privileged mode disabled) and remove rules, persisted isolation excluded until a release command.
    fn stop(&mut self);
}
