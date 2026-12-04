//! CorteXtrace sensor core. NOT COMPILED OR RUN on the authoring machine; see sensor/README.md.
pub mod authority;
pub mod backend;
pub mod channel;
pub mod peer;
pub mod ransomware;
pub mod rules;
pub mod selfprotect;

/// Messages generated from proto/cortextrace/sensor/v1/sensor.proto (frozen wire contract 8).
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/cortextrace.sensor.v1.rs"));
    /// the imported fleet SignedEnvelope message (cortextrace.fleet.v1)
    pub use super::fleet::SignedEnvelope as SignedEnvelopeRef;
}

/// Messages of cortextrace/fleet/v1/common.proto that the sensor contract imports.
pub mod fleet {
    include!(concat!(env!("OUT_DIR"), "/cortextrace.fleet.v1.rs"));
}
