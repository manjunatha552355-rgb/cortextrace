//! CorteXtrace sensor core. see sensor/README.md.
pub mod authority;
pub mod backend;
pub mod channel;
pub mod config;
pub mod peer;
pub mod ransomware;
pub mod records;
pub mod restore;
pub mod rules;
pub mod selfprotect;
pub mod trust;

/// Generated messages (frozen wire contract 8: proto/cortextrace/sensor/v1/sensor.proto, imports fleet/v1/common.proto).
pub mod cortextrace {
    pub mod fleet {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/cortextrace.fleet.v1.rs"));
        }
    }
    pub mod sensor {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/cortextrace.sensor.v1.rs"));
        }
    }
}

pub mod proto {
    pub use crate::cortextrace::fleet::v1::SignedEnvelope as SignedEnvelopeRef;
    pub use crate::cortextrace::sensor::v1::*;
}
