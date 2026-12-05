//! Service configuration, shared by every OS service binary: where the vaults and protected roots are, which engine
//! binary may connect, and the keys. Read once at start from a root-owned file (ProgramData\Cortextrace\sensor.json,
//! /etc/cortextrace/sensor.json); a bad file stops the service with a plain reason, it never starts half-configured.

use crate::authority::{PinnedKey, PinnedKeys};
use crate::restore::{Restorer, Vault};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
pub struct FleetKey {
    pub key_id: String,
    pub public_key_b64: String,
    /// payload types this key may sign: "policy_bundle", "command", "approval_verdict"
    pub purposes: Vec<String>,
}

#[derive(Deserialize)]
pub struct SensorConfig {
    pub device_id: String,
    #[serde(default)]
    pub device_tags: Vec<String>,
    /// local endpoint the engine connects to: the pipe name on Windows, the socket path on Linux
    pub endpoint: String,
    /// the installed engine binary; a peer running any other image is refused
    pub engine_exe: String,
    pub quarantine_dir: PathBuf,
    pub cache_dir: PathBuf,
    /// restores may write only under these
    pub protected_roots: Vec<PathBuf>,
    /// file holding the base64 32-byte Ed25519 seed of the sensor install key (root-only)
    pub install_key_file: PathBuf,
    pub install_key_id: String,
    pub device_public_key_b64: String,
    pub fleet_keys: Vec<FleetKey>,
}

/// Everything the channel needs, built from a validated config. The restorer is returned beside it: the backend owns it.
pub struct Runtime {
    pub cfg: SensorConfig,
    pub install_key: SigningKey,
    pub fleet: PinnedKeys,
    pub device_key: VerifyingKey,
}

fn key32(b64: &str, what: &str) -> Result<[u8; 32], String> {
    B64.decode(b64.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{what} is not a base64 32-byte key"))
}

impl SensorConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        serde_json::from_slice(&text).map_err(|e| format!("{} is not a valid sensor config: {e}", path.display()))
    }

    pub fn build(self) -> Result<(Runtime, Restorer), String> {
        if self.protected_roots.is_empty() {
            return Err("protected_roots is empty: nothing could ever be restored".into());
        }
        if self.fleet_keys.is_empty() {
            return Err("fleet_keys is empty: no command or bundle could be verified".into());
        }
        let seed = std::fs::read_to_string(&self.install_key_file).map_err(|e| format!("cannot read the install key: {e}"))?;
        let install_key = SigningKey::from_bytes(&key32(&seed, "install key")?);
        let device_key = VerifyingKey::from_bytes(&key32(&self.device_public_key_b64, "device_public_key_b64")?).map_err(|_| "device_public_key_b64 is not a valid public key")?;
        let mut fleet = PinnedKeys::new();
        for k in &self.fleet_keys {
            let key = VerifyingKey::from_bytes(&key32(&k.public_key_b64, &format!("fleet key {}", k.key_id))?).map_err(|_| format!("fleet key {} is not a valid public key", k.key_id))?;
            fleet.insert(k.key_id.clone(), PinnedKey { key, purposes: k.purposes.clone() });
        }
        let restorer = Restorer {
            quarantine: Vault::open(&self.quarantine_dir).map_err(|e| format!("quarantine_dir: {e}"))?,
            cache: Vault::open(&self.cache_dir).map_err(|e| format!("cache_dir: {e}"))?,
            roots: self.protected_roots.clone(),
        };
        Ok((Runtime { cfg: self, install_key, fleet, device_key }, restorer))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Writes a complete config under a fresh temp dir and returns (dir, config path). Shared with the OS crates' tests.
    pub fn write_temp_config(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ct-cfg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root")).unwrap();
        std::fs::write(dir.join("install.key"), B64.encode([7u8; 32])).unwrap();
        let public = B64.encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());
        let cfg = serde_json::json!({
            "device_id": "dev-1", "endpoint": "ct-test", "engine_exe": "engine.exe",
            "quarantine_dir": dir.join("q"), "cache_dir": dir.join("c"), "protected_roots": [dir.join("root")],
            "install_key_file": dir.join("install.key"), "install_key_id": "sensor-1",
            "device_public_key_b64": public,
            "fleet_keys": [{ "key_id": "fleet-1", "public_key_b64": public, "purposes": ["command"] }]
        });
        let path = dir.join("sensor.json");
        std::fs::write(&path, cfg.to_string()).unwrap();
        (dir, path)
    }

    #[test]
    fn builds_a_runtime_from_a_valid_file() {
        let (dir, path) = write_temp_config("ok");
        let (rt, _restorer) = SensorConfig::load(&path).unwrap().build().unwrap();
        assert_eq!(rt.fleet.len(), 1);
        assert!(dir.join("q").is_dir() && dir.join("c").is_dir());
        assert_eq!(rt.cfg.device_id, "dev-1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_a_bad_file_with_a_reason() {
        let (dir, path) = write_temp_config("bad");
        let good = std::fs::read_to_string(&path).unwrap();
        let try_with = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
            edit(&mut v);
            std::fs::write(&path, v.to_string()).unwrap();
            SensorConfig::load(&path).and_then(SensorConfig::build).map(|_| ()).err().expect("must be refused")
        };
        assert!(try_with(&|v| v["protected_roots"] = serde_json::json!([])).contains("protected_roots"));
        assert!(try_with(&|v| v["fleet_keys"] = serde_json::json!([])).contains("fleet_keys"));
        assert!(try_with(&|v| v["device_public_key_b64"] = "AAAA".into()).contains("device_public_key_b64"));
        assert!(try_with(&|v| v["install_key_file"] = "missing.key".into()).contains("install key"));
        assert!(try_with(&|v| { v.as_object_mut().unwrap().remove("engine_exe"); }).contains("not a valid sensor config"));
        assert!(SensorConfig::load(&dir.join("nope.json")).err().unwrap().contains("cannot read"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
