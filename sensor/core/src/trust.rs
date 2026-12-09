//! Whether the process on the other end of the local socket may talk to the sensor. The engine runs as the user, so
//! the OS crates resolve the peer's image and signature and this module decides, the same way on every OS.
//!
//! Releases are unsigned (Sigstore/cosign on the release files, no Authenticode certificate), so there are two ways in:
//!  1. Authenticode: the image is the installed engine path AND its chain is valid (AND, when `publisher_thumbprint` is
//!     set, its signer is that certificate);
//!  2. unsigned, pinned: the image is the installed engine path AND the file and every directory up to the install root
//!     can be written only by administrators (an ACL check the OS crate supplies) AND its SHA-256 equals the installer's
//!     `engine_sha256`. A user or an agent running as the user can neither replace the file nor change the pin.
//! `require_authenticode` removes way 2. ponytail: the hash is of the file on disk at connect time; the ACL check is what
//! stops a swap after it. A handle-based hash of the mapped image is the upgrade.

use crate::config::SensorConfig;
use std::path::Path;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TrustPath {
    Authenticode,
    UnsignedPinned,
}

impl TrustPath {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustPath::Authenticode => "authenticode",
            TrustPath::UnsignedPinned => "unsigned-pinned",
        }
    }
}

/// What the OS crate learned about the peer image's signature.
#[derive(Debug, Default, Clone)]
pub struct Signature {
    pub chain_valid: bool,
    /// SHA-1 thumbprint of the signer certificate, when the chain was valid and it could be read
    pub thumbprint: Option<String>,
}

/// Hex thumbprints compare without case, spaces or colons.
pub fn normalise_thumbprint(t: &str) -> String {
    t.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase()
}

fn same_path(a: &str, b: &Path) -> bool {
    if cfg!(windows) {
        a.replace('/', "\\").eq_ignore_ascii_case(&b.to_string_lossy().replace('/', "\\"))
    } else {
        Path::new(a) == b
    }
}

/// `admin_only_writable(path)` is the OS check that nobody but administrators can write `path`: the DACL on Windows,
/// owner and mode on Unix. It is called for the engine file and each directory up to the install root.
pub fn decide(cfg: &SensorConfig, exe: &Path, sig: &Signature, admin_only_writable: &dyn Fn(&Path) -> Result<(), String>) -> Result<TrustPath, String> {
    if !same_path(&cfg.engine_exe, exe) {
        return Err("peer image is not the installed engine".into());
    }
    if sig.chain_valid {
        match &cfg.publisher_thumbprint {
            None => return Ok(TrustPath::Authenticode),
            Some(want) if sig.thumbprint.as_deref().map(normalise_thumbprint) == Some(normalise_thumbprint(want)) => return Ok(TrustPath::Authenticode),
            // validly signed by someone else: not the publisher, and a signature is no substitute for the pin below
            Some(_) => {}
        }
    }
    if cfg.require_authenticode {
        return Err(if sig.chain_valid { "signer is not the pinned publisher".into() } else { "peer has no valid Authenticode signature and require_authenticode is set".into() });
    }
    let pin = cfg.engine_sha256.as_deref().ok_or("peer is unsigned and no engine_sha256 is pinned")?;
    let root = cfg.install_root.as_deref().or_else(|| Path::new(&cfg.engine_exe).parent()).ok_or("engine_exe has no directory")?;
    admin_only_writable(exe).map_err(|e| format!("engine file: {e}"))?;
    let mut dir = exe.parent();
    while let Some(d) = dir {
        admin_only_writable(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if d == root || !d.starts_with(root) {
            break;
        }
        dir = d.parent();
    }
    let got = crate::restore::sha256_file(exe).map_err(|e| format!("cannot hash the engine: {e}"))?;
    if !got.eq_ignore_ascii_case(pin) {
        return Err("engine sha256 differs from the pinned one".into());
    }
    Ok(TrustPath::UnsignedPinned)
}

/// Unix rule for `admin_only_writable`: owned by `trusted_uid` (root) and not writable by group or others.
#[cfg(unix)]
pub fn unix_admin_only(path: &Path, trusted_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if m.uid() != trusted_uid {
        return Err(format!("owned by uid {}", m.uid()));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Err("writable by group or others".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cfg(exe: &Path, pin: Option<String>) -> SensorConfig {
        serde_json::from_value(serde_json::json!({
            "device_id": "d", "endpoint": "e", "engine_exe": exe, "engine_sha256": pin, "quarantine_dir": "q", "cache_dir": "c",
            "protected_roots": ["r"], "install_key_file": "k", "install_key_id": "i", "device_public_key_b64": "", "fleet_keys": []
        }))
        .unwrap()
    }
    fn engine() -> (PathBuf, PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("ct-trust-{}-{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')'], ""));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("engine.exe");
        std::fs::write(&exe, b"engine bytes").unwrap();
        let hash = crate::restore::sha256_file(&exe).unwrap();
        (dir, exe, hash)
    }
    const OK: &dyn Fn(&Path) -> Result<(), String> = &|_| Ok(());
    const UNSIGNED: Signature = Signature { chain_valid: false, thumbprint: None };

    #[test]
    fn unsigned_with_admin_only_acl_and_pinned_hash_is_trusted() {
        let (dir, exe, hash) = engine();
        assert_eq!(decide(&cfg(&exe, Some(hash)), &exe, &UNSIGNED, OK), Ok(TrustPath::UnsignedPinned));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wrong_hash_missing_pin_or_other_image_is_refused() {
        let (dir, exe, hash) = engine();
        assert!(decide(&cfg(&exe, Some("0".repeat(64))), &exe, &UNSIGNED, OK).unwrap_err().contains("differs"));
        assert!(decide(&cfg(&exe, None), &exe, &UNSIGNED, OK).unwrap_err().contains("no engine_sha256"));
        assert!(decide(&cfg(&exe, Some(hash)), &dir.join("other.exe"), &UNSIGNED, OK).unwrap_err().contains("not the installed engine"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_writable_file_or_directory_is_refused_and_every_level_is_checked() {
        let (dir, exe, hash) = engine();
        let c = cfg(&exe, Some(hash));
        let bad_file = |p: &Path| if p == exe { Err("writable".to_string()) } else { Ok(()) };
        assert!(decide(&c, &exe, &UNSIGNED, &bad_file).unwrap_err().starts_with("engine file"));
        let bad_dir = |p: &Path| if p == dir { Err("writable".to_string()) } else { Ok(()) };
        assert!(decide(&c, &exe, &UNSIGNED, &bad_dir).is_err());
        // a parent between the engine and the install root is checked too
        let nested = dir.join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        let exe2 = nested.join("engine.exe");
        std::fs::copy(&exe, &exe2).unwrap();
        let mut c2 = cfg(&exe2, c.engine_sha256.clone());
        c2.install_root = Some(dir.clone());
        let middle = dir.join("a");
        let bad_middle = |p: &Path| if p == middle { Err("writable".to_string()) } else { Ok(()) };
        assert!(decide(&c2, &exe2, &UNSIGNED, &bad_middle).unwrap_err().contains("writable"));
        // directories above the install root are not this sensor's business (C:\ itself lets users create folders)
        let above = |p: &Path| if p == dir.parent().unwrap() { Err("writable".to_string()) } else { Ok(()) };
        assert_eq!(decide(&c2, &exe2, &UNSIGNED, &above), Ok(TrustPath::UnsignedPinned));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn require_authenticode_refuses_unsigned_peers_even_with_the_pin() {
        let (dir, exe, hash) = engine();
        let mut c = cfg(&exe, Some(hash));
        c.require_authenticode = true;
        assert!(decide(&c, &exe, &UNSIGNED, OK).unwrap_err().contains("require_authenticode"));
        let signed = Signature { chain_valid: true, thumbprint: None };
        assert_eq!(decide(&c, &exe, &signed, OK), Ok(TrustPath::Authenticode));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn signed_path_needs_the_installed_path_and_the_publisher_when_one_is_pinned() {
        let (dir, exe, hash) = engine();
        let signed = |t: Option<&str>| Signature { chain_valid: true, thumbprint: t.map(String::from) };
        let mut c = cfg(&exe, None);
        assert_eq!(decide(&c, &exe, &signed(None), OK), Ok(TrustPath::Authenticode));
        assert!(decide(&c, &dir.join("copy.exe"), &signed(None), OK).is_err(), "a valid signature elsewhere is not the engine");
        let want = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01";
        c.publisher_thumbprint = Some(want.into());
        assert_eq!(decide(&c, &exe, &signed(Some("abcdef0123456789abcdef0123456789abcdef01")), OK), Ok(TrustPath::Authenticode));
        assert!(decide(&c, &exe, &signed(Some(&"1".repeat(40))), OK).is_err(), "other publisher, no pin");
        // other publisher but the installer pin and ACL hold: still the unsigned-pinned path
        c.engine_sha256 = Some(hash);
        assert_eq!(decide(&c, &exe, &signed(Some(&"1".repeat(40))), OK), Ok(TrustPath::UnsignedPinned));
        c.require_authenticode = true;
        assert!(decide(&c, &exe, &signed(Some(&"1".repeat(40))), OK).unwrap_err().contains("pinned publisher"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_rule_wants_the_trusted_owner_and_no_group_or_world_write() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (dir, exe, _) = engine();
        let me = std::fs::metadata(&exe).unwrap().uid();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(unix_admin_only(&exe, me).is_ok());
        assert!(unix_admin_only(&exe, me + 1).unwrap_err().contains("owned by"));
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(unix_admin_only(&exe, me).unwrap_err().contains("group or others"));
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(unix_admin_only(&exe, me).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
