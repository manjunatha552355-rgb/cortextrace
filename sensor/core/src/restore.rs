//! RESTORE_FILE (WSH-27, sensor.proto `FileTarget`): single-file restore from the quarantine vault and range restore
//! from the ransomware cache vault (path "*" plus quarantine_id "cache:<from_ms>-<to_ms>"). User-mode only: the kernel
//! side takes the copies, this module puts them back. Same semantics as `FileCache.restore` in src/sensor/ransomware.ts.
//!
//! Safety, in the order it is checked for every file:
//!  1. the vault id is a plain token (it becomes a file name), the stored blob still hashes to the recorded sha256,
//!     and a sha256 sent by the server must equal it;
//!  2. the target path is absolute with no `..`, its deepest existing ancestor resolves (symlinks and junctions
//!     followed) inside a protected root, and the target itself is not a link;
//!  3. a single-file restore never replaces an existing file; a range restore never replaces a file modified after the
//!     end of the range (that is newer work, not ransomware damage) unless the signed command says `overwrite_newer`;
//!  4. the copy is written to a temp file beside the target and renamed over it, so a failure leaves the target as it was.
//! ponytail: check-then-rename is not atomic against a hostile writer swapping a parent for a link in the gap; the
//! sensor runs as root/SYSTEM and the roots are user data, a handle-based (openat) walk is the upgrade.

use crate::proto;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    pub original: String,
    pub sha256: String,
    pub bytes: u64,
    pub at_ms: i64,
    pub reason: String,
    pub restored_at_ms: Option<i64>,
    pub restored_by: Option<String>,
}

/// A protected directory of `<id>.blob` and `<id>.json` pairs. Used for both the quarantine and the ransomware cache.
pub struct Vault {
    dir: PathBuf,
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn sha256_file(p: &Path) -> io::Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(crate::authority::hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

impl Vault {
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.blob"))
    }
    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Copies `original` into the vault under `id` (the caller removes the original for a quarantine).
    pub fn put(&self, original: &Path, id: &str, at_ms: i64, reason: &str) -> Result<Entry, String> {
        if !valid_id(id) {
            return Err("invalid vault id".into());
        }
        let blob = self.blob(id);
        fs::copy(original, &blob).map_err(|e| e.to_string())?;
        let e = Entry {
            id: id.into(),
            original: original.to_string_lossy().into_owned(),
            sha256: sha256_file(&blob).map_err(|e| e.to_string())?,
            bytes: fs::metadata(&blob).map_err(|e| e.to_string())?.len(),
            at_ms,
            reason: reason.into(),
            restored_at_ms: None,
            restored_by: None,
        };
        self.write(&e)?;
        Ok(e)
    }

    fn write(&self, e: &Entry) -> Result<(), String> {
        fs::write(self.meta(&e.id), serde_json::to_vec(e).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }

    pub fn get(&self, id: &str) -> Option<Entry> {
        if !valid_id(id) {
            return None;
        }
        serde_json::from_slice(&fs::read(self.meta(id)).ok()?).ok()
    }

    /// Entries, oldest first.
    pub fn entries(&self) -> Vec<Entry> {
        let mut v: Vec<Entry> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|f| f.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|f| serde_json::from_slice(&fs::read(f.path()).ok()?).ok())
            .collect();
        v.sort_by(|a, b| (a.at_ms, &a.id).cmp(&(b.at_ms, &b.id)));
        v
    }
}

/// "cache:<from_ms>-<to_ms>" -> (from, to). None for anything else or an inverted range.
pub fn parse_cache_range(quarantine_id: &str) -> Option<(i64, i64)> {
    let (a, b) = quarantine_id.strip_prefix("cache:")?.split_once('-')?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
    if !digits(a) || !digits(b) {
        return None; // no sign, no whitespace: the TypeScript side uses /^cache:(\d+)-(\d+)$/
    }
    let (a, b): (i64, i64) = (a.parse().ok()?, b.parse().ok()?);
    (a <= b).then_some((a, b))
}

pub struct Policy {
    /// Directories restores may write under (resolved at use, so a root that is itself a link is followed).
    pub roots: Vec<PathBuf>,
    pub overwrite_newer: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub restored: Vec<Entry>,
    pub skipped: Vec<(String, String)>, // (original path, why)
}

impl Report {
    pub fn detail(&self) -> String {
        let mut d = format!("restored {}, skipped {}", self.restored.len(), self.skipped.len());
        for (p, why) in self.skipped.iter().take(5) {
            d.push_str(&format!("; {}: {why}", Path::new(p).file_name().map(|n| n.to_string_lossy()).unwrap_or_default()));
        }
        d
    }
}

/// Resolves `target` and checks it may be written. Returns the path to write to.
fn safe_target(target: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if !target.is_absolute() || target.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err("path is not absolute and normalised".into());
    }
    // walk up to the deepest ancestor that exists and resolve it; everything below it is new, plain names
    let mut tail = vec![];
    let mut cur = target;
    let real = loop {
        match fs::canonicalize(cur) {
            Ok(r) => break r,
            Err(_) => {
                tail.push(cur.file_name().ok_or("path has no existing ancestor")?.to_owned());
                cur = cur.parent().ok_or("path has no existing ancestor")?;
            }
        }
    };
    let mut resolved = real;
    for n in tail.iter().rev() {
        resolved.push(n);
    }
    let inside = roots.iter().filter_map(|r| fs::canonicalize(r).ok()).any(|r| resolved.starts_with(r));
    if !inside {
        return Err("outside the protected roots".into());
    }
    if let Ok(m) = fs::symlink_metadata(target) {
        if m.file_type().is_symlink() || resolved != fs::canonicalize(target).unwrap_or_else(|_| resolved.clone()) {
            return Err("target is a link".into());
        }
    }
    Ok(resolved)
}

fn mtime_ms(p: &Path) -> Option<i64> {
    fs::metadata(p).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as i64)
}

/// Puts one vault entry back. `newer_than`: a file modified after this time is protected (None = any existing file is).
fn restore_entry(v: &Vault, e: &Entry, want_sha: Option<&str>, newer_than: Option<i64>, p: &Policy) -> Result<(), String> {
    if want_sha.is_some_and(|s| s != e.sha256) {
        return Err("sha256 differs from the one in the command".into());
    }
    let blob = v.blob(&e.id);
    if sha256_file(&blob).map_err(|_| "stored copy is missing".to_string())? != e.sha256 {
        return Err("stored copy was altered".into());
    }
    let dest = safe_target(Path::new(&e.original), &p.roots)?;
    if dest.exists() && !p.overwrite_newer {
        let protected = match newer_than {
            None => true,
            Some(t) => mtime_ms(&dest).is_none_or(|m| m > t),
        };
        if protected {
            return Err(if newer_than.is_none() { "a file already exists at the original path" } else { "file is newer than the restore range" }.into());
        }
    }
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = dest.with_file_name(format!(".{}.ctrestore-{}", dest.file_name().unwrap_or_default().to_string_lossy(), e.id));
    let _ = fs::remove_file(&tmp);
    fs::copy(&blob, &tmp).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Executes a RESTORE_FILE command that authority.rs already authorised. `file` is the proto FileTarget.
pub fn restore(quarantine: &Vault, cache: &Vault, file: &proto::FileTarget, p: &Policy, now_ms: i64, by: &str) -> Result<Report, String> {
    let qid = file.quarantine_id.as_deref().unwrap_or_default();
    let want = file.sha256.as_deref().filter(|s| !s.is_empty());
    let mut rep = Report::default();
    let run = |v: &Vault, e: Entry, newer: Option<i64>, rep: &mut Report| match restore_entry(v, &e, want, newer, p) {
        Ok(()) => {
            let done = Entry { restored_at_ms: Some(now_ms), restored_by: Some(by.into()), ..e };
            let _ = v.write(&done); // a failed bookkeeping write must not undo a completed restore
            rep.restored.push(done);
        }
        Err(why) => rep.skipped.push((e.original, why)),
    };
    if file.path == "*" {
        let (from, to) = parse_cache_range(qid).ok_or("a range restore needs path * and quarantine_id cache:<from>-<to>")?;
        let hits: Vec<Entry> = cache.entries().into_iter().filter(|e| e.restored_at_ms.is_none() && e.at_ms >= from && e.at_ms <= to).collect();
        if hits.is_empty() {
            return Err("no cached files in that range".into());
        }
        for e in hits {
            run(cache, e, Some(to), &mut rep);
        }
    } else {
        if qid.starts_with("cache:") || !valid_id(qid) {
            return Err("a single-file restore needs a quarantine id".into());
        }
        let e = quarantine.get(qid).ok_or("quarantine entry not found")?;
        if e.restored_at_ms.is_some() {
            return Err("already restored".into());
        }
        if Path::new(&e.original) != Path::new(&file.path) {
            return Err("path is not the one the sensor quarantined".into());
        }
        run(quarantine, e, None, &mut rep);
    }
    if rep.restored.is_empty() {
        return Err(rep.detail());
    }
    Ok(rep)
}

pub fn quarantine_record(e: &Entry) -> proto::QuarantineRecord {
    proto::QuarantineRecord {
        quarantine_id: e.id.clone(),
        sha256: e.sha256.clone(),
        original_path: e.original.clone(),
        reason: e.reason.clone(),
        quarantined_at_ms: e.at_ms,
        restored_at_ms: e.restored_at_ms,
        restored_by: e.restored_by.clone(),
    }
}

/// What a backend holds to serve RESTORE_FILE: the two vaults and the roots restores may write under.
pub struct Restorer {
    pub quarantine: Vault,
    pub cache: Vault,
    pub roots: Vec<PathBuf>,
}

impl Restorer {
    pub fn run(&self, c: &proto::EnforcementCommand, ctx: &crate::backend::EnforceCtx) -> Result<crate::backend::Outcome, crate::backend::EnforceError> {
        use crate::backend::EnforceError::Failed;
        use proto::enforcement_command::Params;
        let Some(Params::File(f)) = &c.params else { return Err(Failed("missing parameters".into())) };
        let policy = Policy { roots: self.roots.clone(), overwrite_newer: ctx.overwrite_newer };
        let rep = restore(&self.quarantine, &self.cache, f, &policy, ctx.now_ms, &format!("sensor:{}", ctx.command_id)).map_err(Failed)?;
        // only quarantine restores have a record kind; the ransomware cache is reported through the command result
        let events = if f.path == "*" {
            vec![]
        } else {
            rep.restored.iter().map(|e| crate::records::event(format!("{}-restored", e.id), ctx.now_ms, proto::sensor_event::Kind::QuarantineRecord(quarantine_record(e)))).collect()
        };
        Ok(crate::backend::Outcome { detail: rep.detail(), events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::EnforceCtx;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    /// Fresh dir under the system temp dir: <tmp>/ct-restore-<pid>-<n>/{root,quarantine,cache,outside}
    struct Fx {
        base: PathBuf,
        root: PathBuf,
        outside: PathBuf,
        q: Vault,
        c: Vault,
    }
    impl Fx {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!("ct-restore-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let _ = fs::remove_dir_all(&base);
            for d in ["root", "outside"] {
                fs::create_dir_all(base.join(d)).unwrap();
            }
            let root = fs::canonicalize(base.join("root")).unwrap();
            let outside = fs::canonicalize(base.join("outside")).unwrap();
            let q = Vault::open(base.join("quarantine")).unwrap();
            let c = Vault::open(base.join("cache")).unwrap();
            Fx { base, root, outside, q, c }
        }
        fn pol(&self, overwrite_newer: bool) -> Policy {
            Policy { roots: vec![self.root.clone()], overwrite_newer }
        }
        /// writes a file, vaults it, then deletes or replaces the original
        fn vault(&self, v: &Vault, dir: &Path, name: &str, body: &str, id: &str, at: i64) -> Entry {
            let p = dir.join(name);
            fs::write(&p, body).unwrap();
            v.put(&p, id, at, "test").unwrap()
        }
    }
    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
    fn single(path: &Path, id: &str) -> proto::FileTarget {
        proto::FileTarget { path: path.to_string_lossy().into(), sha256: None, quarantine_id: Some(id.into()) }
    }
    fn range(from: i64, to: i64) -> proto::FileTarget {
        proto::FileTarget { path: "*".into(), sha256: None, quarantine_id: Some(format!("cache:{from}-{to}")) }
    }
    fn link_dir(link: &Path, target: &Path) -> bool {
        #[cfg(windows)]
        return std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().map(|o| o.status.success()).unwrap_or(false);
        #[cfg(unix)]
        return std::os::unix::fs::symlink(target, link).is_ok();
    }
    fn now() -> i64 {
        std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
    }

    #[test]
    fn range_syntax_matches_typescript() {
        let f: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/authority.json")).unwrap();
        let cases = f["restore_ranges"].as_array().expect("fixture has restore_ranges (node scripts/gen-sensor-parity.ts)");
        assert!(cases.len() >= 10);
        for c in cases {
            let want = c["expected"].as_array().map(|a| (a[0].as_i64().unwrap(), a[1].as_i64().unwrap()));
            assert_eq!(parse_cache_range(c["id"].as_str().unwrap()), want, "{}", c["id"]);
        }
    }

    #[test]
    fn ids_cannot_escape_the_vault() {
        for bad in ["", "..", "a/b", "a\\b", "..\\x", "a.b", &"x".repeat(65)] {
            assert!(!valid_id(bad), "{bad}");
        }
        assert!(valid_id("q-1_A"));
        let fx = Fx::new();
        assert!(fx.q.put(&fx.root, "../evil", 1, "").is_err());
        assert!(fx.q.get("../evil").is_none());
    }

    #[test]
    fn single_file_restore_puts_the_file_back_and_records_it() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.root, "bad.exe", "payload", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        let rep = restore(&fx.q, &fx.c, &single(Path::new(&e.original), "q1"), &fx.pol(false), 99, "sensor:c1").unwrap();
        assert_eq!(fs::read_to_string(&e.original).unwrap(), "payload");
        assert_eq!(rep.restored.len(), 1);
        let again = fx.q.get("q1").unwrap();
        assert_eq!((again.restored_at_ms, again.restored_by.as_deref()), (Some(99), Some("sensor:c1")));
        // the record sent to the engine carries the restore
        let r = quarantine_record(&again);
        assert_eq!((r.quarantine_id.as_str(), r.restored_at_ms, r.sha256.len()), ("q1", Some(99), 64));
        // restoring twice is refused
        assert_eq!(restore(&fx.q, &fx.c, &single(Path::new(&e.original), "q1"), &fx.pol(false), 100, "x").unwrap_err(), "already restored");
    }

    #[test]
    fn single_file_restore_refuses_wrong_path_hash_unknown_id_and_existing_file() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.root, "a.doc", "one", "q1", 10);
        let orig = PathBuf::from(&e.original);
        // existing file at the original path is never replaced, even with overwrite_newer (that flag is for ranges)
        assert!(restore(&fx.q, &fx.c, &single(&orig, "q1"), &fx.pol(false), 1, "x").unwrap_err().contains("already exists"));
        fs::remove_file(&orig).unwrap();
        // another path than the one the sensor quarantined
        assert!(restore(&fx.q, &fx.c, &single(&fx.root.join("other.doc"), "q1"), &fx.pol(false), 1, "x").is_err());
        // wrong sha256 from the server
        let t = proto::FileTarget { sha256: Some("0".repeat(64)), ..single(&orig, "q1") };
        assert!(restore(&fx.q, &fx.c, &t, &fx.pol(false), 1, "x").unwrap_err().contains("sha256 differs"));
        // right sha256 works
        let t = proto::FileTarget { sha256: Some(e.sha256.clone()), ..single(&orig, "q1") };
        restore(&fx.q, &fx.c, &t, &fx.pol(false), 1, "x").unwrap();
        // unknown id, bad id, cache id with a real path
        assert!(restore(&fx.q, &fx.c, &single(&orig, "nope"), &fx.pol(false), 1, "x").is_err());
        assert!(restore(&fx.q, &fx.c, &single(&orig, "../q1"), &fx.pol(false), 1, "x").is_err());
        assert!(restore(&fx.q, &fx.c, &single(&orig, "cache:1-2"), &fx.pol(false), 1, "x").is_err());
    }

    #[test]
    fn tampered_vault_blob_is_never_restored() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.root, "a.doc", "one", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        fs::write(fx.q.blob("q1"), "two").unwrap();
        assert!(restore(&fx.q, &fx.c, &single(Path::new(&e.original), "q1"), &fx.pol(false), 1, "x").unwrap_err().contains("altered"));
        assert!(!Path::new(&e.original).exists());
    }

    #[test]
    fn nothing_is_restored_outside_the_protected_roots() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.outside, "x.doc", "secret", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        let err = restore(&fx.q, &fx.c, &single(Path::new(&e.original), "q1"), &fx.pol(false), 1, "x").unwrap_err();
        assert!(err.contains("outside the protected roots"), "{err}");
        assert!(!Path::new(&e.original).exists());
        // dot-dot that would resolve inside is refused too, as is a relative path
        let sneaky = fx.root.join("..").join("outside").join("x.doc");
        assert!(safe_target(&sneaky, &[fx.root.clone()]).is_err());
        assert!(safe_target(Path::new("rel.doc"), &[fx.root.clone()]).is_err());
        // a root that does not exist allows nothing
        assert!(safe_target(&fx.root.join("a"), &[fx.base.join("missing")]).is_err());
    }

    #[test]
    fn a_link_inside_the_root_cannot_lead_out() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.root, "pic.png", "img", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        // the original's directory is replaced by a junction/symlink pointing outside
        fs::create_dir_all(fx.root.join("docs")).unwrap();
        let moved = fx.root.join("docs").join("pic.png");
        let mut q = fx.q.get("q1").unwrap();
        q.original = moved.to_string_lossy().into();
        fx.q.write(&q).unwrap();
        fs::remove_dir(fx.root.join("docs")).unwrap();
        assert!(link_dir(&fx.root.join("docs"), &fx.outside), "could not create a directory link for the test");
        let err = restore(&fx.q, &fx.c, &single(&moved, "q1"), &fx.pol(false), 1, "x").unwrap_err();
        assert!(err.contains("outside the protected roots"), "{err}");
        assert!(fs::read_dir(&fx.outside).unwrap().next().is_none(), "nothing may be written through the link");
    }

    #[test]
    fn a_link_as_the_target_file_is_not_written_through() {
        let fx = Fx::new();
        let e = fx.vault(&fx.q, &fx.root, "f.txt", "orig", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        // directory link inside the root to another place inside the root; the target resolves to a different path
        fs::create_dir_all(fx.root.join("real")).unwrap();
        assert!(link_dir(&fx.root.join("alias"), &fx.root.join("real")));
        let via_alias = fx.root.join("alias").join("f.txt");
        let mut q = fx.q.get("q1").unwrap();
        q.original = via_alias.to_string_lossy().into();
        fx.q.write(&q).unwrap();
        // inside the root either way, so this restores to the resolved real path, never leaving the root
        restore(&fx.q, &fx.c, &single(&via_alias, "q1"), &fx.pol(false), 1, "x").unwrap();
        assert_eq!(fs::read_to_string(fx.root.join("real").join("f.txt")).unwrap(), "orig");
    }

    fn set_mtime(p: &str, ms: i64) {
        fs::OpenOptions::new().write(true).open(p).unwrap().set_modified(UNIX_EPOCH + std::time::Duration::from_millis(ms as u64)).unwrap();
    }

    #[test]
    fn range_restore_takes_only_entries_in_range_and_skips_files_newer_than_the_range() {
        let fx = Fx::new();
        let (from, to) = (1_000_000, 1_003_000);
        let a = fx.vault(&fx.c, &fx.root, "a.doc", "A-original", "c1", from + 1_000);
        let b = fx.vault(&fx.c, &fx.root, "b.doc", "B-original", "c2", from + 2_000);
        let late = fx.vault(&fx.c, &fx.root, "late.doc", "L-original", "c3", to + 900_000); // cached after the range
        fs::write(&a.original, "ENCRYPTED").unwrap();
        fs::write(&b.original, "user edited later").unwrap();
        fs::write(&late.original, "ENCRYPTED").unwrap();
        set_mtime(&a.original, to - 500); // encrypted during the incident
        set_mtime(&b.original, to + 500); // edited by the user after the range ended
        set_mtime(&late.original, to - 500);
        // default policy: a.doc is restored, b.doc is newer than the range and kept, late.doc is not in the range
        let rep = restore(&fx.q, &fx.c, &range(from, to), &fx.pol(false), 5, "x").unwrap();
        assert_eq!((rep.restored.len(), rep.skipped.len()), (1, 1));
        assert!(rep.skipped[0].1.contains("newer than the restore range"));
        assert_eq!(fs::read_to_string(&a.original).unwrap(), "A-original");
        assert_eq!(fs::read_to_string(&b.original).unwrap(), "user edited later");
        assert_eq!(fs::read_to_string(&late.original).unwrap(), "ENCRYPTED");
        // the signed command says overwrite_newer: the remaining in-range entry is restored, the one outside is still untouched
        let rep = restore(&fx.q, &fx.c, &range(from, to), &fx.pol(true), 6, "x").unwrap();
        assert_eq!(rep.restored.len(), 1);
        assert_eq!(fs::read_to_string(&b.original).unwrap(), "B-original");
        assert_eq!(fs::read_to_string(&late.original).unwrap(), "ENCRYPTED");
        // everything in range is done; temp files are gone
        assert!(restore(&fx.q, &fx.c, &range(from, to), &fx.pol(true), 7, "x").unwrap_err().contains("no cached files"));
        assert!(fs::read_dir(&fx.root).unwrap().all(|f| !f.unwrap().file_name().to_string_lossy().contains("ctrestore")));
    }

    #[test]
    fn range_restore_replaces_a_file_not_modified_after_the_range_end() {
        let fx = Fx::new();
        let e = fx.vault(&fx.c, &fx.root, "a.doc", "original", "c1", 1_000);
        fs::write(&e.original, "ENCRYPTED").unwrap(); // mtime is now, far before the range end below
        let far_future = now() + 10 * 60_000;
        let rep = restore(&fx.q, &fx.c, &range(0, far_future), &fx.pol(false), 5, "x").unwrap();
        assert_eq!(rep.restored.len(), 1);
        assert_eq!(fs::read_to_string(&e.original).unwrap(), "original");
        assert_eq!(fx.c.get("c1").unwrap().restored_at_ms, Some(5));
    }

    #[test]
    fn range_restore_rejects_malformed_ranges_and_empty_results() {
        let fx = Fx::new();
        let bad = proto::FileTarget { path: "*".into(), sha256: None, quarantine_id: Some("cache:9-1".into()) };
        assert!(restore(&fx.q, &fx.c, &bad, &fx.pol(false), 1, "x").is_err());
        let none = proto::FileTarget { path: "*".into(), sha256: None, quarantine_id: None };
        assert!(restore(&fx.q, &fx.c, &none, &fx.pol(false), 1, "x").is_err());
        assert!(restore(&fx.q, &fx.c, &range(0, 10), &fx.pol(false), 1, "x").unwrap_err().contains("no cached files"));
    }

    #[test]
    fn restorer_reports_events_for_quarantine_and_none_for_the_cache() {
        let fx = Fx::new();
        let r = Restorer { quarantine: Vault::open(fx.base.join("quarantine")).unwrap(), cache: Vault::open(fx.base.join("cache")).unwrap(), roots: vec![fx.root.clone()] };
        let e = fx.vault(&r.quarantine, &fx.root, "bad.exe", "x", "q1", 10);
        fs::remove_file(&e.original).unwrap();
        let cmd = |f: proto::FileTarget| proto::EnforcementCommand { kind: proto::CommandKind::RestoreFile as i32, params: Some(proto::enforcement_command::Params::File(f)), ..Default::default() };
        let ctx = EnforceCtx { now_ms: 77, overwrite_newer: false, command_id: "c9" };
        let o = r.run(&cmd(single(Path::new(&e.original), "q1")), &ctx).ok().unwrap();
        assert_eq!(o.events.len(), 1);
        match o.events[0].kind.as_ref().unwrap() {
            proto::sensor_event::Kind::QuarantineRecord(q) => assert_eq!((q.restored_at_ms, q.restored_by.as_deref()), (Some(77), Some("sensor:c9"))),
            _ => panic!("wrong kind"),
        }
        assert!(o.detail.starts_with("restored 1"));
        // a command without file params fails
        assert!(r.run(&proto::EnforcementCommand::default(), &ctx).is_err());
        // a cache range restore emits no quarantine record
        let c = fx.vault(&r.cache, &fx.root, "a.doc", "A", "c1", 1_000);
        fs::write(&c.original, "ENC").unwrap();
        let o = r.run(&cmd(range(0, now() + 600_000)), &ctx).ok().unwrap();
        assert!(o.events.is_empty() && o.detail.starts_with("restored 1"));
    }
}
