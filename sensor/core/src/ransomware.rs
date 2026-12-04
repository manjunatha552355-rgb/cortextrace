//! Ransomware guard and rollback cache policy (item 71). Same thresholds as src/sensor/ransomware.ts: a process that
//! rewrites or renames 5 distinct files within 10 s with high entropy or a changed extension is flagged, which is inside
//! the acceptance bound of 10 files. The OS backends call `observe` from their file hooks and, on a hit, suspend the
//! writer (minifilter pre-operation deny, ES AUTH deny, BPF LSM -EPERM), kill the tree if the bundle allows it, and
//! report a RansomwareSignal. NOT COMPILED OR RUN on the authoring machine.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

pub const HIGH_ENTROPY: f64 = 7.2;
const THRESHOLD: usize = 5;
const WINDOW_MS: i64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    CanaryTouched,
    MassRename,
    EntropyRise,
    RansomNote,
    ShadowCopyDelete,
}

pub struct FileOp {
    pub pid: u32,
    pub path: String,
    pub new_path: Option<String>,
    pub create: bool,
    pub entropy: Option<f64>,
    pub at_ms: i64,
}

#[derive(Default)]
pub struct Guard {
    pub canaries: HashSet<String>,
    /// pids of signed bulk-compression tools and per-folder exceptions resolved by the backend from the bundle
    pub allow_pids: HashSet<u32>,
    pub allow_folders: Vec<String>,
    win: HashMap<u32, VecDeque<(i64, String, bool)>>, // (at, path, was_rename)
    raised: HashSet<(u32, u8)>,
}

fn ext(p: &str) -> &str {
    p.rsplit_once('.').map(|(_, e)| e).unwrap_or("")
}

impl Guard {
    pub fn observe(&mut self, f: &FileOp) -> Option<(Signal, usize)> {
        if self.allow_pids.contains(&f.pid) {
            return None;
        }
        let np = f.path.replace('\\', "/").to_lowercase();
        if self.allow_folders.iter().any(|d| np.starts_with(&format!("{}/", d.replace('\\', "/").to_lowercase().trim_end_matches('/')))) {
            return None;
        }
        if self.canaries.contains(&np) && !f.create {
            return self.once(f.pid, 0, Signal::CanaryTouched, 1);
        }
        if f.create && is_ransom_note(&np) {
            return self.once(f.pid, 1, Signal::RansomNote, 1);
        }
        let renamed = f.new_path.as_deref().map_or(false, |n| ext(n).to_lowercase() != ext(&f.path).to_lowercase());
        let hot = f.entropy.map_or(false, |e| e >= HIGH_ENTROPY);
        if !renamed && !hot {
            return None;
        }
        let w = self.win.entry(f.pid).or_default();
        while w.front().map_or(false, |e| f.at_ms - e.0 > WINDOW_MS) {
            w.pop_front();
        }
        w.push_back((f.at_ms, f.path.clone(), renamed));
        let distinct: HashSet<&String> = w.iter().map(|e| &e.1).collect();
        if distinct.len() >= THRESHOLD {
            let n = distinct.len();
            let renames = w.iter().filter(|e| e.2).count();
            let sig = if renames * 2 >= n { Signal::MassRename } else { Signal::EntropyRise };
            let code = if sig == Signal::MassRename { 2 } else { 3 };
            return self.once(f.pid, code, sig, n);
        }
        None
    }

    fn once(&mut self, pid: u32, code: u8, s: Signal, n: usize) -> Option<(Signal, usize)> {
        self.raised.insert((pid, code)).then_some((s, n))
    }
}

pub fn is_ransom_note(lower_path: &str) -> bool {
    let name = lower_path.rsplit('/').next().unwrap_or("");
    (name.contains("decrypt") || name.contains("restore_my") || name.contains("restore-my") || name.contains("recover_files") || name.contains("readme_for_unlock"))
        && (name.ends_with(".txt") || name.ends_with(".html") || name.ends_with(".hta"))
}

/// Cache of original versions: default 5 GB and 24 hours; oldest evicted first; one copy per file per incident;
/// the directory is protected from every process except the sensor (ACL on Windows, root 0700 on Unix, SIP-protected
/// container on macOS). The backend takes the copy before the first high-rate write (copy-on-write where supported).
pub struct Cache {
    pub dir: PathBuf,
    pub cap_bytes: u64,
    pub ttl_ms: i64,
    entries: VecDeque<(i64, String, u64)>, // (at, original, bytes)
}

impl Cache {
    pub fn new(dir: PathBuf, cap_bytes: u64, ttl_ms: i64) -> Self {
        Self { dir, cap_bytes, ttl_ms, entries: VecDeque::new() }
    }
    pub fn used(&self) -> u64 {
        self.entries.iter().map(|e| e.2).sum()
    }
    /// Returns the paths to delete from disk to make room for `bytes` (expired first, then oldest), or None if it can never fit.
    pub fn admit(&mut self, original: &str, bytes: u64, now_ms: i64) -> Option<Vec<String>> {
        if bytes > self.cap_bytes || self.entries.iter().any(|e| e.1 == original) {
            return None;
        }
        let mut evict = vec![];
        while self.entries.front().map_or(false, |e| now_ms - e.0 > self.ttl_ms) || self.used() + bytes > self.cap_bytes {
            match self.entries.pop_front() {
                Some(e) => evict.push(e.1),
                None => break,
            }
        }
        self.entries.push_back((now_ms, original.to_string(), bytes));
        Some(evict)
    }
}
