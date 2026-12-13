//! WSH-28 detail records the native side owns. Quarantine rows come from the quarantine vault (restore.rs); browser
//! extension rows come from the profile on disk. Mail verdicts are scored by the engine from the mailbox the user-level
//! engine reads (src/sensor/mail.ts); the sensor never sees mail, so it emits no MailVerdictRecord.
//! Metadata only: manifest name, version and permissions, never history, cookies or page content.

use crate::proto::{sensor_event::Kind, ExtensionRecord, SensorEvent};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub fn event(event_id: String, at_ms: i64, kind: Kind) -> SensorEvent {
    SensorEvent { event_id, observed_at_ms: at_ms, kind: Some(kind) }
}

/// Reads `<profile>/Extensions/<id>/<version>/manifest.json` of a Chromium-family profile (Chrome, Edge, Brave).
/// `__MSG_x__` names are left as the id; localisation is the engine's concern. Newest version directory wins.
pub fn chromium_extensions(profile: &Path, browser: &str) -> Vec<ExtensionRecord> {
    let mut out = vec![];
    for ext in fs::read_dir(profile.join("Extensions")).into_iter().flatten().flatten() {
        let ext_id = ext.file_name().to_string_lossy().into_owned();
        let mut versions: Vec<_> = fs::read_dir(ext.path()).into_iter().flatten().flatten().collect();
        versions.sort_by_key(|v| v.file_name());
        let Some(v) = versions.last() else { continue };
        let Ok(m) = fs::read(v.path().join("manifest.json")).map_err(|_| ()).and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|_| ())) else { continue };
        let list = |k: &str| m.get(k).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(String::from);
        let name = m.get("name").and_then(Value::as_str).filter(|n| !n.starts_with("__MSG_")).unwrap_or(&ext_id).to_string();
        out.push(ExtensionRecord {
            browser: browser.into(),
            ext_id,
            name,
            version: m.get("version").and_then(Value::as_str).unwrap_or_default().into(),
            permissions: list("permissions").chain(list("host_permissions")).collect(),
            install_source: "profile".into(),
            // the store's publisher, owner-change and threat-intel facts are server-side; the sensor does not guess them
            publisher_verified: false,
            recent_owner_change: false,
            threat_intel_hit: false,
            sends_page_content_to_ai: false,
        });
    }
    out.sort_by(|a, b| a.ext_id.cmp(&b.ext_id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_extension_metadata_only() {
        let p = std::env::temp_dir().join(format!("ct-ext-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let d = |id: &str, v: &str, m: &str| {
            let dir = p.join("Extensions").join(id).join(v);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("manifest.json"), m).unwrap();
        };
        d("aaa", "1.0_0", r#"{"name":"Old","version":"1.0"}"#);
        d("aaa", "2.0_0", r#"{"name":"Notes","version":"2.0","permissions":["tabs"],"host_permissions":["https://*/*"]}"#);
        d("bbb", "1.0_0", r#"{"name":"__MSG_appName__","version":"1.0"}"#);
        d("ccc", "1.0_0", "not json");
        let v = chromium_extensions(&p, "chrome");
        assert_eq!(v.iter().map(|e| e.ext_id.as_str()).collect::<Vec<_>>(), ["aaa", "bbb"]);
        assert_eq!((v[0].name.as_str(), v[0].version.as_str(), v[0].permissions.clone()), ("Notes", "2.0", vec!["tabs".to_string(), "https://*/*".to_string()]));
        assert_eq!(v[1].name, "bbb");
        assert!(chromium_extensions(&p.join("missing"), "chrome").is_empty());
        let _ = fs::remove_dir_all(&p);
    }
}
