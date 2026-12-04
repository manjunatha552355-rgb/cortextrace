//! Rules from the applied, signed bundle (items 62, 65, 66): which commands a rule authorises and how launches and
//! devices are decided. Mirrors `bundle_authorises` / `decideLaunch` / `decideDevice` (src/sensor/authority.ts,
//! controls.ts). NOT COMPILED OR RUN on the authoring machine.

use serde_json::Value;

pub const ALLOW_ONLY_MIN_AUDIT_MS: i64 = 7 * 86_400_000;

/// Does a rule of the applied bundle call for this command kind? Section by kind, as in RULE_SECTION in authority.ts.
/// `app` is (match_type, value, action), `usb` is (device_class, mode) from the command's parameters.
pub fn bundle_authorises(bundle: &Value, kind: &str, rule_id: &str, now_ms: i64, app: Option<(&str, &str, &str)>, usb: Option<(&str, &str)>) -> bool {
    let (section, responses): (&str, Option<&str>) = match kind {
        "COMMAND_KIND_BLOCK_APP" | "COMMAND_KIND_UNBLOCK_APP" => ("app_rules", None),
        "COMMAND_KIND_SET_USB_POLICY" => ("device_control_rules", None),
        "COMMAND_KIND_KILL_PROCESS" => ("rule_packs", Some("kill_tree")),
        "COMMAND_KIND_QUARANTINE_FILE" => ("rule_packs", Some("quarantine")),
        "COMMAND_KIND_SUSPEND_WRITES" => ("rule_packs", Some("suspend_writes")),
        _ => return false,
    };
    let items = bundle.pointer(&format!("/sections/{section}/items")).and_then(Value::as_array);
    let Some(rule) = items.into_iter().flatten().find(|i| i.get("rule_id").and_then(Value::as_str) == Some(rule_id)) else { return false };
    if rule.get("expires_at").and_then(Value::as_i64).map_or(false, |e| e <= now_ms) {
        return false;
    }
    let field = |k: &str| rule.get(k).and_then(Value::as_str);
    match (kind, responses) {
        (_, Some(r)) => rule.get("response").and_then(Value::as_array).map_or(false, |a| a.iter().any(|x| x.as_str() == Some(r))),
        ("COMMAND_KIND_BLOCK_APP", _) => app.map_or(false, |(t, v, _)| field("action") == Some("block") && field("match_type") == Some(t) && field("value") == Some(v)),
        ("COMMAND_KIND_UNBLOCK_APP", _) => app.map_or(false, |(t, v, _)| field("action") == Some("allow") && field("match_type") == Some(t) && field("value") == Some(v)),
        ("COMMAND_KIND_SET_USB_POLICY", _) => usb.map_or(false, |(c, m)| field("device_class") == Some(c) && field("mode") == Some(m)),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppMode {
    Audit,
    Block,
    AllowOnly,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LaunchAction {
    Allowed,
    Audited,
    Blocked,
}

pub struct AppRule {
    pub rule_id: String,
    pub match_type: String, // hash | signer | path | bundle_id | package | category
    pub value: String,
    pub allow: bool,
    pub expires_at: Option<i64>,
}

pub struct Launch<'a> {
    pub sha256: Option<&'a str>,
    pub signer: Option<&'a str>,
    pub path: &'a str,
    pub bundle_id: Option<&'a str>,
    pub package: Option<&'a str>,
    pub category: Option<&'a str>,
    pub os_component: bool,
}

fn matches(r: &AppRule, l: &Launch) -> bool {
    let v = r.value.to_lowercase();
    let eq = |o: Option<&str>| o.map_or(false, |x| x.to_lowercase() == v);
    match r.match_type.as_str() {
        "hash" => eq(l.sha256),
        "signer" => eq(l.signer),
        "path" => glob(&r.value, l.path),
        "bundle_id" => eq(l.bundle_id),
        "package" => eq(l.package),
        "category" => eq(l.category),
        _ => false,
    }
}

/// `*` within a path segment, `**` across segments, case-insensitive, `\` treated as `/`.
pub fn glob(pattern: &str, path: &str) -> bool {
    let norm = |s: &str| s.replace('\\', "/").to_lowercase();
    let (p, t) = (norm(pattern), norm(path));
    fn go(p: &[u8], t: &[u8]) -> bool {
        match p.split_first() {
            None => t.is_empty(),
            Some((b'*', rest)) if rest.first() == Some(&b'*') => (0..=t.len()).any(|i| go(&rest[1..], &t[i..])),
            Some((b'*', rest)) => (0..=t.len()).take_while(|&i| i == 0 || t[i - 1] != b'/').any(|i| go(rest, &t[i..])),
            Some((b'?', rest)) => t.first().map_or(false, |c| *c != b'/') && go(rest, &t[1..]),
            Some((c, rest)) => t.first() == Some(c) && go(rest, &t[1..]),
        }
    }
    go(p.as_bytes(), t.as_bytes())
}

/// Same decision table as decideLaunch: OS components always run; block beats allow; audit never blocks;
/// allow-only needs 7 days of audit history first. ANY error while deciding must allow (fail safe).
pub fn decide_launch(l: &Launch, rules: &[AppRule], mode: AppMode, now: i64, audit_since: Option<i64>) -> LaunchAction {
    if l.os_component {
        return LaunchAction::Allowed;
    }
    let live: Vec<&AppRule> = rules.iter().filter(|r| r.expires_at.map_or(true, |e| e > now)).collect();
    let block = live.iter().any(|r| !r.allow && matches(r, l));
    let allow = live.iter().any(|r| r.allow && matches(r, l));
    let would_block = block || (mode == AppMode::AllowOnly && !allow);
    let effective = if mode == AppMode::AllowOnly && audit_since.map_or(true, |s| now - s < ALLOW_ONLY_MIN_AUDIT_MS) { AppMode::Audit } else { mode };
    match (would_block, effective) {
        (false, _) => LaunchAction::Allowed,
        (true, AppMode::Audit) => LaunchAction::Audited,
        (true, _) => LaunchAction::Blocked,
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UsbMode {
    Allow,
    ReadOnly,
    Block,
    EncryptedOnly,
}

/// Most specific live rule wins (serial, vendor+product, class). HID is never touched by another class's rule.
pub fn decide_device(class: &str, vendor: Option<&str>, product: Option<&str>, serial: Option<&str>, encrypted: bool, rules: &[Value], now: i64, default: UsbMode) -> UsbMode {
    let spec = |r: &Value| -> i32 {
        if r.get("device_class").and_then(Value::as_str) != Some(class) || r.get("expires_at").and_then(Value::as_i64).map_or(false, |e| e <= now) {
            return -1;
        }
        if let Some(s) = r.get("serial").and_then(Value::as_str) {
            return if Some(s) == serial { 3 } else { -1 };
        }
        if let Some(v) = r.get("vendor_id").and_then(Value::as_str) {
            let p_ok = r.get("product_id").and_then(Value::as_str).map_or(true, |p| Some(p) == product);
            return if Some(v) == vendor && p_ok { 2 } else { -1 };
        }
        1
    };
    let best = rules.iter().filter(|r| spec(r) > 0).max_by_key(|r| spec(r));
    let mode = match best.and_then(|r| r.get("mode").and_then(Value::as_str)) {
        Some("allow") => UsbMode::Allow,
        Some("read_only") => UsbMode::ReadOnly,
        Some("block") => UsbMode::Block,
        Some("encrypted_only") => UsbMode::EncryptedOnly,
        _ => default,
    };
    match mode {
        UsbMode::EncryptedOnly if encrypted => UsbMode::Allow,
        UsbMode::EncryptedOnly => UsbMode::Block,
        m => m,
    }
}
