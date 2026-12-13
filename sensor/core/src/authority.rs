//! Authority checks of the sensor (C-30; items 75 and 76). Mirror of `src/sensor/authority.ts`: the TypeScript simulator
//! and this file must agree, and `docs/V2_MANUAL_CHECKS.md` WS-H step "authority parity" replays the same fixtures
//! through both. Run by sensor/core/tests/authority_parity.rs.
//!
//! The sensor never trusts the user-level engine. Authority is one of:
//!  * a fleet-signed policy bundle (activation, rule-backed commands), or
//!  * a fleet-signed command envelope addressed to this device (isolate, release, restore, kill).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _}; // base64 is used for the consent record's device signature
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub struct PinnedKey {
    pub key: VerifyingKey,
    /// payload types this key may sign: "policy_bundle", "command", "approval_verdict"
    pub purposes: Vec<String>,
}
pub type PinnedKeys = HashMap<String, PinnedKey>;

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Applied,
    RejectedUnauthorised(String),
    RejectedInactive(String),
}

/// Domain-separated signing message: "cortextrace/<type>/v1\n" || payload bytes.
pub fn signing_message(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = format!("cortextrace/{payload_type}/v1\n").into_bytes();
    m.extend_from_slice(payload);
    m
}

/// A decoded SignedEnvelope (proto SignedEnvelope: raw bytes, not base64).
#[derive(Clone)]
pub struct Envelope {
    pub payload_type: String,
    pub payload: Vec<u8>,
    pub sha256: String,
    pub key_id: String,
    pub signature: Vec<u8>,
}

impl From<&crate::proto::SignedEnvelopeRef> for Envelope {
    fn from(e: &crate::proto::SignedEnvelopeRef) -> Self {
        Envelope { payload_type: e.payload_type.clone(), payload: e.payload.clone(), sha256: e.sha256.clone(), key_id: e.key_id.clone(), signature: e.signature.clone() }
    }
}

/// Verifies a signed envelope (C-7). Returns the decoded JSON payload.
pub fn verify_envelope(env: &Envelope, payload_type: &str, keys: &PinnedKeys) -> Result<Value, String> {
    if env.payload_type != payload_type {
        return Err(format!("expected a {payload_type} envelope"));
    }
    let pin = keys.get(&env.key_id).ok_or("unknown signing key")?;
    if !pin.purposes.iter().any(|p| p == payload_type) {
        return Err("key not allowed to sign this payload type".into());
    }
    if hex(&Sha256::digest(&env.payload)) != env.sha256 {
        return Err("sha256 mismatch".into());
    }
    let sig: Signature = Signature::from_slice(&env.signature).map_err(|_| "signature has the wrong length")?;
    pin.key.verify(&signing_message(payload_type, &env.payload), &sig).map_err(|_| "bad signature")?;
    serde_json::from_slice(&env.payload).map_err(|_| "payload is not JSON".into())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub struct Grant {
    pub bundle: Value,
    pub bundle_sha256: String,
    pub capabilities: HashSet<String>, // proto names: CAPABILITY_EDR, ...
    pub tenant_id: String,
}

/// Capabilities in the optional consent tier: they need their own ticked choice in the consent record.
const OPTIONAL_TIER: &[&str] = &["dlp_content_inspection"];

/// Items 75 + 76: privileged mode activates only with a fleet-signed bundle that enables it AND a consent record for
/// that bundle's notice version, for this OS user, signed by this device's key. Refusal means nothing is collected.
pub fn verify_activation(
    bundle_env: &Envelope,
    consent_bytes: &[u8],
    os_user: &str,
    requested: &[String],
    fleet: &PinnedKeys,
    device_key: &VerifyingKey,
    now_ms: i64,
) -> Result<Grant, String> {
    let bundle = verify_envelope(bundle_env, "policy_bundle", fleet)?;
    if let Some(exp) = bundle.get("expires_at").and_then(Value::as_i64) {
        if exp <= now_ms {
            return Err("bundle expired".into());
        }
    }
    let pm = bundle.get("privileged_mode").filter(|v| v.get("enabled") == Some(&Value::Bool(true))).ok_or("privileged mode is not enabled in the signed bundle")?;
    let notice_version = pm.get("notice_version").and_then(Value::as_str).unwrap_or_default();
    let notice = bundle.get("notice").ok_or("the bundle does not carry the notice version privileged mode requires")?;
    if notice.get("version").and_then(Value::as_str) != Some(notice_version) {
        return Err("the bundle does not carry the notice version privileged mode requires".into());
    }
    let consent: Value = serde_json::from_slice(consent_bytes).map_err(|_| "awaiting consent: no readable consent record")?;
    let sig_b64 = consent.get("device_signature").and_then(Value::as_str).ok_or("awaiting consent: consent record malformed")?;
    // the device key signs the canonical JSON (sorted keys) of everything but device_signature
    let mut unsigned = consent.clone();
    unsigned.as_object_mut().map(|o| o.remove("device_signature"));
    // like the TypeScript rule, any undecodable or wrong-length signature is simply "not signed by this device"
    const NOT_SIGNED: &str = "awaiting consent: consent record not signed by this device";
    let sig = B64.decode(sig_b64).ok().and_then(|b| Signature::from_slice(&b).ok()).ok_or(NOT_SIGNED)?;
    device_key.verify(canonical(&unsigned).as_bytes(), &sig).map_err(|_| NOT_SIGNED)?;
    if consent.get("user_id").and_then(Value::as_str) != Some(os_user) {
        return Err("awaiting consent: consent record is for another user".into());
    }
    let status = consent.get("status").and_then(Value::as_str).unwrap_or_default();
    if status != "given" {
        return Err(format!("awaiting consent: consent {status}"));
    }
    if consent.get("notice_version").and_then(Value::as_str) != Some(notice_version) || consent.get("notice_sha256") != notice.get("sha256") {
        return Err("awaiting consent: the notice acknowledged is not the current one".into());
    }
    let enabled: HashSet<String> = pm.get("capabilities").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(|c| format!("CAPABILITY_{}", c.to_uppercase())).collect();
    if requested.is_empty() {
        return Err("no capability requested".into());
    }
    for r in requested {
        if !enabled.contains(r) {
            return Err(format!("capability {r} is not enabled for this group"));
        }
        let short = r.trim_start_matches("CAPABILITY_").to_lowercase();
        if OPTIONAL_TIER.contains(&short.as_str()) && consent.pointer(&format!("/choices/{short}")) != Some(&Value::Bool(true)) {
            return Err(format!("awaiting consent: {short} needs its own consent choice"));
        }
    }
    Ok(Grant {
        bundle_sha256: bundle_env.sha256.clone(),
        tenant_id: bundle.get("tenant_id").and_then(Value::as_str).unwrap_or_default().to_string(),
        capabilities: requested.iter().cloned().collect(),
        bundle,
    })
}

/// Deterministic JSON with sorted keys at every depth (matches `canonical()` in src/storage/audit.ts).
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<_> = o.keys().collect();
            keys.sort();
            format!("{{{}}}", keys.iter().map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&o[*k]))).collect::<Vec<_>>().join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

pub struct SensorAuthorityState<'a> {
    pub device_id: &'a str,
    pub device_tags: &'a [String],
    pub fleet: &'a PinnedKeys,
    pub grant: Option<&'a Grant>,
    pub seen_commands: &'a mut HashSet<String>,
}

/// Capability a command kind needs. Kinds that only a fleet-signed command may authorise.
pub fn kind_capability(kind: &str) -> &'static str {
    match kind {
        "COMMAND_KIND_ISOLATE_NETWORK" | "COMMAND_KIND_RELEASE_ISOLATION" => "CAPABILITY_ISOLATION",
        "COMMAND_KIND_SET_USB_POLICY" => "CAPABILITY_DEVICE_CONTROL",
        "COMMAND_KIND_RESTORE_FILE" | "COMMAND_KIND_SUSPEND_WRITES" => "CAPABILITY_RANSOMWARE_PROTECTION",
        _ => "CAPABILITY_EDR",
    }
}
pub const FLEET_ONLY: &[&str] = &["COMMAND_KIND_ISOLATE_NETWORK", "COMMAND_KIND_RELEASE_ISOLATION", "COMMAND_KIND_RESTORE_FILE"];

pub struct Command<'a> {
    pub kind: &'a str,
    pub fleet_command: Option<&'a Envelope>,
    pub bundle_sha256: &'a str,
    pub rule_id: &'a str,
    pub pid: Option<u32>,
    pub app: Option<(&'a str, &'a str, &'a str)>,
    pub usb: Option<(&'a str, &'a str)>,
}

pub fn authorize_command(c: &Command, s: &mut SensorAuthorityState, now_ms: i64) -> Verdict {
    use Verdict::*;
    let Some(grant) = s.grant else { return RejectedInactive("privileged mode is not active".into()) };
    let cap = kind_capability(c.kind);
    if !grant.capabilities.contains(cap) {
        return RejectedInactive(format!("{cap} is not active"));
    }
    if let Some(env) = c.fleet_command {
        let cmd = match verify_envelope(env, "command", s.fleet) {
            Ok(v) => v,
            Err(e) => return RejectedUnauthorised(e),
        };
        if cmd.get("tenant_id").and_then(Value::as_str) != Some(grant.tenant_id.as_str()) {
            return RejectedUnauthorised("command for another tenant".into());
        }
        let ids: Vec<&str> = cmd.get("device_ids").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let tags: Vec<&str> = cmd.get("device_tags").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let targeted = ids.contains(&s.device_id) || (ids.is_empty() && tags.iter().any(|t| s.device_tags.iter().any(|d| d == t)));
        if !targeted {
            return RejectedUnauthorised("command not addressed to this device".into());
        }
        if cmd.get("expires_at").and_then(Value::as_i64).unwrap_or(0) <= now_ms {
            return RejectedUnauthorised("command expired".into());
        }
        let ty = cmd.get("type").and_then(Value::as_str).unwrap_or_default();
        let ok = matches!((ty, c.kind), ("isolate", "COMMAND_KIND_ISOLATE_NETWORK") | ("release", "COMMAND_KIND_RELEASE_ISOLATION") | ("process_kill", "COMMAND_KIND_KILL_PROCESS") | ("restore_files", "COMMAND_KIND_RESTORE_FILE"));
        if !ok {
            return RejectedUnauthorised(format!("a {ty} command does not authorise {}", c.kind));
        }
        if c.kind == "COMMAND_KIND_KILL_PROCESS" {
            if let Some(p) = cmd.pointer("/params/pid").and_then(Value::as_u64) {
                if Some(p as u32) != c.pid {
                    return RejectedUnauthorised("pid differs from the signed command".into());
                }
            }
        }
        let id = cmd.get("command_id").and_then(Value::as_str).unwrap_or_default().to_string();
        if !s.seen_commands.insert(id) {
            return RejectedUnauthorised("command replayed".into());
        }
        return Applied;
    }
    if FLEET_ONLY.contains(&c.kind) {
        return RejectedUnauthorised(format!("{} needs a fleet-signed command", c.kind));
    }
    if c.bundle_sha256 != grant.bundle_sha256 {
        return RejectedUnauthorised("bundle is not the applied bundle".into());
    }
    // Bundle rules: the rule must exist in the applied bundle and call for exactly this action (see rules.rs).
    if crate::rules::bundle_authorises(&grant.bundle, c.kind, c.rule_id, now_ms, c.app, c.usb) {
        Applied
    } else {
        RejectedUnauthorised("rule not in the applied bundle, expired, or does not call for this action".into())
    }
}
