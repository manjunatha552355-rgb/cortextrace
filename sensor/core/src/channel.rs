//! Channel server (contract 8): length-prefixed protobuf frames over the local socket / named pipe. The sensor serves,
//! the engine connects. Order of defence on every connection:
//!   1. OS peer check BEFORE reading a frame (peer.rs): the client must be a signed CorteXtrace engine binary running as
//!      an interactive user, never another process;
//!   2. Hello -> HelloAck signed with the install key over engine nonce || sensor nonce || engine pid;
//!   3. frames must be gap-free; anything unexpected closes the connection;
//!   4. before activation only Hello, Heartbeat and CapabilityReport are answered (nothing is collected);
//!   5. every command passes `authority::authorize_command`. The engine can never order the sensor on its own word.
//! 
use crate::authority::{self, Command, Grant, PinnedKeys, SensorAuthorityState, Verdict};
use crate::backend::Backend;
use crate::proto::{self, frame::Body};
use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use std::collections::HashSet;
use std::io::{Read, Write};

pub const MAX_FRAME: usize = 4 * 1024 * 1024;
pub const PROTOCOL: u32 = 1;

pub fn hello_signing_message(engine_nonce: &[u8], sensor_nonce: &[u8], engine_pid: u32) -> Vec<u8> {
    let mut m = b"cortextrace/sensor-hello/v1\n".to_vec();
    m.extend_from_slice(engine_nonce);
    m.extend_from_slice(sensor_nonce);
    m.extend_from_slice(&engine_pid.to_be_bytes());
    m
}

pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Option<proto::Frame>> {
    let mut len = [0u8; 4];
    if r.read_exact(&mut len).is_err() {
        return Ok(None);
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    proto::Frame::decode(&buf[..]).map(Some).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub struct Session<'a, S: Read + Write, B: Backend> {
    pub sock: S,
    pub backend: &'a mut B,
    pub install_key: &'a SigningKey,
    pub install_key_id: &'a str,
    pub fleet: &'a PinnedKeys,
    pub device_key: &'a ed25519_dalek::VerifyingKey,
    pub device_id: &'a str,
    pub device_tags: &'a [String],
    pub grant: Option<Grant>,
    pub seen: HashSet<String>,
    seq_in: u64,
    seq_out: u64,
    authed: bool,
}

impl<'a, S: Read + Write, B: Backend> Session<'a, S, B> {
    /// One engine connection, already peer-checked by the OS crate. Nothing is read until `run`.
    pub fn new(sock: S, backend: &'a mut B, rt: &'a crate::config::Runtime) -> Self {
        Session {
            sock,
            backend,
            install_key: &rt.install_key,
            install_key_id: &rt.cfg.install_key_id,
            fleet: &rt.fleet,
            device_key: &rt.device_key,
            device_id: &rt.cfg.device_id,
            device_tags: &rt.cfg.device_tags,
            grant: None,
            seen: HashSet::new(),
            seq_in: 0,
            seq_out: 0,
            authed: false,
        }
    }

    fn send(&mut self, body: Body) -> std::io::Result<()> {
        self.seq_out += 1;
        let f = proto::Frame { protocol_version: PROTOCOL, seq: self.seq_out, sent_at_ms: now_ms(), body: Some(body) };
        let mut buf = (f.encoded_len() as u32).to_be_bytes().to_vec();
        f.encode(&mut buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        self.sock.write_all(&buf)
    }

    /// Runs until the connection closes. Returning Err closes it; the caller never logs frame contents.
    pub fn run(&mut self) -> std::io::Result<()> {
        while let Some(f) = read_frame(&mut self.sock)? {
            if f.seq != self.seq_in + 1 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frames must be gap-free"));
            }
            self.seq_in = f.seq;
            match f.body {
                Some(Body::Hello(h)) if !self.authed => {
                    if h.nonce.len() != 32 {
                        return Err(std::io::ErrorKind::InvalidData.into());
                    }
                    let nonce: [u8; 32] = rand_bytes();
                    let sig = self.install_key.sign(&hello_signing_message(&h.nonce, &nonce, h.engine_pid));
                    self.authed = true;
                    self.send(Body::HelloAck(proto::HelloAck {
                        protocol_version: PROTOCOL,
                        sensor_version: env!("CARGO_PKG_VERSION").into(),
                        nonce: nonce.to_vec(),
                        sensor_key_id: self.install_key_id.into(),
                        signature: sig.to_bytes().to_vec(),
                        activation: self.activation_status() as i32,
                    }))?;
                    let rep = self.backend.capability_report();
                    self.send(Body::CapabilityReport(rep))?;
                }
                _ if !self.authed => return Err(std::io::ErrorKind::PermissionDenied.into()),
                Some(Body::Heartbeat(_)) | Some(Body::Goodbye(_)) => {}
                Some(Body::PrivilegedActivation(a)) => self.activate(a)?,
                Some(Body::Command(c)) => self.command(c)?,
                _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "unexpected frame from the engine")),
            }
        }
        Ok(())
    }

    fn activation_status(&self) -> proto::ActivationStatus {
        if self.grant.is_some() { proto::ActivationStatus::Active } else { proto::ActivationStatus::Inactive }
    }

    fn activate(&mut self, a: proto::PrivilegedActivation) -> std::io::Result<()> {
        let Some(bundle) = a.bundle.as_ref().map(authority::Envelope::from) else {
            return self.send(Body::ActivationState(proto::ActivationState { status: proto::ActivationStatus::Inactive as i32, active: vec![], reason: "no bundle".into() }));
        };
        let requested: Vec<String> = a.requested.iter().filter_map(|c| proto::Capability::try_from(*c).ok()).map(|c| c.as_str_name().to_string()).collect();
        match authority::verify_activation(&bundle, &a.consent_record, &a.os_user, &requested, self.fleet, self.device_key, now_ms()) {
            Err(reason) => {
                let status = if reason.starts_with("awaiting consent") { proto::ActivationStatus::AwaitingConsent } else { proto::ActivationStatus::Inactive };
                self.send(Body::ActivationState(proto::ActivationState { status: status as i32, active: vec![], reason }))
            }
            Ok(grant) => {
                // only now does the backend start collecting; a backend that cannot load a component reports it and degrades
                let outcome = self.backend.start(&grant.capabilities, &grant.bundle);
                let status = if outcome.missing.is_empty() { proto::ActivationStatus::Active } else { proto::ActivationStatus::Degraded };
                self.grant = Some(grant);
                self.send(Body::ActivationState(proto::ActivationState { status: status as i32, active: outcome.active, reason: outcome.missing.join(", ") }))
            }
        }
    }

    fn command(&mut self, c: proto::EnforcementCommand) -> std::io::Result<()> {
        let fleet_env = c.fleet_command.as_ref().map(authority::Envelope::from);
        let kind = proto::CommandKind::try_from(c.kind).map(|k| k.as_str_name()).unwrap_or("COMMAND_KIND_UNSPECIFIED");
        use proto::enforcement_command::Params;
        let pid = match &c.params { Some(Params::Process(p)) => Some(p.pid as u32), _ => None };
        let app = match &c.params { Some(Params::App(a)) => Some((a.match_type.as_str(), a.value.as_str(), a.action.as_str())), _ => None };
        let usb = match &c.params { Some(Params::Usb(u)) => Some((u.device_class.as_str(), u.mode.as_str())), _ => None };
        // the signed command may allow replacing newer files; the engine cannot (its own word never counts)
        let overwrite_newer = fleet_env.as_ref().and_then(|e| serde_json::from_slice::<serde_json::Value>(&e.payload).ok()).is_some_and(|p| p.pointer("/params/overwrite_newer") == Some(&serde_json::Value::Bool(true)));
        let verdict = {
            let mut st = SensorAuthorityState { device_id: self.device_id, device_tags: self.device_tags, fleet: self.fleet, grant: self.grant.as_ref(), seen_commands: &mut self.seen };
            authority::authorize_command(&Command { kind, fleet_command: fleet_env.as_ref(), bundle_sha256: &c.bundle_sha256, rule_id: &c.rule_id, pid, app, usb }, &mut st, now_ms())
        };
        let (status, detail) = match verdict {
            Verdict::Applied => match self.backend.enforce(&c, &crate::backend::EnforceCtx { now_ms: now_ms(), overwrite_newer, command_id: &c.command_id }) {
                Ok(o) => {
                    for e in o.events {
                        self.send(Body::Event(e))?;
                    }
                    (proto::ResultStatus::Applied, o.detail)
                }
                Err(crate::backend::EnforceError::Unsupported(d)) => (proto::ResultStatus::Unsupported, d),
                Err(crate::backend::EnforceError::Failed(d)) => (proto::ResultStatus::Failed, d),
            },
            Verdict::RejectedUnauthorised(d) => (proto::ResultStatus::RejectedUnauthorised, d),
            Verdict::RejectedInactive(d) => (proto::ResultStatus::RejectedInactive, d),
        };
        self.send(Body::CommandResult(proto::CommandResult { command_id: c.command_id, status: status as i32, detail }))
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
fn rand_bytes() -> [u8; 32] {
    // OS CSPRNG: getrandom / BCryptGenRandom via the `getrandom` crate in the real build
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("os rng");
    b
}

