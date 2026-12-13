//! OS peer check of the connecting engine (before any frame is read). NOT COMPILED OR RUN on the authoring machine.
//!
//! The engine runs as the user, so its identity is established by the OS, not by a secret it holds:
//!  * Linux: SO_PEERCRED gives pid and uid; /proc/<pid>/exe must be the installed engine binary (path root-owned and
//!    not writable by the user) and the uid must be a logged-in (non-system) user;
//!  * macOS: LOCAL_PEERTOKEN audit token -> SecCodeCopyGuestWithAttributes -> the code signature must satisfy the
//!    requirement `anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>"`;
//!  * Windows: GetNamedPipeClientProcessId -> QueryFullProcessImageName -> WinVerifyTrust with the publisher
//!    certificate pinned at install, and the process token must be an interactive logon session (not SYSTEM).
//! The pipe itself is created with a DACL granting only SYSTEM, Administrators and INTERACTIVE, plus
//! FILE_FLAG_FIRST_PIPE_INSTANCE (and reject remote clients) so a squatter cannot serve the name first.

#[derive(Debug)]
pub struct Peer {
    pub pid: u32,
    pub uid_or_sid: String,
    pub exe: String,
}

pub trait PeerCheck {
    /// Err(reason) closes the connection without reading a frame.
    fn verify(&self, p: &Peer) -> Result<(), String>;
}

/// Shared policy applied by every OS implementation after it has resolved the peer.
pub fn accept(p: &Peer, installed_engine_exe: &str, signature_ok: bool, interactive_user: bool) -> Result<(), String> {
    if !signature_ok {
        return Err("peer is not a signed CorteXtrace engine".into());
    }
    if !interactive_user {
        return Err("peer is not running as an interactive user".into());
    }
    if !p.exe.eq_ignore_ascii_case(installed_engine_exe) {
        return Err("peer image is not the installed engine".into());
    }
    Ok(())
}
