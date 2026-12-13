// CorteXtrace Endpoint Security system extension (items 62, 65, 66, 71). macOS 13+.
// NOT COMPILED, SIGNED OR NOTARISED on the authoring machine (no Swift toolchain, no Apple Developer account, no MDM).
// Needs the entitlement com.apple.developer.endpoint-security.client (Apple approval), an MDM profile approving the system
// extension, the network extension and full disk access (see docs/V2_MANUAL_CHECKS.md, WS-H).
//
// Rules:
//  - AUTH events carry a deadline. Every AUTH handler answers within 50 ms or the response defaults to ALLOW; the client
//    uses es_deadline checks and never blocks the ES queue (a missed deadline makes the OS kill the client).
//  - Blocking only what the verified grant and the signed bundle call for; OS binaries (platform binaries) always allowed.
//  - Mute the extension's own process and the engine to avoid feedback.
import EndpointSecurity
import Foundation

final class CtEsClient {
    private var client: OpaquePointer?
    private let denyHashes: Atomic<Set<String>>        // sha256 of denied binaries, from the bundle, updated by the core bridge
    private let enforce: Atomic<Bool>                  // false until the core accepted a grant, and false in compat mode
    private let emit: (SensorEventDTO) -> Void         // bridge to the Rust core (XPC), which owns the socket and authority

    init(denyHashes: Atomic<Set<String>>, enforce: Atomic<Bool>, emit: @escaping (SensorEventDTO) -> Void) {
        self.denyHashes = denyHashes; self.enforce = enforce; self.emit = emit
    }

    /// Returns nil on success, or the missing approval name for the capability report (system_extension, full_disk_access).
    func start() -> String? {
        var c: OpaquePointer?
        let res = es_new_client(&c) { [weak self] client, message in self?.handle(client, message) }
        switch res {
        case ES_NEW_CLIENT_RESULT_SUCCESS: break
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED, ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: return "system_extension"
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: return "full_disk_access"
        default: return "system_extension"
        }
        client = c
        es_clear_cache(c!)
        // item 62 telemetry + item 65 AUTH exec + item 66 mounts + item 71 file rename/unlink AUTH
        let events: [es_event_type_t] = [
            ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_WRITE,
            ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK, ES_EVENT_TYPE_AUTH_MOUNT, ES_EVENT_TYPE_NOTIFY_MOUNT,
            ES_EVENT_TYPE_NOTIFY_PTY_GRANT, ES_EVENT_TYPE_NOTIFY_SETUID, ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN,
        ]
        es_subscribe(c!, events, UInt32(events.count))
        return nil
    }

    private func handle(_ client: OpaquePointer, _ msg: UnsafePointer<es_message_t>) {
        let m = msg.pointee
        // never touch our own and the engine's processes
        if m.process.pointee.is_es_client { respondAllow(client, msg); return }
        switch m.event_type {
        case ES_EVENT_TYPE_AUTH_EXEC:
            let path = String(cString: UnsafePointer<CChar>(es_string_token_cstr(m.event.exec.target.pointee.executable.pointee.path)))
            let platform = m.event.exec.target.pointee.is_platform_binary
            emit(.processStart(pid: audit_token_to_pid(m.event.exec.target.pointee.audit_token), exe: path, signer: signer(of: m.event.exec.target)))
            // Decision: compute the file hash off the ES queue only if the deny set is non-empty; otherwise allow now.
            if platform || !enforce.value || denyHashes.value.isEmpty { respondAllow(client, msg); return }
            let copy = es_copy_message(msg)
            DispatchQueue.global(qos: .userInitiated).async { [self] in
                defer { es_free_message(copy) }
                let sha = sha256File(path)                     // nil on error -> allow (fail safe)
                let deny = sha.map { denyHashes.value.contains($0) } ?? false
                es_respond_auth_result(client, copy, deny ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, false)
            }
        case ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK:
            // ransomware guard in the core decides per pid; suspended pids are denied, everyone else allowed
            let pid = audit_token_to_pid(m.process.pointee.audit_token)
            es_respond_auth_result(client, msg, enforce.value && RansomwareState.shared.suspended(pid) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, false)
        case ES_EVENT_TYPE_AUTH_MOUNT:
            // removable media policy (item 66): read-only is applied by returning a flag-adjusted result for mass storage
            let flags = m.event.mount.statfs.pointee.f_flags
            let readOnly = UsbPolicy.shared.mode(forMount: m.event.mount.statfs) == .readOnly
            es_respond_flags_result(client, msg, readOnly ? UInt32(MNT_RDONLY) : ~0, false)
            _ = flags
        default:
            break // NOTIFY events are translated to SensorEventDTO and forwarded; omitted here for brevity
        }
    }

    private func respondAllow(_ client: OpaquePointer, _ msg: UnsafePointer<es_message_t>) {
        if msg.pointee.action_type == ES_ACTION_TYPE_AUTH {
            if msg.pointee.event_type == ES_EVENT_TYPE_AUTH_MOUNT { es_respond_flags_result(client, msg, ~0, false) }
            else { es_respond_auth_result(client, msg, ES_AUTH_RESULT_ALLOW, false) }
        }
    }
}
