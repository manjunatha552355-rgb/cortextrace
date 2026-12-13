"""Cortextrace client (spec item 35). Standard library only; Python 3.10+.

Mirrors the frozen gate contract in src/contracts/gate.ts (decisions C-5, C-6): guard() returns only on ``allow``;
deny, a v1-style ``ask`` and an unreachable engine raise ActionDenied (fail closed); read-only kinds fail open.
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

ACTION_KINDS = (
    "command", "file_write", "file_read", "file_delete", "network", "mcp_call", "package_install",
    "secret_request", "git_push", "browser_action",
)
READ_ONLY_KINDS = frozenset({"file_read"})
AGENT_EVENT_TYPES = (
    "agent_started", "agent_stopped", "session_started", "session_completed",
    "prompt_observed", "response_metadata", "tool_call", "tool_result",
    "command_execution", "process_started", "process_exited",
    "file_created", "file_modified", "file_deleted", "file_read", "directory_access",
    "network_connection_metadata", "mcp_call", "mcp_server_activity",
    "approval_requested", "approval_granted", "approval_denied",
    "authentication_event", "error", "warning", "security_detection", "policy_violation",
)
# Optional envelope fields a client may set; identity, decision, classification and attack are engine-assigned.
_EXTRA_KEYS = ("agent_version", "session_id", "workspace", "timestamp", "duration_ms", "severity", "process_id",
               "correlation_id", "trace_id", "span_id", "parent_span_id")
_AGENT_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_BATCH = 500


class ActionDenied(Exception):
    """Raised on deny, on a v1-style ask (an SDK has no prompt of its own) and when unreachable for a risky kind."""

    def __init__(self, result: Optional[dict], reason: str):
        super().__init__(reason)
        self.result = result
        self.reason = reason


class SecretDenied(Exception):
    """secret() failed closed: not allowed, unavailable, invalid request or engine unreachable. Never carries a value."""


class ScanFailed(Exception):
    """scan_untrusted() could not get a verdict (engine unreachable or refused). Treat the content as untrusted."""


@dataclass(frozen=True)
class Secret:
    """A short-lived secret. ``value`` is only reachable explicitly; repr/str never show it, so it cannot leak into logs."""
    ref: str
    lease_id: str
    ttl_s: int
    expires_at: int
    _value: str = field(repr=False)

    @property
    def value(self) -> str:
        return self._value

    def __str__(self) -> str:
        return f"Secret(ref={self.ref!r}, value=<hidden>)"


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    result: Optional[dict]
    failed_open: bool


def guard_outcome(result: Optional[dict], fail_mode: str = "closed", risky: bool = True) -> tuple[bool, bool]:
    """(allowed, failed_open). Same mapping as guardOutcome() in src/contracts/gate.ts."""
    if result is None:
        return (True, True) if fail_mode == "open" or not risky else (False, False)
    return result.get("decision") == "allow", False


def default_data_dir() -> Path:
    if os.environ.get("CORTEXTRACE_HOME"):
        return Path(os.environ["CORTEXTRACE_HOME"])
    home = Path.home()
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming") / "Cortextrace"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Cortextrace"
    return Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "Cortextrace"


def parse_token_file(text: str) -> Optional[str]:
    """tokens.json ({"ingest": "..."}) or ingest.header ("Authorization: Bearer ...")."""
    t = text.strip()
    try:
        j = json.loads(t)
        if isinstance(j, dict) and isinstance(j.get("ingest"), str) and j["ingest"]:
            return j["ingest"]
    except ValueError:
        pass
    m = re.search(r"^Authorization:\s*Bearer\s+(\S+)", t, re.I | re.M)
    return m.group(1) if m else None


class _Response:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self.body = body

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None


class Cortextrace:
    """Thread-safe client. Use as a context manager (flushes on exit) or call close()."""

    def __init__(self, agent: Optional[str] = None, *, url: Optional[str] = None, token_file: Optional[str] = None,
                 data_dir: Optional[str] = None, token_from_env: bool = False, fail_mode: str = "closed",
                 session_id: Optional[str] = None, agent_version: Optional[str] = None,
                 guard_timeout_s: float = 135.0, request_timeout_s: float = 5.0, max_buffer: int = 10_000,
                 flush_interval_s: float = 1.0, event_version: int = 2, identity_file: Optional[str] = None,
                 on_error: Optional[Callable[[str], None]] = None):
        self.agent = agent or os.environ.get("CORTEXTRACE_AGENT") or "custom-agent"
        if not _AGENT_RE.match(self.agent):
            raise ValueError("agent must match [a-zA-Z0-9._-]{1,64}")
        if fail_mode not in ("closed", "open"):
            raise ValueError("fail_mode must be 'closed' or 'open'")
        self.fail_mode = fail_mode
        self.session_id = session_id
        self.agent_version = agent_version
        self._url, self._token_file, self._data_dir = url, token_file, data_dir
        self._token_from_env = token_from_env
        self._guard_timeout, self._timeout = guard_timeout_s, request_timeout_s
        self._max_buffer, self._flush_interval, self._event_version = max_buffer, flush_interval_s, event_version
        self._on_error = on_error
        self._identity_file = identity_file
        self._ident_key: Any = None
        self._conn: Optional[tuple[str, str]] = None
        self._buffer: list[dict] = []
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._timer: Optional[threading.Timer] = None
        self.dropped = 0
        self._sess: Optional[tuple[str, str]] = None

    # ---------- connection ----------
    def _connection(self, reload: bool = False) -> tuple[str, str]:
        if self._conn and not reload:
            return self._conn
        url = self._url or os.environ.get("CORTEXTRACE_URL")
        token = os.environ.get("CORTEXTRACE_TOKEN") if self._token_from_env else None
        data_dir = Path(self._data_dir) if self._data_dir else default_data_dir()
        if not url:
            port = 47631
            try:
                port = int(json.loads((data_dir / "config.json").read_text("utf-8")).get("api", {}).get("port") or port)
            except (OSError, ValueError, AttributeError):
                pass
            url = f"http://127.0.0.1:{port}"
        if not token:
            f = self._token_file or os.environ.get("CORTEXTRACE_TOKEN_FILE") or str(data_dir / "tokens.json")
            try:
                token = parse_token_file(Path(f).read_text("utf-8"))
            except OSError:
                token = None
            if not token:
                raise ConnectionError("no Cortextrace token file found (is Cortextrace running?)")
        self._conn = (url.rstrip("/"), token)
        return self._conn

    def _post(self, path: str, body: Any, timeout: float) -> _Response:
        """POST JSON; re-reads the token once on 401 (tokens rotate on every engine launch)."""
        data = json.dumps(body).encode("utf-8")
        for attempt in range(2):
            url, token = self._connection(reload=attempt > 0)
            req = urllib.request.Request(f"{url}{path}", data=data, method="POST",
                                         headers={"content-type": "application/json", "authorization": f"Bearer {token}"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return _Response(r.status, r.read())
            except urllib.error.HTTPError as e:
                with e:
                    res = _Response(e.code, e.read())
                if e.code != 401 or attempt:
                    return res
        return res  # pragma: no cover

    # ---------- events ----------
    def event(self, type: str, payload: Optional[Mapping[str, Any]] = None, **extra: Any) -> None:
        """Buffers one event (v1 agent types only). Delivery problems never raise; see flush()."""
        if type not in AGENT_EVENT_TYPES:
            raise ValueError(f"{type} is not an agent event type (v2 types are engine-assigned)")
        e: dict[str, Any] = {"event_type": type, "agent_type": self.agent, "timestamp": int(time.time() * 1000), "payload": dict(payload or {})}
        if self._event_version != 1:
            e["event_version"] = 2
        if self.agent_version:
            e["agent_version"] = self.agent_version
        if self.session_id:
            e["session_id"] = self.session_id
        for k in _EXTRA_KEYS:
            if extra.get(k) is not None:
                e[k] = extra[k]
        with self._lock:
            self._buffer.append(e)
            over = len(self._buffer) - self._max_buffer
            if over > 0:
                del self._buffer[:over]
                self.dropped += over
            if self._flush_interval > 0 and self._timer is None:
                self._timer = threading.Timer(self._flush_interval, self._timed_flush)
                self._timer.daemon = True
                self._timer.start()

    def _timed_flush(self) -> None:
        with self._lock:
            self._timer = None
        self.flush()

    @property
    def buffered(self) -> int:
        with self._lock:
            return len(self._buffer)

    def flush(self) -> None:
        """Sends buffered events; they stay buffered while Cortextrace is unreachable. Call at the end of a serverless handler."""
        with self._flush_lock:
            while True:
                with self._lock:
                    batch = self._buffer[:_BATCH]
                    del self._buffer[:_BATCH]
                if not batch:
                    return
                try:
                    res = self._send_batch(batch)
                except (OSError, ConnectionError) as e:
                    self._requeue(batch)
                    self._error(f"events not delivered ({type(e).__name__}); {self.buffered} buffered")
                    return
                if res.status >= 300:
                    self._error(f"engine refused {len(batch)} events: HTTP {res.status}")

    def _identity(self) -> Any:
        """Loads the workload key from identity_file, registering the agent on first use (items 13.4 and 35).
        Ed25519 is not in the standard library, so this needs the optional ``cryptography`` package."""
        if self._ident_key is not None:
            return self._ident_key
        try:
            from cryptography.hazmat.primitives.serialization import load_der_private_key
        except ImportError as e:
            raise ConnectionError("identity_file needs the optional 'cryptography' package (pip install cryptography)") from e
        import base64
        path = Path(self._identity_file or "")
        try:
            saved = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            res = self._post("/api/v2/sdk/register", {"agent_type": self.agent}, self._timeout)
            if res.status >= 300:
                raise ConnectionError(f"workload registration refused: HTTP {res.status}")
            k = res.json()
            saved = {"agent_type": self.agent, "public_key": k["public_key"], "private_key": k["private_key"]}
            # "x": a second process that registered first wins; this one fails closed instead of overwriting the key
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(saved, f)
        if saved.get("agent_type") != self.agent or not saved.get("private_key"):
            raise ConnectionError(f"identity file does not belong to {self.agent}")
        self._ident_key = load_der_private_key(base64.b64decode(saved["private_key"]), password=None)
        return self._ident_key

    def _send_batch(self, batch: list[dict]) -> "_Response":
        """Posts one batch: plain, or signed over the exact text of the events when this agent has a workload identity."""
        if not self._identity_file:
            return self._post("/api/v2/events", batch, self._timeout)
        import base64
        key = self._identity()
        events_json = json.dumps(batch)
        sig = base64.b64encode(key.sign(f"{self.agent}\n{events_json}".encode("utf-8"))).decode("ascii")
        return self._post("/api/v2/sdk/events", {"agent_type": self.agent, "events_json": events_json, "signature": sig}, self._timeout)

    def _requeue(self, batch: list[dict]) -> None:
        """Puts an unsent batch back in front; the cap still drops the oldest first."""
        with self._lock:
            self._buffer[:0] = batch
            over = len(self._buffer) - self._max_buffer
            if over > 0:
                del self._buffer[:over]
                self.dropped += over

    def _error(self, msg: str) -> None:
        if self._on_error:
            self._on_error(msg)

    # ---------- gate ----------
    def guard(self, action: Mapping[str, Any], *, fail_mode: Optional[str] = None) -> GuardResult:
        """Returns only on allow; raises ActionDenied otherwise (see module docstring)."""
        kind = action.get("kind")
        if kind not in ACTION_KINDS:
            raise ValueError(f"unknown action kind {kind!r}")
        mode = fail_mode or self.fail_mode
        risky = kind not in READ_ONLY_KINDS
        req = {
            "kind": kind, "target": str(action.get("target", "")), "arguments": dict(action.get("arguments") or {}),
            "agent_type": action.get("agent_type") or self.agent, "session_id": action.get("session_id") or self.session_id,
            "workspace": action.get("workspace"), "tool_name": action.get("tool_name"),
        }
        result: Optional[dict] = None
        why = "unreachable"
        try:
            res = self._post("/api/v2/gate/decide", req, self._guard_timeout)
            body = res.json()
            if res.status == 200 and isinstance(body, dict) and body.get("decision") in ("allow", "ask", "deny"):
                result = body
            elif res.status == 422:
                msg = body.get("error", {}).get("message") if isinstance(body, dict) else None
                raise ActionDenied(None, f"invalid action: {msg or 'refused by the engine'}")
            else:
                why = f"HTTP {res.status}"
        except ActionDenied:
            raise
        except TimeoutError:
            why = "timed out"
        except (OSError, ConnectionError):
            why = "unreachable"
        allowed, failed_open = guard_outcome(result, mode, risky)
        if allowed:
            if failed_open:
                self.event("warning", {"sdk": "guard_failed_open", "kind": kind, "fail_mode": mode, "cause": why})
            return GuardResult(True, result, failed_open)
        if result is None:
            raise ActionDenied(None, f"Cortextrace {why}: risky actions fail closed")
        if result["decision"] == "ask":
            raise ActionDenied(result, f"approval required ({result.get('reason') or 'policy asks'}); an SDK cannot prompt, so this is a deny")
        raise ActionDenied(result, result.get("reason") or f"denied by {result.get('decided_by')}")

    # ---------- broker and untrusted content ----------
    def _broker_session(self, fresh: bool = False) -> str:
        """Egress session rooted at this process: the WS-A broker only answers a caller whose pid is in a session's process tree."""
        with self._lock:
            if self._sess and not fresh:
                return self._sess[1]
        res = self._post("/api/v2/egress/sessions", {"agent_type": self.agent, "root_pid": os.getpid()}, self._timeout)
        body = res.json()
        if res.status != 200 or not isinstance(body, dict) or not isinstance(body.get("token"), str):
            raise SecretDenied(f"no broker session: HTTP {res.status}")
        with self._lock:
            self._sess = (str(body["session_id"]), body["token"])
        return body["token"]

    def secret(self, ref: str, purpose: str) -> Secret:
        """Short-lived lease from the engine's secrets broker (item 5): ``ref`` is a broker reference id. Gated as a secret_request.
        Raises SecretDenied on any failure (fail closed); the value is never logged or audited."""
        try:
            for attempt in range(2):
                res = self._post("/api/v2/broker/request", {"session_token": self._broker_session(attempt > 0), "caller_pid": os.getpid(),
                                                            "ref_id": ref, "purpose": purpose, "delivery": "sdk"}, self._guard_timeout)
                if res.status != 401 or attempt:
                    break
        except (OSError, ConnectionError) as e:
            raise SecretDenied(f"secret {ref!r} unavailable: Cortextrace unreachable ({type(e).__name__})") from None
        body = res.json()
        if res.status != 200 or not isinstance(body, dict) or not isinstance(body.get("value"), str):
            msg = body.get("error", {}).get("message") if res.status != 200 and isinstance(body, dict) and isinstance(body.get("error"), dict) else None
            raise SecretDenied(f"secret {ref!r} refused: {msg or f'HTTP {res.status}'}")
        return Secret(ref=ref, lease_id=str(body["token_id"]), ttl_s=int(body["ttl_s"]), expires_at=int(body["expires_at"]), _value=body["value"])

    def scan_untrusted(self, text: str, source: str) -> dict:
        """Scans ``text`` as untrusted content with the engine's prompt-injection scanner (item 14).
        Returns {verdict: clean|suspicious|block, findings, score, tainted, ...}; block = tainting score or hidden characters."""
        try:
            res = self._post("/api/v2/injection/scan", {"text": text, "source_type": "other", "source_ref": source[:1024], "agent_type": self.agent,
                                                        **({"session_id": self.session_id} if self.session_id else {})}, self._timeout)
        except (OSError, ConnectionError) as e:
            raise ScanFailed(f"scan unavailable: Cortextrace unreachable ({type(e).__name__})") from None
        body = res.json()
        if res.status != 200 or not isinstance(body, dict) or not isinstance(body.get("score"), (int, float)) or not isinstance(body.get("detectors"), list):
            raise ScanFailed(f"scan refused: HTTP {res.status}")
        found = [str(d) for d in body["detectors"]]
        block = bool(body.get("tainted")) or any(d.startswith(("invisible:", "hidden_html:")) for d in found)
        verdict = "block" if block else "suspicious" if found or body["score"] > 0 else "clean"
        findings = [{"rule_id": d, "name": d, "severity": "HIGH" if block else "MEDIUM", "confidence": min(1.0, body["score"] / 100)} for d in found]
        return {"verdict": verdict, "trust": "untrusted", "source": source, "findings": findings, "score": body["score"], "tainted": bool(body.get("tainted")),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "length": len(text)}

    async def asecret(self, ref: str, purpose: str) -> Secret:
        return await asyncio.to_thread(self.secret, ref, purpose)

    async def ascan_untrusted(self, text: str, source: str) -> dict:
        return await asyncio.to_thread(self.scan_untrusted, text, source)

    async def aguard(self, action: Mapping[str, Any], *, fail_mode: Optional[str] = None) -> GuardResult:
        return await asyncio.to_thread(self.guard, action, fail_mode=fail_mode)

    async def aflush(self) -> None:
        await asyncio.to_thread(self.flush)

    def record_override(self, denied: ActionDenied, reason: str) -> None:
        """Calling code that proceeds despite a denial must say so; recorded as a policy_violation event."""
        if not reason.strip():
            raise ValueError("an override needs a reason")
        self.event("policy_violation", {"sdk": "guard_overridden", "decision_id": (denied.result or {}).get("decision_id"),
                                        "reason": reason[:1000]}, severity="HIGH")

    def tool(self, to_action: Callable[..., Mapping[str, Any]], name: Optional[str] = None):
        """Decorator: every call is guarded first and recorded. Works on sync and async functions."""
        def deco(fn):
            tool_name = name or fn.__name__

            def before(args, kwargs):
                action = {"tool_name": tool_name, **to_action(*args, **kwargs)}
                self.event("tool_call", {"tool_name": tool_name, "gate_action": action["kind"]})
                return action

            def after(started: float, ok: bool):
                self.event("tool_result", {"tool_name": tool_name, "success": ok}, duration_ms=int((time.monotonic() - started) * 1000))

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def awrapper(*args, **kwargs):
                    action = before(args, kwargs)
                    started = time.monotonic()
                    await self.aguard(action)
                    try:
                        r = await fn(*args, **kwargs)
                    except BaseException:
                        after(started, False)
                        raise
                    after(started, True)
                    return r
                return awrapper

            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                action = before(args, kwargs)
                started = time.monotonic()
                self.guard(action)
                try:
                    r = fn(*args, **kwargs)
                except BaseException:
                    after(started, False)
                    raise
                after(started, True)
                return r
            return wrapper
        return deco

    # ---------- OpenTelemetry ----------
    def export_spans(self, spans: list[dict]) -> bool:
        """Sends OTLP/HTTP JSON spans (see gen_ai_span) to the engine's authenticated OTLP route."""
        body = {"resourceSpans": [{"resource": {"attributes": [_kv("service.name", self.agent)]},
                                   "scopeSpans": [{"scope": {"name": "cortextrace-python"}, "spans": spans}]}]}
        try:
            return self._post("/otlp/v1/traces", body, self._timeout).status < 300
        except (OSError, ConnectionError):
            return False

    def close(self) -> None:
        with self._lock:
            if self._timer:
                self._timer.cancel()
                self._timer = None
        self.flush()
        with self._lock:
            sess, self._sess = self._sess, None
        if sess:  # ends the broker session: leases issued to this client are revoked (item 5, revocation at session end)
            try:
                self._post(f"/api/v2/egress/sessions/{sess[0]}/close", {"token": sess[1]}, self._timeout)
            except (OSError, ConnectionError):
                pass

    def __enter__(self) -> "Cortextrace":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _kv(key: str, v: Any) -> dict:
    if isinstance(v, bool):
        return {"key": key, "value": {"boolValue": v}}
    if isinstance(v, int):
        return {"key": key, "value": {"intValue": str(v)}}
    if isinstance(v, float):
        return {"key": key, "value": {"doubleValue": v}}
    return {"key": key, "value": {"stringValue": str(v)}}


def gen_ai_span(operation: str, *, start_ms: int, end_ms: int, system: Optional[str] = None, model: Optional[str] = None,
                tool: Optional[str] = None, conversation_id: Optional[str] = None, input_tokens: Optional[int] = None,
                output_tokens: Optional[int] = None, error: bool = False, trace_id: Optional[str] = None,
                parent_span_id: Optional[str] = None) -> dict:
    """One OTLP span with OpenTelemetry GenAI semantic-convention attributes."""
    attrs = [_kv("gen_ai.operation.name", operation)]
    for k, v in (("gen_ai.system", system), ("gen_ai.request.model", model), ("gen_ai.tool.name", tool),
                 ("gen_ai.conversation.id", conversation_id), ("gen_ai.usage.input_tokens", input_tokens),
                 ("gen_ai.usage.output_tokens", output_tokens)):
        if v is not None:
            attrs.append(_kv(k, v))
    span = {"traceId": trace_id or secrets.token_hex(16), "spanId": secrets.token_hex(8),
            "name": f"{operation} {tool or model or ''}".strip(), "kind": 1,
            "startTimeUnixNano": str(start_ms * 1_000_000), "endTimeUnixNano": str(end_ms * 1_000_000),
            "attributes": attrs, "status": {"code": 2 if error else 0}}
    if parent_span_id:
        span["parentSpanId"] = parent_span_id
    return span


def traceparent(trace_id: str, span_id: str) -> str:
    return f"00-{trace_id}-{span_id}-01"
