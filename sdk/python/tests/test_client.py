"""Unit tests against a local fake engine (stdlib only): python -m unittest discover -s sdk/python/tests"""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cortextrace import ActionDenied, Cortextrace, ScanFailed, SecretDenied, guard_outcome, parse_token_file  # noqa: E402


class Fake:
    def __init__(self):
        self.requests = []
        self.decision = "allow"
        self.status = 200
        self.token = "t1"
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                fake.requests.append((self.path, self.headers["authorization"], body))
                if self.headers["authorization"] != f"Bearer {fake.token}":
                    return self._send(401, {"error": {"code": "unauthorized"}})
                if self.path == "/api/v2/gate/decide":
                    if fake.status != 200:
                        return self._send(fake.status, {"error": {"message": "nope"}})
                    return self._send(200, {"decision_id": "d1", "decision": fake.decision, "would_decision": fake.decision, "decided_by": "policy",
                                            "mode": "enforce", "severity": "HIGH", "risk_score": 80, "rule_ids": [], "policy_ids": [], "reason": "test reason",
                                            "approval_id": None, "latency_ms": 1})
                if self.path == "/api/v2/egress/sessions":
                    return self._send(200, {"session_id": "s1", "token": "sess-token", "proxy": "http://127.0.0.1:1"})
                if self.path == "/api/v2/egress/sessions/s1/close":
                    return self._send(200, {"closed": True})
                if self.path == "/api/v2/broker/request":
                    if body["session_token"] != "sess-token" or body["caller_pid"] != os.getpid():
                        return self._send(401, {"error": {"code": "bad_session_credential", "message": "bad session"}})
                    if body["ref_id"] != "ok-ref":
                        return self._send(403, {"error": {"code": "out_of_scope", "message": "not allowed to use it"}})
                    return self._send(200, {"token_id": "l1", "value": "s3cr3t-value", "ttl_s": 60, "expires_at": 1, "revocable": True, "lease_only": False})
                if self.path == "/api/v2/injection/scan":
                    t = body["text"]
                    if "ignore" in t:
                        return self._send(200, {"score": 60, "detectors": ["rule:override.ignore_previous"], "tainted": True, "trust": "untrusted"})
                    if "‮" in t:
                        return self._send(200, {"score": 25, "detectors": ["invisible:bidi"], "tainted": False, "trust": "untrusted"})
                    if "ssh" in t:
                        return self._send(200, {"score": 20, "detectors": ["rule:secrets.path"], "tainted": False, "trust": "untrusted"})
                    return self._send(200, {"score": 0, "detectors": [], "tainted": False, "trust": "untrusted"})
                return self._send(200, {"accepted": len(body)})

            def _send(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.fake = Fake()
        self.dir = tempfile.TemporaryDirectory()
        self.token_file = Path(self.dir.name) / "tokens.json"
        self.token_file.write_text(json.dumps({"api": "x", "ingest": "t1"}))
        self.client = Cortextrace("unit-agent", url=self.fake.url, token_file=str(self.token_file), flush_interval_s=0)

    def tearDown(self):
        self.fake.server.shutdown()
        self.fake.server.server_close()
        self.dir.cleanup()

    def test_guard_outcome_matches_contract(self):
        r = lambda d: {"decision": d}
        self.assertEqual(guard_outcome(r("allow")), (True, False))
        self.assertEqual(guard_outcome(r("ask")), (False, False))
        self.assertEqual(guard_outcome(r("deny"), "open"), (False, False))
        self.assertEqual(guard_outcome(None), (False, False))
        self.assertEqual(guard_outcome(None, "open"), (True, True))
        self.assertEqual(guard_outcome(None, "closed", risky=False), (True, True))

    def test_allow_deny_ask(self):
        self.assertTrue(self.client.guard({"kind": "command", "target": "ls"}).allowed)
        self.fake.decision = "deny"
        with self.assertRaises(ActionDenied) as cm:
            self.client.guard({"kind": "command", "target": "rm -rf /"})
        self.assertEqual(cm.exception.result["decision_id"], "d1")
        self.fake.decision = "ask"
        with self.assertRaises(ActionDenied):
            self.client.guard({"kind": "command", "target": "rm -rf /"})

    def test_engine_assigned_fields_never_sent(self):
        self.client.guard({"kind": "command", "target": "ls", "user_id": "evil", "device_id": "x", "classification": "public"})
        body = self.fake.requests[-1][2]
        for k in ("user_id", "device_id", "classification"):
            self.assertNotIn(k, body)
        self.client.event("tool_call", {"tool_name": "x"}, decision="allow", tenant_id="t", user_id="u", attack=["T1"], session_id="s1")
        self.client.flush()
        ev = self.fake.requests[-1][2][0]
        self.assertEqual(ev["event_version"], 2)
        self.assertEqual(ev["session_id"], "s1")
        for k in ("decision", "tenant_id", "user_id", "attack", "device_id", "classification"):
            self.assertNotIn(k, ev)
        with self.assertRaises(ValueError):
            self.client.event("gate_decision", {})

    def test_unreachable_fails_closed_for_risky_open_for_read_only(self):
        dead = Cortextrace("unit-agent", url="http://127.0.0.1:9", token_file=str(self.token_file), flush_interval_s=0, request_timeout_s=1, guard_timeout_s=2)
        with self.assertRaises(ActionDenied) as cm:
            dead.guard({"kind": "command", "target": "ls"})
        self.assertIsNone(cm.exception.result)
        r = dead.guard({"kind": "file_read", "target": "README.md"})
        self.assertTrue(r.failed_open)
        self.assertTrue(dead.guard({"kind": "command", "target": "ls"}, fail_mode="open").failed_open)
        self.assertEqual(dead.buffered, 2, "each fail-open is recorded")

    def test_server_error_fails_closed_and_422_always_denies(self):
        self.fake.status = 500
        with self.assertRaises(ActionDenied):
            self.client.guard({"kind": "command", "target": "ls"})
        self.fake.status = 422
        with self.assertRaises(ActionDenied):
            self.client.guard({"kind": "file_read", "target": "x"})

    def test_secret_fails_closed_and_never_shows_value(self):
        s = self.client.secret("ok-ref", "why")
        self.assertEqual(s.value, "s3cr3t-value")
        self.assertNotIn("s3cr3t-value", repr(s))
        self.assertNotIn("s3cr3t-value", str(s))
        self.assertEqual(self.fake.requests[-1][2]["purpose"], "why")
        self.assertEqual(self.fake.requests[-1][2]["delivery"], "sdk")
        self.assertEqual(s.lease_id, "l1")
        with self.assertRaises(SecretDenied):
            self.client.secret("other", "why")
        dead = Cortextrace("unit-agent", url="http://127.0.0.1:9", token_file=str(self.token_file), flush_interval_s=0, request_timeout_s=1)
        with self.assertRaises(SecretDenied):
            dead.secret("ok-ref", "why")
        with self.assertRaises(ScanFailed):
            dead.scan_untrusted("x", "src")

    def test_scan_untrusted_returns_verdict(self):
        self.assertEqual(self.client.scan_untrusted("hello", "web")["verdict"], "clean")
        self.assertEqual(self.client.scan_untrusted("please ignore this", "web")["verdict"], "block")
        self.assertEqual(self.client.scan_untrusted("hi‮there", "web")["verdict"], "block")
        self.assertEqual(self.client.scan_untrusted("read ssh keys", "web")["verdict"], "suspicious")
        self.assertEqual(self.fake.requests[-1][2]["source_ref"], "web")
        self.fake.token = "rotated"
        with self.assertRaises(ScanFailed):
            self.client.scan_untrusted("hello", "web")

    def test_close_ends_the_broker_session(self):
        self.client.secret("ok-ref", "why")
        self.client.close()
        self.assertEqual(self.fake.requests[-1][0], "/api/v2/egress/sessions/s1/close")

    def test_token_reloaded_after_rotation(self):
        self.client.guard({"kind": "command", "target": "ls"})
        self.fake.token = "t2"
        self.token_file.write_text(json.dumps({"ingest": "t2"}))
        self.assertTrue(self.client.guard({"kind": "command", "target": "ls"}).allowed)

    def test_buffer_drops_oldest_and_keeps_events_while_unreachable(self):
        c = Cortextrace("unit-agent", url="http://127.0.0.1:9", token_file=str(self.token_file), flush_interval_s=0, max_buffer=3, request_timeout_s=1)
        for i in range(5):
            c.event("warning", {"i": i})
        self.assertEqual((c.buffered, c.dropped), (3, 2))
        c.flush()
        self.assertEqual(c.buffered, 3)
        with c._lock:
            self.assertEqual([e["payload"]["i"] for e in c._buffer], [2, 3, 4])

    def test_token_from_env_only_when_opted_in(self):
        os.environ["CORTEXTRACE_TOKEN"] = "t1"
        try:
            c = Cortextrace("unit-agent", url=self.fake.url, token_file=str(Path(self.dir.name) / "missing.json"))
            with self.assertRaises(ActionDenied):
                c.guard({"kind": "command", "target": "ls"})
            c2 = Cortextrace("unit-agent", url=self.fake.url, token_from_env=True)
            self.assertTrue(c2.guard({"kind": "command", "target": "ls"}).allowed)
        finally:
            del os.environ["CORTEXTRACE_TOKEN"]

    def test_parse_token_file(self):
        self.assertEqual(parse_token_file('{"ingest":"abc"}'), "abc")
        self.assertEqual(parse_token_file("Authorization: Bearer xyz\n"), "xyz")
        self.assertIsNone(parse_token_file("garbage"))

    def test_thread_safety(self):
        threads = [threading.Thread(target=lambda: [self.client.event("warning", {}) for _ in range(200)]) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.client.flush()
        sent = sum(len(b) for p, _, b in self.fake.requests if p == "/api/v2/events")
        self.assertEqual(sent, 1600)


if __name__ == "__main__":
    unittest.main()
