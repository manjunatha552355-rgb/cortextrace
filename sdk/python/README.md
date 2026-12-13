# cortextrace (Python SDK)

Report events from your own AI agent to Cortextrace, and ask the Cortextrace policy gate before the agent acts. The package needs Python 3.10 or later and uses the standard library only.

```python
from cortextrace import Cortextrace, ActionDenied

with Cortextrace("my-agent") as ct:          # flushes on exit
    ct.event("session_started", {"purpose": "nightly cleanup"})
    try:
        ct.guard({"kind": "command", "target": "rm -rf ./build"})   # returns only on allow
    except ActionDenied as e:
        print("blocked:", e.reason)

    @ct.tool(lambda path: {"kind": "file_delete", "target": path})
    def delete(path): ...                     # every call is guarded and recorded; async functions work too
```

The client is thread-safe. From asyncio, use `await ct.aguard(...)` and `await ct.aflush()`. In serverless handlers, call `ct.flush()` before you return.

## Decisions

The rules are the same as in the TypeScript SDK and the frozen gate contract:

| Situation | Result |
|---|---|
| `allow` | `guard()` returns a `GuardResult` |
| `deny` | raises `ActionDenied` |
| `ask` (a v1 `require_approval` policy) | raises `ActionDenied` |
| Cortextrace unreachable, risky kind | raises `ActionDenied` with `result=None` (fail closed) |
| Cortextrace unreachable, `file_read` | fails open, and the fail-open is recorded |
| `fail_mode="open"` | fails open, and the fail-open is recorded. You must choose this explicitly |

If your code goes ahead despite a denial, call `ct.record_override(err, reason)`.

## Secrets and untrusted content

```python
from cortextrace import SecretDenied, ScanFailed

try:
    s = ct.secret("db/password", "run migrations")   # short-lived lease from the local broker
    connect(password=s.value)                         # repr(s) and str(s) never show the value
except SecretDenied as e:
    ...                                               # not exposed, unavailable or engine unreachable: fail closed

v = ct.scan_untrusted(web_page_text, "https://example.com/page")
if v["verdict"] == "block":                           # clean | suspicious | block
    ...                                               # do not pass this text to the model as instructions
```

`secret(ref, purpose)` returns a short-lived lease from the engine's secrets broker for a reference id created on the Secrets screen (for example `db-password`); the gate decides it as a `secret_request`, and the lease ends at its TTL or when the client closes. Any refusal raises `SecretDenied`. `scan_untrusted()` raises `ScanFailed` when there is no verdict; treat that content as untrusted. Async: `asecret()` and `ascan_untrusted()`.

## Discovery

- URL: `url=`, otherwise `CORTEXTRACE_URL`, otherwise the port in `<data dir>/config.json`.
- Token: read from a file only. The file is `token_file=`, otherwise `CORTEXTRACE_TOKEN_FILE`, otherwise `<data dir>/tokens.json`. The data directory is `CORTEXTRACE_HOME` or the per-user Cortextrace directory.
- `token_from_env=True` opts in to `CORTEXTRACE_TOKEN`.
- Agent: `CORTEXTRACE_AGENT`.

## Helpers

| Helper | Use |
|---|---|
| `anthropic_tool_results(ct, content, handlers)` | Anthropic Messages tool use |
| `openai_tool_messages(ct, tool_calls, handlers)` | OpenAI tool calls |
| `GuardedLangChainTool(ct, tool, action)` | LangChain-style tools |
| `gen_ai_span()`, `ct.export_spans()`, `traceparent()` | OpenTelemetry GenAI spans |

`handlers` maps a tool name to `(action(input) -> dict, run(input) -> result)`.

Examples are in `examples/`. CI runs them against a real engine, and also runs the unit tests: `python -m unittest discover -s sdk/python/tests`.

Not in this version: `secret()` (item 5), `scan_untrusted()` (item 14) and signed event batches (item 13).

Licence: Apache-2.0.
