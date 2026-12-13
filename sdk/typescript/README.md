# @cortextrace/sdk

Report events from your own AI agent to Cortextrace, and ask the Cortextrace policy gate before the agent acts. The package has no runtime dependencies. It runs on Node 18 or later, Deno and Bun.

```ts
import { Cortextrace, ActionDenied } from '@cortextrace/sdk';

const ct = new Cortextrace({ agent: 'my-agent' });
ct.event('session_started', { purpose: 'nightly cleanup' });

try {
  await ct.guard({ kind: 'command', target: 'rm -rf ./build' }); // resolves only on allow
  // run the command
} catch (e) {
  if (e instanceof ActionDenied) console.log('blocked:', e.reason);
}
await ct.close(); // flush. In serverless handlers, call `await ct.flush()` before you return
```

## How `guard()` decides

| Engine answer | `guard()` |
|---|---|
| `allow` | resolves `{ allowed: true, result, failed_open: false }` |
| `deny` | throws `ActionDenied` (`e.result` holds the gate decision) |
| `ask` (a v1 `require_approval` policy) | throws `ActionDenied`. An SDK has no prompt of its own |
| a held action | waits for the human's answer (up to `guardTimeoutMs`, default 135 s), then resolves or throws |
| Cortextrace unreachable, risky kind | throws `ActionDenied` with `result: null` (fail closed) |
| Cortextrace unreachable, `file_read` | resolves with `failed_open: true`. The SDK records it as a `warning` event |
| `fail_mode: 'open'` (explicit) | resolves with `failed_open: true` and records it |

If you cancel with `{ signal }`, `guard()` throws `ActionDenied`, and the gate records the action as abandoned. If your code goes ahead despite a denial, call `ct.recordOverride(err, reason)`. The override is then recorded as a `policy_violation`.

## Secrets and untrusted content

```ts
import { SecretDenied, ScanFailed } from '@cortextrace/sdk';

const s = await ct.secret('db/password', 'run migrations'); // short-lived lease from the local broker; throws SecretDenied (fail closed)
connect({ password: s.value });                              // String(s), JSON.stringify(s) and console.log(s) never show the value

const v = await ct.scanUntrusted(pageText, 'https://example.com/page');
if (v.verdict === 'block') { /* clean | suspicious | block: do not pass this text to the model as instructions */ }
```

`secret(ref, purpose)` returns a short-lived lease from the engine's secrets broker for a reference id created on the Secrets screen (for example `db-password`); the gate decides it as a `secret_request`, and the lease ends at its TTL or when the client closes. Any refusal throws `SecretDenied`. `scanUntrusted()` throws `ScanFailed` when there is no verdict; treat that content as untrusted.

## Connection and token discovery

- URL: `url` option, otherwise `CORTEXTRACE_URL`, otherwise `http://127.0.0.1:<api.port>` read from the data directory's `config.json`.
- Token: read from the token file only. The file is `tokenFile`, otherwise `CORTEXTRACE_TOKEN_FILE`, otherwise `<data dir>/tokens.json`. The data directory is `CORTEXTRACE_HOME` or the per-user Cortextrace directory. The SDK re-reads the file once after a 401, because tokens rotate on every launch. A token value in the environment is used only with `tokenFromEnv: true` (`CORTEXTRACE_TOKEN`), because environment variables leak into child processes.
- Agent: `agent` option, otherwise `CORTEXTRACE_AGENT`.

## Events

`ct.event(type, payload, extra)` accepts the 27 v1 agent event types. v2 types such as `gate_decision` are assigned by the engine and refused. The SDK never sends identity, decision, classification or attack fields. Events are sent in batches of 500. While Cortextrace is unreachable, up to `maxBuffer` (10,000) events are kept in memory, and the oldest are dropped first. Set `eventVersion: 1` to talk to a v0.1 engine.

## Framework helpers

| Helper | Use |
|---|---|
| `ct.tool(name, fn, toAction)` | wraps any function: guard, then `tool_call` and `tool_result` events |
| `anthropicToolResults(ct, content, handlers)` | Anthropic Messages tool use: returns the `tool_result` blocks; denied calls are `is_error: true` |
| `openaiToolMessages(ct, tool_calls, handlers)` | OpenAI tool calls: returns the `role: "tool"` messages |
| `guardLangChainTool(ct, tool, toAction)` | a LangChain-style tool (`{ name, invoke }`) with a guarded `invoke` |
| `genAiSpan()`, `ct.exportSpans()`, `traceparent()` | OpenTelemetry GenAI spans to the engine's OTLP route |

Frameworks that already emit OpenTelemetry need no SDK: point their OTLP/HTTP JSON exporter at `http://127.0.0.1:4318`.

Runnable examples are in `examples/`. They are run against a real engine in CI (`tests/ws-i-sdk.test.ts`).

## Browsers

The local engine refuses every request that carries an `Origin` header, so that web pages cannot reach it (CSRF and DNS-rebinding protection). For that reason the SDK cannot be used from a web page against the local engine.

## Not in this version

These parts of the item depend on other workstreams:

- `secret()` uses the engine's minimal local broker (env-backed refs); vault-backed leases arrive with item 5.
- Signed event batches with a workload key need item 13.

Licence: Apache-2.0.
