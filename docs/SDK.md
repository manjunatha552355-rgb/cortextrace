# SDKs (v2, item 35)

Two zero-dependency clients for the local engine: `cortextrace` (Python 3.10+, `sdk/python`) and `@cortextrace/sdk` (Node 20+, also Deno and Bun, `sdk/typescript`). Both report events, ask the gate with `guard()`, wrap tools, and export OpenTelemetry GenAI spans.

- `guard(action)` returns only on allow. Deny and ask raise `ActionDenied`. If the engine is unreachable a risky action is denied (fail closed, the frozen gate contract); read-only `file_read` fails open and the fail-open is recorded. `fail_mode="open"` must be chosen explicitly, and going ahead after a denial needs `record_override()` (recorded).
- Events buffer up to 10,000 in memory, dropping oldest first while the engine is away. The token is read from a file only and re-read after rotation. The SDK never logs secret values.
- Copy-paste examples per framework: `sdk/python/examples` (Anthropic tool loop, OpenAI tool loop, LangChain tool, OTel/async, quickstart) and `sdk/typescript/examples` (Anthropic, OpenAI, LangChain, OTel, quickstart). Per-SDK details: `sdk/python/README.md`, `sdk/typescript/README.md`.
- Agents that report through the SDK show an **SDK** badge and their version in the Agents screen.
- CI (`tests/ws-i-sdk.test.ts`) runs the examples against a real engine and checks SDK overhead under 2 ms per guarded call.

`secret()` and `scan_untrusted()` / `scanUntrusted()` (routes `POST /api/v2/sdk/secret` and `/api/v2/sdk/scan-untrusted`, decision WSI-19): `secret()` fails closed and serves only refs listed in config `secrets.refs` (env-backed), never logs or audits the value; the scan runs the content rules and returns `clean`, `suspicious` or `block`.

Not in this version: vault-backed secret leases (item 5), signed event batches and workload identity (item 13), and dedicated integrations for LlamaIndex, CrewAI, AutoGen, Vercel AI SDK and the MCP SDKs: OTel-native frameworks use the OpenTelemetry GenAI path.
