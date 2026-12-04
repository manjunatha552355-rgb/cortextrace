# SDKs (v2, item 35)

Two zero-dependency clients for the local engine: `cortextrace` (Python 3.10+, `sdk/python`) and `@cortextrace/sdk` (Node 20+, also Deno and Bun, `sdk/typescript`). Both report events, ask the gate with `guard()`, wrap tools, and export OpenTelemetry GenAI spans.

- `guard(action)` returns only on allow. Deny and ask raise `ActionDenied`. If the engine is unreachable a risky action is denied (fail closed, the frozen gate contract); read-only `file_read` fails open and the fail-open is recorded. `fail_mode="open"` must be chosen explicitly, and going ahead after a denial needs `record_override()` (recorded).
- Events buffer up to 10,000 in memory, dropping oldest first while the engine is away. The token is read from a file only and re-read after rotation. The SDK never logs secret values.
- Copy-paste examples per framework: `sdk/python/examples` (Anthropic tool loop, OpenAI tool loop, LangChain tool, OTel/async, quickstart) and `sdk/typescript/examples` (Anthropic, OpenAI, LangChain, OTel, quickstart). Per-SDK details: `sdk/python/README.md`, `sdk/typescript/README.md`.
- Agents that report through the SDK show an **SDK** badge and their version in the Agents screen.
- CI (`tests/ws-i-sdk.test.ts`) runs the examples against a real engine and checks SDK overhead under 2 ms per guarded call.

`secret()` and `scan_untrusted()` / `scanUntrusted()` (decision WSI-22): `secret(ref, purpose)` asks the secrets broker (item 5) for a short-lived lease on a broker reference id; the gate decides it as `secret_request`, the engine checks the caller's pid, leases end at TTL, on Revoke now and when the client closes, and the value is never logged or audited. Any refusal raises `SecretDenied` (fail closed). `scan_untrusted()` runs the engine's prompt-injection scanner (item 14, `POST /api/v2/injection/scan`) and returns `clean`, `suspicious` or `block`; content is hashed, never stored. Create the vault and the reference on the Secrets screen first.

Workload identity (item 13.4, decision WSI-23): pass `identityFile` (TypeScript) or `identity_file` (Python). On first use the SDK registers the agent (`POST /api/v2/sdk/register`), stores the Ed25519 key pair in that file (user-only) and signs every event batch (`POST /api/v2/sdk/events`, signature over the agent type, a newline and the exact events JSON text). Once an agent has an identity the engine refuses its unsigned batches on `/api/v2/events`, built-in agent types cannot register, and a second registration is refused. Python needs the optional `cryptography` package for this (Ed25519 is not in its standard library); without it the SDK reports the problem and keeps events buffered.

Not in this version: dedicated integrations for LlamaIndex, CrewAI, AutoGen, Vercel AI SDK and the MCP SDKs: OTel-native frameworks use the OpenTelemetry GenAI path.
