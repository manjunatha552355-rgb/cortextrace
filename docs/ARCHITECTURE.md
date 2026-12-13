# Architecture

Cortextrace is a single TypeScript codebase that runs in two hosts:

- **Desktop**: an Electron main process. It hosts the engine, the local API and the OTLP receiver. A sandboxed React renderer talks to it through an allow-listed IPC bridge.
- **Headless**: `node src/cli.ts`. Same engine and API with no UI, used for servers, CI and tests.

The engine does not depend on Electron. Every subsystem can be tested with plain `node --test`.

## Repository layout

| Path | Component(s) |
|---|---|
| `src/core/schema/` | Shared zod schemas: `event.ts` (event schema v2, severities, risk dimensions), `payloads.ts` (payload contract per event type, detection details, sensor event subtypes), `audit.ts` (audit entries). `src/core/schema.ts` re-exports all three |
| `src/contracts/` | Frozen v2 contracts for the workstreams ([V2_CONTRACTS.md](V2_CONTRACTS.md)): gate API and SDK `guard()`, signed bundles, storage interfaces, fleet API (route table and OpenAPI), connectors, sensor protocol mirror. `index.ts` re-exports everything |
| `proto/cortextrace/` | gRPC and protobuf: `fleet/v1` (endpoint and fleet server channel), `sensor/v1` (sensor and engine channel) |
| `src/core/governance.ts` | Maps applied config changes to audit entries (diff, category, action) |
| `src/core/remote-anchor.ts` | Ships audit anchors to the remote receiver, verifies signed remote anchors |
| `src/core/paths.ts` | Platform data directory |
| `src/core/engine.ts` | Event bus / pipeline, correlation, query engine, export engine, analytics |
| `src/core/config.ts` | Configuration manager (validated, atomic writes, prototype-safe merge) |
| `src/core/redact.ts` | Secret/PII redaction |
| `src/core/observe.ts` | Diagnostic logger (rotating) and self-metrics |
| `src/collectors/os.ts` | OS abstraction: process list, connections, cwd for Windows / Linux / macOS |
| `src/collectors/process.ts` | Process monitor + agent discovery + network metadata monitor |
| `src/collectors/filesystem.ts` | Workspace filesystem monitor |
| `src/collectors/supervisor.ts` | Collector isolation, scheduling and exponential backoff |
| `src/adapters/` | Runtime adapter layer, adapter registry, built-in adapters, OTLP normalizer, MCP inventory |
| `src/detection/rules.ts` | Deterministic threat rules (with embedded test examples) |
| `src/detection/policy.ts` | Policy engine |
| `src/detection/detector.ts` | Layered detection: rules → policies → heuristics → anomaly |
| `src/detection/risk.ts` | Explainable risk engine |
| `src/detection/alerts.ts` | Alerting: dedupe, suppression, incidents, webhook, JSONL log |
| `src/storage/db.ts` | Local storage (SQLite), migrations, retention, integrity |
| `src/gate/` | Pre-execution gate (`gate.ts`), ActionRequest (`action.ts`), gate policies and evaluation (`policy.ts`, `policy-store.ts`), approvals (`approvals.ts`), kill switch (`kill.ts`). See [GATE.md](GATE.md) |
| `src/egress/` | Egress allowlists and learning (`egress.ts`), loopback proxy (`proxy.ts`). See [EGRESS.md](EGRESS.md) |
| `src/storage/adapters.ts`, `src/storage/blobs.ts` | Local implementations of the `EventStore`, `ConfigStore` and `BlobStore` contracts |
| `src/storage/audit.ts` | Hash-chained, append-only audit log, anchors, verifier, export (items 28, 80) |
| `src/api/` | Local HTTP API (`/api/v2`, `/v1` aliases): ingest, read and control routers; OTLP receiver; OpenAPI document |
| `src/main/` | Desktop shell: window, tray, notifications, login item, IPC (`channels.ts` is the single channel list; every channel has a zod schema in `main.ts`) |
| `src/renderer/` | Dashboard UI (React). `src/renderer/ui/` is the shared library `@cortextrace/ui` (tokens, components, strings, prop contracts) for the desktop and the web console |
| `src/synthetic/` | Safe synthetic agent traffic generator |
| `tests/` | Unit, integration, API, collector, rule and performance tests |
| `scripts/` | Build, icons, E2E, license audit |
| `anchor-receiver/` | Separate package: off-device audit anchor receiver (Lambda + API Gateway + KMS + S3 Object Lock), Terraform in `infra/` |
| `docs/V2_SPEC.md` | v2.0 build specification (source of truth); `docs/V2_OPEN_QUESTIONS.md` for open points |
| `build/`, `electron-builder.yml` | Packaging |

## Data flow

```mermaid
sequenceDiagram
  participant Agent as AI agent
  participant Col as Collectors / API / OTLP
  participant Q as Queue (≤50k)
  participant P as Pipeline
  participant D as Detector
  participant DB as SQLite
  participant UI as Renderer

  Agent->>Col: hook payload / OTLP log / process spawn
  Col->>Q: EventInput (+ agent hint)
  Note over Q: full → drop + count (backpressure)
  Q->>P: batch ≤1000 every 200 ms
  P->>P: resolve agent id, session, redact, validate, dedupe
  P->>D: event
  D-->>P: detections, approval policies
  P->>P: minimise (privacy modes)
  P->>DB: one transaction: agents, events, sessions, detections, alerts, session risk
  P-->>UI: coalesced stream (≤1000 events / 500 ms)
```

### Pipeline stages

1. **Collection.** Each collector is independent and scheduled by the `Supervisor`. A collector that throws is marked *degraded* and backed off (interval × 2ⁿ, up to 5 min). Its siblings keep running.
2. **Identity.** `agent_id = <adapter id>@<host id>`: one identity per agent product per machine. Each running root process, hook session or OTLP conversation becomes a **session**.
3. **Redaction.** Payloads are deep-scanned for secret formats and sensitive keys before anything else sees them. The labels of what was found are kept; the values are not.
4. **Validation.** Every event is parsed against the zod schema. Invalid events are dropped and counted.
5. **Deduplication.** The same action can arrive three ways: a hook, an OTLP log, and the shell it spawns in the process snapshot. Hook-reported commands suppress matching process-snapshot commands within 30 s. OTLP tool events for the same session, tool and 3-second window are dropped. Hook-reported file edits suppress inferred file-watch events for 5 s.
6. **Detection.** See [DETECTION.md](DETECTION.md).
7. **Minimisation.** Prompts, tool output and command lines are reduced according to the privacy settings. This happens *after* detection so rules can scan content that is not retained.
8. **Persistence.** One SQLite transaction per batch.
9. **Streaming.** The main process coalesces batches and pushes them to the renderer only when its window is visible.

## Component diagram

```mermaid
flowchart TB
  subgraph Desktop["Electron main process"]
    Tray & Notif[Notifications] & IPC
    subgraph Engine
      Sup[Supervisor] --> ProcC[Process monitor] & NetC[Network monitor] & FsC[Filesystem monitor]
      Reg[Adapter registry] --> Builtin[Built-in adapters] & Custom[Custom adapters]
      Pipe[Pipeline] --> Det[Detector] --> Risk & Alerts
      Pipe --> Store[(SQLite)]
      Cfg[Config] & Log[Logger/Metrics]
    end
    API[Local API :47631<br/>ingest + read] --> Pipe
    Sock[User-only socket / pipe<br/>ingest + read + headless control] --> Pipe
    Audit[(Audit chain)] -.-> Anchors[audit-anchors.jsonl] -.-> RX[Remote anchor receiver]
    OTLP[OTLP receiver :4318] --> Pipe
  end
  Renderer["Renderer (sandboxed)"] <-->|allow-listed IPC| IPC --> Engine
  ProcC --> OS[(OS abstraction:<br/>win32 · linux · darwin)]
```

## OS abstraction (`collectors/os.ts`)

| Capability | Windows | Linux | macOS |
|---|---|---|---|
| Process list (pid, ppid, exe, cmdline, start) | One long-lived PowerShell host running `Get-CimInstance Win32_Process` (~130 ms warm) | `/proc/*/stat`, `cmdline`, `exe` | `ps -axww -o pid,ppid,lstart,args` + `ps -o comm` |
| TCP connections per pid | `Get-NetTCPConnection` | `/proc/net/tcp{,6}` joined with `/proc/<pid>/fd` socket inodes (tracked pids only) | `lsof -nP -iTCP -sTCP:ESTABLISHED` |
| Process working directory | not available without debug privileges (documented limitation) | `/proc/<pid>/cwd` | `lsof -d cwd` |
| File change events | `fs.watch` recursive (ReadDirectoryChangesW) | `fs.watch` recursive (inotify) | `fs.watch` recursive (FSEvents) |

All of these run as the logged-in user with no elevation. Processes owned by other users may show partial metadata.

## Concurrency and limits

| Resource | Limit / behaviour |
|---|---|
| Ingest queue | 50,000 events; drops beyond that (counted as `events.dropped`) |
| Batch | 1,000 events or 200 ms |
| Renderer stream | ≤1,000 events per 500 ms, only while visible |
| Watched workspaces | 16 (configurable, max 128); never `/`, drive roots or the home directory |
| Tracked sessions in detector memory | evicted after 1 h idle once >5,000 |
| Timeline UI | virtualised lists; session timeline renders 2,000 rows, full data via export |
| Event payload strings | truncated at 4 KB after redaction |
| API bodies | hooks 1 MB, events 1 MB, OTLP 8 MB on the wire (gzip/deflate accepted, 32 MB decompressed), control 16 KB; 413 beyond any limit |

## Failure handling

| Failure | Behaviour |
|---|---|
| Collector throws | marked degraded, exponential backoff, other collectors unaffected, visible in System Health |
| Adapter throws | error counted per adapter; hook request returns 422; other adapters unaffected |
| Batch processing throws | batch dropped and counted, pipeline continues with the next batch |
| Database fails integrity check or cannot open | file moved to `cortextrace.db.corrupt-<ts>`, fresh DB created, banner shown in the UI |
| API/OTLP port in use | engine keeps running; UI banner explains which endpoint is unavailable |
| Invalid config.json | defaults used, file left untouched, error shown in Settings |
| Cortextrace not running while an agent calls a hook | curl times out after 3 s; the agent continues (fail-open) |
| Remote anchor receiver unreachable | anchors stay queued in SQLite (`kv.remote_anchor.last_sent_seq`), retried every minute; Settings › Security shows the last delivery state |
| Receiver rejects an anchor (lower seq) | CRITICAL alert: the local audit log went backwards |
| Audit write fails | the change it records is not applied |

## Local interfaces (item 34)

| Router | Where | Token | Purpose |
|---|---|---|---|
| meta | TCP, socket | none | `/health`, `/openapi.json` |
| ingest | TCP, socket | `ingest` (or `api`) | hooks, `POST /events`, OTLP. Can only submit telemetry |
| read | TCP, socket | `api` | GET views for headless and CLI users. Off with `api.read_enabled=false` |
| control | socket only, headless engine only | per-run `control.token` | `cortextrace alerts ack`. Never served over TCP |
| IPC | desktop only | n/a (sender URL check) | everything the UI changes; every channel has a zod schema |

Tokens are 256-bit and rotated on every launch. Hooks read `ingest.header` at call time (`curl -H @file`, curl 7.55 or newer is checked at install), so agent configs never hold a token. On startup the engine rewrites hooks it owns that still point at a literal token, an old port or the `/v1` path, after taking a backup, and audits each rewrite. A second engine on the same data directory refuses to start.

## Governance and audit (items 28, 80)

Every security-relevant action goes through the engine, which appends an audit entry before the change takes effect: config changes (with a before/after diff, and a reason plus the admin role for weakening changes), agent trust, alert triage, integration install and remove, hook refreshes, retention runs and exports. `AuditLog.verify()` runs daily and on demand (`cortextrace audit verify`, Audit page) and raises a CRITICAL alert on failure. Anchors go to the `audit_anchors` table and `audit-anchors.jsonl`, and optionally to the remote anchor receiver. The receiver is identified to by a random device id (`device.json`) and trusted through a key fingerprint pinned at provisioning, plus rotation records signed by the previous key; see [THREAT_MODEL.md](THREAT_MODEL.md#audit-log-tamper-evidence).

## Self-observability

`systemHealth()` exposes counters (received, stored, dropped, deduplicated, invalid, batch failures, API status codes), latency percentiles (pipeline, detection, storage, API, each collector), CPU %, RSS, heap, queue depth, collector and adapter health, a 1-hour ring of 10-second samples, and the last 500 log lines. Everything is shown on **System Health** and included, without events, in the diagnostics bundle.
