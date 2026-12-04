// OpenTelemetry GenAI spans: frameworks that already emit OTel need no SDK (point their OTLP exporter at Cortextrace).
// This sends two spans by hand: one model call and one tool execution.
import { Cortextrace, genAiSpan } from '../src/index.ts';

const client = new Cortextrace({ agent: 'otel-example' });
const now = Date.now();
const chat = genAiSpan({ operation: 'chat', system: 'anthropic', model: 'claude-example', conversationId: `otel-${now}`, inputTokens: 120, outputTokens: 40, start: now - 900, end: now - 400 });
const tool = genAiSpan({ operation: 'execute_tool', tool: 'web_search', conversationId: `otel-${now}`, start: now - 300, end: now - 100, traceId: chat.traceId, parentSpanId: chat.spanId });
const ok = await client.exportSpans([chat, tool]);
console.log(JSON.stringify({ example: 'otel', exported: ok, trace_id: chat.traceId }));
