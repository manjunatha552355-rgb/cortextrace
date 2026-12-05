// Framework helpers. They only reshape vendor objects; no vendor SDK is imported, so none is a dependency.
import { ActionDenied, type Cortextrace, type GuardAction } from './index.ts';

export interface ToolHandler<I = any> {
  /** maps the model's tool input to the action the gate decides on */
  action: (input: I) => GuardAction;
  run: (input: I) => unknown | Promise<unknown>;
}
export type ToolHandlers = Record<string, ToolHandler>;

const text = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v));

async function runOne(client: Cortextrace, handlers: ToolHandlers, name: string, input: unknown): Promise<{ content: string; denied: boolean; error: boolean }> {
  const h = handlers[name];
  if (!h) return { content: `unknown tool ${name}`, denied: false, error: true };
  try {
    const out = await client.tool(name, h.run, h.action)(input);
    return { content: text(out), denied: false, error: false };
  } catch (e) {
    if (e instanceof ActionDenied) return { content: `Blocked by Cortextrace: ${e.reason}`, denied: true, error: true };
    return { content: `tool failed: ${(e as Error).message}`, denied: false, error: true };
  }
}

/**
 * Anthropic Messages API tool use: takes the assistant `content` blocks and returns the `tool_result` blocks for the next
 * user turn. Denied calls come back as `is_error: true` results, so the model sees why and can choose another way.
 */
export async function anthropicToolResults(client: Cortextrace, content: { type: string; id?: string; name?: string; input?: unknown }[], handlers: ToolHandlers) {
  const out: { type: 'tool_result'; tool_use_id: string; content: string; is_error?: boolean }[] = [];
  for (const b of content) {
    if (b.type !== 'tool_use' || !b.id || !b.name) continue;
    const r = await runOne(client, handlers, b.name, b.input ?? {});
    out.push({ type: 'tool_result', tool_use_id: b.id, content: r.content, ...(r.error ? { is_error: true } : {}) });
  }
  return out;
}

/** OpenAI Chat Completions / Responses-style `tool_calls`: returns the `role: "tool"` messages. */
export async function openaiToolMessages(client: Cortextrace, toolCalls: { id: string; type?: string; function: { name: string; arguments: string } }[], handlers: ToolHandlers) {
  const out: { role: 'tool'; tool_call_id: string; content: string }[] = [];
  for (const c of toolCalls) {
    let input: unknown;
    try { input = JSON.parse(c.function.arguments || '{}'); } catch { out.push({ role: 'tool', tool_call_id: c.id, content: 'invalid JSON arguments' }); continue; }
    out.push({ role: 'tool', tool_call_id: c.id, content: (await runOne(client, handlers, c.function.name, input)).content });
  }
  return out;
}

/** LangChain-style tool (`{ name, invoke(input) }`, as in @langchain/core): returns a copy whose invoke() is guarded. */
export function guardLangChainTool<T extends { name: string; invoke: (input: any, ...rest: any[]) => unknown }>(client: Cortextrace, tool: T, action: (input: any) => GuardAction): T {
  const invoke = client.tool(tool.name, (input: unknown, ...rest: unknown[]) => tool.invoke(input, ...rest), action);
  return Object.assign(Object.create(Object.getPrototypeOf(tool)), tool, { invoke });
}

/**
 * Vercel AI SDK (`ai`): a `tool({ description, inputSchema, execute })` object whose `execute` is guarded; every other field
 * (description, schema) is kept, so the result goes straight into `generateText({ tools })`. A denial throws ActionDenied,
 * which the AI SDK reports to the model as a tool error.
 */
export function guardVercelTool<T extends { execute?: (input: any, options: any) => unknown }>(client: Cortextrace, name: string, tool: T, action: (input: any) => GuardAction): T {
  if (!tool.execute) return tool; // a tool without execute runs on the client: nothing to guard here
  const execute = tool.execute.bind(tool);
  return { ...tool, execute: client.tool(name, (input: unknown, options: unknown) => execute(input, options), action) };
}

/**
 * MCP TypeScript SDK, client side: wraps `Client` from @modelcontextprotocol/sdk so `callTool({ name, arguments })` asks the gate first
 * (kind `mcp_call`, target `<server>/<tool>`). Everything else on the client passes through. For the server side, guard the handler
 * you give `McpServer.registerTool` with `client.tool(name, handler, action)`.
 */
export function guardMcpClient<C extends { callTool: (params: { name: string; arguments?: Record<string, unknown> }, ...rest: any[]) => Promise<unknown> }>(client: Cortextrace, mcp: C, server = 'mcp'): C {
  const callTool = async (params: { name: string; arguments?: Record<string, unknown> }, ...rest: any[]) => {
    await client.guard({ kind: 'mcp_call', target: `${server}/${params.name}`, tool_name: params.name, arguments: params.arguments ?? {} });
    client.event('tool_call', { tool_name: params.name, gate_action: 'mcp_call' });
    const started = Date.now();
    try {
      const r = await mcp.callTool(params, ...rest);
      client.event('tool_result', { tool_name: params.name, success: !(r as { isError?: boolean } | null)?.isError }, { duration_ms: Date.now() - started });
      return r;
    } catch (e) { client.event('tool_result', { tool_name: params.name, success: false }, { duration_ms: Date.now() - started }); throw e; }
  };
  return new Proxy(mcp, { get: (t, k) => { if (k === 'callTool') return callTool; const v = Reflect.get(t, k, t); return typeof v === 'function' ? v.bind(t) : v; } });
}
