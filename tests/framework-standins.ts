// STAND-INS, not the real frameworks. LangGraph.js, the Vercel AI SDK, the OpenAI Agents SDK and the MCP SDK are not installed
// here. Each stand-in implements only the part of the framework's public interface that the matching example in
// sdk/typescript/examples uses (names and call shapes follow the real API), so the example's Cortextrace path (guard, tool_call and
// tool_result events, denial handling) is exercised end to end. They prove the integration logic, not framework compatibility:
// running the examples against the real frameworks is a manual check (docs/V2_MANUAL_CHECKS.md).

/** stands in for zod: only the shape the examples pass along */
export const standInZ = { object: (shape: unknown) => shape, string: () => 'string' };

// ---- LangGraph.js / @langchain/core ----
export class StandInToolMessage { content: unknown; tool_call_id: string; constructor(content: unknown, tool_call_id: string) { this.content = content; this.tool_call_id = tool_call_id; } }
export class StandInAIMessage { content: unknown; tool_calls: { name: string; args: Record<string, unknown>; id: string }[]; constructor(f: { content: unknown; tool_calls: { name: string; args: Record<string, unknown>; id: string }[] }) { this.content = f.content; this.tool_calls = f.tool_calls; } }
/** stands in for tool() from @langchain/core/tools: invoke(toolCall) returns a ToolMessage, invoke(args) returns the raw result */
export function standInLangChainTool(fn: (input: any) => unknown, fields: Record<string, unknown>) {
  return { ...fields, async invoke(input: { args?: Record<string, unknown>; id?: string }) { const r = await fn(input.args ?? input); return input.args ? new StandInToolMessage(r, input.id ?? '') : r; } };
}
/** stands in for ToolNode from @langchain/langgraph/prebuilt: runs the last message's tool calls, a thrown error becomes an error ToolMessage */
export class StandInToolNode {
  private tools: Map<string, { invoke: (c: any) => Promise<any> }>;
  constructor(tools: { name: string; invoke: (c: any) => Promise<any> }[]) { this.tools = new Map(tools.map((t) => [t.name, t])); }
  async invoke(state: { messages: unknown[] }) {
    const out: StandInToolMessage[] = [];
    for (const call of (state.messages.at(-1) as StandInAIMessage).tool_calls) {
      try { out.push(await this.tools.get(call.name)!.invoke({ ...call, type: 'tool_call' })); } catch (e) { out.push(new StandInToolMessage(`Error: ${(e as Error).message}`, call.id)); }
    }
    return { messages: out };
  }
}

// ---- Vercel AI SDK ----
/** stands in for tool() from 'ai': the real one also returns its input unchanged */
export const standInVercelTool = <T extends Record<string, unknown>>(def: T): T => def;

// ---- OpenAI Agents SDK ----
export class StandInRunContext {}
/** stands in for tool() from '@openai/agents': invoke(runContext, jsonInput); the default error function sends the message to the model */
export function standInAgentsTool(def: { name: string; description: string; parameters: unknown; execute: (input: any) => unknown }) {
  return { name: def.name, async invoke(_ctx: unknown, input: string) { try { return await def.execute(JSON.parse(input)); } catch (e) { return `An error occurred while running the tool. Please try again. Error: ${(e as Error).message}`; } } };
}

// ---- MCP TypeScript SDK ----
type McpResult = { content: { type: string; text?: string }[]; isError?: boolean };
type Handler = (args: any) => Promise<McpResult>;
/** stands in for InMemoryTransport.createLinkedPair(): both ends are one object that remembers the connected server */
export const standInLinkedPair = (): [unknown, unknown] => { const t = { server: null as StandInMcpServer | null }; return [t, t]; };
export class StandInMcpServer {
  tools = new Map<string, Handler>();
  info: { name: string; version: string };
  constructor(info: { name: string; version: string }) { this.info = info; }
  registerTool(name: string, _config: Record<string, unknown>, handler: Handler) { this.tools.set(name, handler); }
  async connect(t: unknown) { (t as { server: StandInMcpServer }).server = this; }
}
export class StandInMcpClient {
  private t: { server: StandInMcpServer } | null = null;
  info: { name: string; version: string };
  constructor(info: { name: string; version: string }) { this.info = info; }
  async connect(t: unknown) { this.t = t as { server: StandInMcpServer }; }
  async callTool(p: { name: string; arguments?: Record<string, unknown> }): Promise<McpResult> {
    const h = this.t?.server.tools.get(p.name);
    return h ? h(p.arguments ?? {}) : { isError: true, content: [{ type: 'text', text: `Tool ${p.name} not found` }] };
  }
}
