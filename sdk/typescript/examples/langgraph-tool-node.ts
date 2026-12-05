// LangGraph.js: a guarded tool inside `ToolNode` (the node `createReactAgent` uses to run tool calls).
// Real frameworks:  npm i @langchain/langgraph @langchain/core zod   then   node examples/langgraph-tool-node.ts
// Real API used:    tool(fn, { name, description, schema }) from @langchain/core/tools, new ToolNode([tool]).invoke({ messages: [AIMessage] })
// Tests call run() with a stand-in ToolNode (tests/framework-standins.ts), not LangGraph.
import { Cortextrace, guardLangChainTool } from '../src/index.ts';

export interface LangGraphApi { tool: (fn: (input: any) => unknown, fields: Record<string, unknown>) => any; ToolNode: new (tools: any[]) => { invoke: (state: { messages: unknown[] }) => Promise<{ messages: { content: unknown }[] }> }; AIMessage: new (fields: Record<string, unknown>) => unknown; z: any }

export async function run(client: Cortextrace, fw: LangGraphApi) {
  const shell = fw.tool(async ({ command }: { command: string }) => `ran ${command}`, { name: 'shell', description: 'Run a shell command.', schema: fw.z.object({ command: fw.z.string() }) });
  // ToolNode calls tool.invoke(toolCall): the model's arguments are under `args`
  const guarded = guardLangChainTool(client, shell, (call: { args?: { command: string }; command?: string }) => ({ kind: 'command', target: (call.args ?? call).command! }));
  const node = new fw.ToolNode([guarded]);
  const results: Record<string, string> = {};
  for (const [n, command] of ['npm test', 'rm -rf ./coverage'].entries()) {
    const msg = new fw.AIMessage({ content: '', tool_calls: [{ name: 'shell', args: { command }, id: `call_${n}`, type: 'tool_call' }] });
    // ToolNode turns a thrown ActionDenied into an error ToolMessage, so the model sees why and can choose another way
    results[command] = String((await node.invoke({ messages: [msg] })).messages[0]!.content);
  }
  return results;
}

if (import.meta.main) {
  const { tool } = await import('@langchain/core/tools');
  const { AIMessage } = await import('@langchain/core/messages');
  const { ToolNode } = await import('@langchain/langgraph/prebuilt');
  const { z } = await import('zod');
  const client = new Cortextrace({ agent: 'langgraph-example', sessionId: `langgraph-${Date.now()}` });
  const results = await run(client, { tool: tool as LangGraphApi['tool'], ToolNode: ToolNode as unknown as LangGraphApi['ToolNode'], AIMessage: AIMessage as unknown as LangGraphApi['AIMessage'], z });
  await client.close();
  console.log(JSON.stringify({ example: 'langgraph-tool-node', results }));
}
