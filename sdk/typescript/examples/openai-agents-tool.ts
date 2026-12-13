// OpenAI Agents SDK (JavaScript): a guarded `tool()` for `new Agent({ tools })`.
// Real framework:  npm i @openai/agents zod   then   node examples/openai-agents-tool.ts
// Real API used:   tool({ name, description, parameters, execute }) and RunContext from '@openai/agents', functionTool.invoke(runContext, jsonInput);
//                  with a model key you would pass the tool to new Agent({ name, instructions, tools: [shell] }) and call run(agent, prompt).
// The SDK's default error function turns a thrown ActionDenied into an error message for the model.
// Tests call run() with a stand-in tool() (tests/framework-standins.ts), not the SDK.
import { Cortextrace } from '../src/index.ts';

export interface AgentsApi { tool: (def: { name: string; description: string; parameters: unknown; execute: (input: any) => unknown }) => { invoke: (ctx: unknown, input: string) => Promise<unknown> }; RunContext: new () => unknown; z: any }

export async function run(client: Cortextrace, fw: AgentsApi) {
  const shell = fw.tool({
    name: 'shell', description: 'Run a shell command.', parameters: fw.z.object({ command: fw.z.string() }),
    // the guard wraps the execute function itself: the tool definition the model sees is unchanged
    execute: client.tool('shell', async ({ command }: { command: string }) => `ran ${command}`, (i: { command: string }) => ({ kind: 'command', target: i.command })),
  });
  const results: Record<string, string> = {};
  for (const command of ['npm test', 'rm -rf ./coverage']) results[command] = String(await shell.invoke(new fw.RunContext(), JSON.stringify({ command })));
  return results;
}

if (import.meta.main) {
  const { tool, RunContext } = await import('@openai/agents');
  const { z } = await import('zod');
  const client = new Cortextrace({ agent: 'openai-agents-example', sessionId: `openai-agents-${Date.now()}` });
  const results = await run(client, { tool: tool as unknown as AgentsApi['tool'], RunContext: RunContext as unknown as AgentsApi['RunContext'], z });
  await client.close();
  console.log(JSON.stringify({ example: 'openai-agents-tool', results }));
}
