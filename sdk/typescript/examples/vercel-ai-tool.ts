// Vercel AI SDK: a guarded `tool()` for `generateText` / `streamText`.
// Real framework:  npm i ai zod   then   node examples/vercel-ai-tool.ts
// Real API used:   tool({ description, inputSchema, execute }) from 'ai' (AI SDK 5; 4.x names the schema `parameters`), tool.execute(input, options);
//                  with a model you would call generateText({ model, tools: { shell: guarded }, prompt }).
// Tests call run() with a stand-in tool() (tests/framework-standins.ts), not the AI SDK.
import { Cortextrace, ActionDenied, guardVercelTool } from '../src/index.ts';

export interface VercelApi { tool: <T extends Record<string, unknown>>(def: T) => T; z: any }

export async function run(client: Cortextrace, fw: VercelApi) {
  const shell = fw.tool({
    description: 'Run a shell command.',
    inputSchema: fw.z.object({ command: fw.z.string() }),
    execute: async ({ command }: { command: string }) => `ran ${command}`,
  });
  const guarded = guardVercelTool(client, 'shell', shell, (i: { command: string }) => ({ kind: 'command', target: i.command }));
  const results: Record<string, string> = {};
  for (const command of ['npm test', 'rm -rf ./coverage']) {
    try { results[command] = String(await guarded.execute({ command }, { toolCallId: `call-${command.length}`, messages: [] })); } catch (e) {
      if (!(e instanceof ActionDenied)) throw e; // generateText reports this to the model as a tool error
      results[command] = `denied: ${e.reason}`;
    }
  }
  return results;
}

if (import.meta.main) {
  const { tool } = await import('ai');
  const { z } = await import('zod');
  const client = new Cortextrace({ agent: 'vercel-ai-example', sessionId: `vercel-ai-${Date.now()}` });
  const results = await run(client, { tool: tool as unknown as VercelApi['tool'], z });
  await client.close();
  console.log(JSON.stringify({ example: 'vercel-ai-tool', results }));
}
