// LangChain-style tool wrapper. `shellTool` has the shape of a @langchain/core tool ({ name, invoke }); pass a real one.
import { Cortextrace, ActionDenied, guardLangChainTool } from '../src/index.ts';

const shellTool = { name: 'shell', description: 'runs a shell command', invoke: async (input: { command: string }) => `ran ${input.command}` };

const client = new Cortextrace({ agent: 'langchain-example', sessionId: `langchain-${Date.now()}` });
const guarded = guardLangChainTool(client, shellTool, (i: { command: string }) => ({ kind: 'command', target: i.command }));

const results: Record<string, string> = {};
for (const command of ['npm test', 'rm -rf ./coverage']) {
  try { results[command] = String(await guarded.invoke({ command })); } catch (e) {
    if (!(e instanceof ActionDenied)) throw e;
    results[command] = `denied: ${e.reason}`;
  }
}
await client.close();
console.log(JSON.stringify({ example: 'langchain-tool', name: guarded.name, results }));
