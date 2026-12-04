// Anthropic Messages API tool-use loop with every tool call guarded by Cortextrace.
// `model` stands in for `new Anthropic().messages`; swap in the real client, the loop is unchanged.
import { Cortextrace, anthropicToolResults, type ToolHandlers } from '../src/index.ts';

type Block = { type: string; id?: string; name?: string; input?: unknown; text?: string };
// Local fake: asks for two shell commands, then finishes. No network call to any vendor.
const script: { stop_reason: string; content: Block[] }[] = [
  { stop_reason: 'tool_use', content: [
    { type: 'tool_use', id: 'toolu_1', name: 'shell', input: { command: 'ls -la' } },
    { type: 'tool_use', id: 'toolu_2', name: 'shell', input: { command: 'rm -rf ./dist' } },
  ] },
  { stop_reason: 'end_turn', content: [{ type: 'text', text: 'done' }] },
];
const model = { create: async (_req: { messages: unknown[] }) => script.shift()! };

const client = new Cortextrace({ agent: 'anthropic-example', sessionId: `anthropic-${Date.now()}` });
const tools: ToolHandlers = {
  shell: { action: (i: { command: string }) => ({ kind: 'command', target: i.command }), run: (i: { command: string }) => `ran ${i.command}` },
};

const messages: unknown[] = [{ role: 'user', content: 'tidy the repo' }];
const results: unknown[] = [];
for (;;) {
  const res = await model.create({ messages });
  messages.push({ role: 'assistant', content: res.content });
  if (res.stop_reason !== 'tool_use') break;
  const toolResults = await anthropicToolResults(client, res.content, tools);
  results.push(...toolResults);
  messages.push({ role: 'user', content: toolResults });
}
await client.close();
console.log(JSON.stringify({ example: 'anthropic-tool-loop', results }));
