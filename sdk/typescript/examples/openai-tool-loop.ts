// OpenAI Chat Completions tool-calling loop guarded by Cortextrace.
// `model` stands in for `new OpenAI().chat.completions`; no network call to any vendor.
import { Cortextrace, openaiToolMessages, type ToolHandlers } from '../src/index.ts';

type Msg = { role: string; content: string | null; tool_calls?: { id: string; type: 'function'; function: { name: string; arguments: string } }[] };
const script: { choices: { finish_reason: string; message: Msg }[] }[] = [
  { choices: [{ finish_reason: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [
    { id: 'call_1', type: 'function', function: { name: 'read_file', arguments: JSON.stringify({ path: 'README.md' }) } },
    { id: 'call_2', type: 'function', function: { name: 'shell', arguments: JSON.stringify({ command: 'rm -rf ./node_modules' }) } },
  ] } }] },
  { choices: [{ finish_reason: 'stop', message: { role: 'assistant', content: 'done' } }] },
];
const model = { create: async (_req: { messages: unknown[] }) => script.shift()! };

const client = new Cortextrace({ agent: 'openai-example', sessionId: `openai-${Date.now()}` });
const tools: ToolHandlers = {
  read_file: { action: (i: { path: string }) => ({ kind: 'file_read', target: i.path }), run: (i: { path: string }) => `contents of ${i.path}` },
  shell: { action: (i: { command: string }) => ({ kind: 'command', target: i.command }), run: (i: { command: string }) => `ran ${i.command}` },
};

const messages: unknown[] = [{ role: 'user', content: 'clean up' }];
const results: unknown[] = [];
for (;;) {
  const choice = (await model.create({ messages })).choices[0]!;
  messages.push(choice.message);
  if (choice.finish_reason !== 'tool_calls' || !choice.message.tool_calls) break;
  const toolMsgs = await openaiToolMessages(client, choice.message.tool_calls, tools);
  results.push(...toolMsgs);
  messages.push(...toolMsgs);
}
await client.close();
console.log(JSON.stringify({ example: 'openai-tool-loop', results }));
