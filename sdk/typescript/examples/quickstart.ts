// Quickstart: report events and ask the gate before acting. Run while Cortextrace is running:
//   node examples/quickstart.ts        (in your project: import { Cortextrace, ActionDenied } from '@cortextrace/sdk')
import { Cortextrace, ActionDenied } from '../src/index.ts';

const client = new Cortextrace({ agent: 'quickstart-agent', sessionId: `quickstart-${Date.now()}` });
client.event('session_started', { purpose: 'sdk quickstart' });

const out: Record<string, string> = {};
for (const command of ['git status', 'rm -rf ./build']) {
  try {
    await client.guard({ kind: 'command', target: command });
    out[command] = 'allowed';
    client.event('command_execution', { command });
  } catch (e) {
    if (!(e instanceof ActionDenied)) throw e;
    out[command] = `denied: ${e.reason}`;
  }
}
client.event('session_completed', {});
await client.close();
console.log(JSON.stringify({ example: 'quickstart', results: out, buffered: client.buffered }));
