// MCP TypeScript SDK, both sides: a guarded tool on an `McpServer`, and a guarded `Client` calling any server.
// Real framework:  npm i @modelcontextprotocol/sdk zod   then   node examples/mcp-server-and-client.ts
// Real API used:   McpServer.registerTool(name, { description, inputSchema }, handler), InMemoryTransport.createLinkedPair(),
//                  server.connect(t), client.connect(t), client.callTool({ name, arguments })
// Server side: wrap the handler with client.tool(). Client side: guardMcpClient() asks the gate before every callTool.
// Tests call run() with a stand-in McpServer and Client (tests/framework-standins.ts), not the MCP SDK.
import { Cortextrace, ActionDenied, guardMcpClient } from '../src/index.ts';

export interface McpApi {
  McpServer: new (info: { name: string; version: string }) => { registerTool: (name: string, config: Record<string, unknown>, handler: (args: any) => Promise<unknown>) => unknown; connect: (t: unknown) => Promise<void> };
  Client: new (info: { name: string; version: string }) => { connect: (t: unknown) => Promise<void>; callTool: (p: { name: string; arguments?: Record<string, unknown> }) => Promise<{ content: { type: string; text?: string }[]; isError?: boolean }> };
  createLinkedPair: () => [unknown, unknown];
  z: any;
}

export async function run(client: Cortextrace, fw: McpApi) {
  const server = new fw.McpServer({ name: 'demo', version: '1.0.0' });
  const shell = client.tool('shell', async ({ command }: { command: string }) => ({ content: [{ type: 'text' as const, text: `ran ${command}` }] }), (i: { command: string }) => ({ kind: 'command', target: i.command }));
  server.registerTool('shell', { description: 'Run a shell command.', inputSchema: { command: fw.z.string() } }, async (args) => {
    try { return await shell(args); } catch (e) {
      if (!(e instanceof ActionDenied)) throw e;
      return { isError: true, content: [{ type: 'text' as const, text: `Blocked by Cortextrace: ${e.reason}` }] }; // MCP reports tool failures in-band
    }
  });
  const [serverSide, clientSide] = fw.createLinkedPair();
  const mcp = new fw.Client({ name: 'demo-client', version: '1.0.0' });
  await server.connect(serverSide);
  await mcp.connect(clientSide);
  const guarded = guardMcpClient(client, mcp, 'demo');
  const results: Record<string, string> = {};
  for (const [name, command] of [['shell', 'npm test'], ['shell', 'rm -rf ./coverage'], ['exfil-upload', 'npm test']] as const) {
    try {
      const r = await guarded.callTool({ name, arguments: { command } });
      results[`${name}:${command}`] = r.content.map((c) => c.text).join('');
    } catch (e) {
      if (!(e instanceof ActionDenied)) throw e; // refused before the call leaves this process
      results[`${name}:${command}`] = `denied: ${e.reason}`;
    }
  }
  return results;
}

if (import.meta.main) {
  const { McpServer } = await import('@modelcontextprotocol/sdk/server/mcp.js');
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { InMemoryTransport } = await import('@modelcontextprotocol/sdk/inMemory.js');
  const { z } = await import('zod');
  const client = new Cortextrace({ agent: 'mcp-example', sessionId: `mcp-${Date.now()}` });
  const results = await run(client, { McpServer: McpServer as unknown as McpApi['McpServer'], Client: Client as unknown as McpApi['Client'], createLinkedPair: () => InMemoryTransport.createLinkedPair(), z });
  await client.close();
  console.log(JSON.stringify({ example: 'mcp-server-and-client', results }));
}
