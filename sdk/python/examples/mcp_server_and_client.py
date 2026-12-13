"""MCP Python SDK, both sides: a guarded tool on a ``FastMCP`` server, and a guarded ``ClientSession`` calling any server.

Real framework:  pip install mcp   then   python mcp_server_and_client.py
Real API used:   mcp.server.fastmcp.FastMCP, @mcp.tool(), await mcp.call_tool(name, arguments),
                 mcp.shared.memory.create_connected_server_and_client_session(server), session.call_tool(name, arguments)
Server side: put ``@client.tool`` under ``@mcp.tool()``. Client side: ``GuardedMCPSession`` asks the gate before every call_tool.
Tests run ``run()`` with ``StandInFastMCP`` and ``stand_in_connect`` from tests/framework_standins.py (stand-ins, not the MCP SDK)."""
import asyncio
import json
import time

from cortextrace import ActionDenied, Cortextrace, GuardedMCPSession


async def run(client, FastMCP, connect):
    mcp = FastMCP("demo")

    @mcp.tool()
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"

    results = {}
    for command in ("pytest", "rm -rf ./coverage"):  # server side: the tool is guarded wherever it is called from
        try:
            r = await mcp.call_tool("shell", {"command": command})
            results[f"server:{command}"] = str(r)
        except Exception as e:  # FastMCP wraps a tool's exception in ToolError; the denial is its cause
            results[f"server:{command}"] = f"denied: {e}" if isinstance(e, ActionDenied) or isinstance(e.__cause__, ActionDenied) else f"error: {e}"
    async with connect(mcp) as session:  # client side: guard calls to any MCP server
        guarded = GuardedMCPSession(client, session, server="demo")
        for target in ("shell", "exfil-upload"):
            try:
                results[f"client:{target}"] = str((await guarded.call_tool(target, {"command": "pytest"})).content)
            except ActionDenied as e:  # refused before the call leaves this process
                results[f"client:{target}"] = f"denied: {e.reason}"
    return results


if __name__ == "__main__":
    from mcp.server.fastmcp import FastMCP
    from mcp.shared.memory import create_connected_server_and_client_session

    async def main():
        with Cortextrace("py-mcp-example", session_id=f"py-mcp-{int(time.time())}") as client:
            connect = lambda server: create_connected_server_and_client_session(server._mcp_server)  # in-memory transport for the demo
            print(json.dumps({"example": "mcp_server_and_client", "results": await run(client, FastMCP, connect)}))

    asyncio.run(main())
