"""AutoGen (0.4 and later, autogen-core): a guarded function wrapped in ``FunctionTool`` (what ``AssistantAgent(tools=[...])`` runs).

Real framework:  pip install autogen-core   then   python autogen_function_tool.py
Real API used:   autogen_core.tools.FunctionTool(func, description=..., name=...); await tool.run_json(args, CancellationToken())
Tests run ``run()`` with ``StandInFunctionTool`` and ``StandInCancellationToken`` from tests/framework_standins.py (stand-ins, not AutoGen)."""
import asyncio
import json
import time

from cortextrace import ActionDenied, Cortextrace


async def run(client, FunctionTool, CancellationToken):
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    async def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"

    tool = FunctionTool(shell, description="Run a shell command.", name="shell")  # the guard is async here: AutoGen awaits coroutine functions
    results = {}
    for command in ("pytest", "rm -rf ./coverage"):
        try:
            results[command] = str(await tool.run_json({"command": command}, CancellationToken()))
        except ActionDenied as e:
            results[command] = f"denied: {e.reason}"
    return results


if __name__ == "__main__":
    from autogen_core import CancellationToken
    from autogen_core.tools import FunctionTool

    async def main():
        with Cortextrace("py-autogen-example", session_id=f"py-autogen-{int(time.time())}") as client:
            print(json.dumps({"example": "autogen_function_tool", "results": await run(client, FunctionTool, CancellationToken)}))

    asyncio.run(main())
