"""OpenAI Agents SDK: a guarded function exposed with ``@function_tool`` (what ``Agent(tools=[...])`` runs in ``Runner.run``).

Real framework:  pip install openai-agents   then   python openai_agents_tool.py
Real API used:   agents.function_tool decorator, agents.RunContextWrapper, await tool.on_invoke_tool(ctx, json_arguments)
                 (with a model key you would pass the tool to agents.Agent(tools=[...]) and call agents.Runner.run(agent, prompt))
The SDK's default failure handler turns a tool exception (ActionDenied) into an error message for the model.
Tests run ``run()`` with ``stand_in_function_tool`` and ``StandInRunContext`` from tests/framework_standins.py (stand-ins, not the SDK)."""
import asyncio
import json
import time

from cortextrace import Cortextrace


async def run(client, function_tool, RunContextWrapper):
    @function_tool
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"

    ctx = RunContextWrapper(None)
    results = {}
    for command in ("pytest", "rm -rf ./coverage"):
        results[command] = str(await shell.on_invoke_tool(ctx, json.dumps({"command": command})))
    return results


if __name__ == "__main__":
    from agents import RunContextWrapper, function_tool

    async def main():
        with Cortextrace("py-openai-agents-example", session_id=f"py-openai-agents-{int(time.time())}") as client:
            print(json.dumps({"example": "openai_agents_tool", "results": await run(client, function_tool, RunContextWrapper)}))

    asyncio.run(main())
