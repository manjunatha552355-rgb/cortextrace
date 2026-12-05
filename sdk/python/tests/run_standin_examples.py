"""Runs the integration path of every framework example against the stand-ins (framework_standins.py) and prints one JSON line:
{"<example>": {...results...}}. Needs a running engine (CORTEXTRACE_HOME as for the other examples); used by tests/ws-i-sdk.test.ts."""
import asyncio
import importlib.util
import json
import sys
import time
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[0]))
sys.path.insert(0, str(here))
import framework_standins as s  # noqa: E402
from cortextrace import Cortextrace  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, here.parent / "examples" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # the real-framework imports sit under __main__, so this needs none of them
    return m


async def main():
    out = {}
    def client(agent):
        return Cortextrace(agent, session_id=f"{agent}-{int(time.time() * 1000)}")
    with client("py-standin-langgraph") as c:
        out["langgraph_tool_node"] = load("langgraph_tool_node").run(c, s.stand_in_langchain_tool, s.StandInToolNode, s.StandInAIMessage)
    with client("py-standin-llamaindex") as c:
        out["llamaindex_function_tool"] = load("llamaindex_function_tool").run(c, s.StandInFunctionTool)
    with client("py-standin-crewai") as c:
        out["crewai_tool"] = load("crewai_tool").run(c, s.stand_in_crewai_tool)
    with client("py-standin-autogen") as c:
        out["autogen_function_tool"] = await load("autogen_function_tool").run(c, s.StandInAutoGenFunctionTool, s.StandInCancellationToken)
    with client("py-standin-openai-agents") as c:
        out["openai_agents_tool"] = await load("openai_agents_tool").run(c, s.stand_in_function_tool, s.StandInRunContext)
    with client("py-standin-mcp") as c:
        out["mcp_server_and_client"] = await load("mcp_server_and_client").run(c, s.StandInFastMCP, s.stand_in_connect)
    print(json.dumps(out))


asyncio.run(main())
