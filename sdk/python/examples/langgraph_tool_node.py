"""LangGraph: a guarded tool inside ``langgraph.prebuilt.ToolNode`` (the node ``create_react_agent`` uses to run tool calls).

Real frameworks:  pip install langgraph langchain-core   then   python langgraph_tool_node.py
Real API used:    langchain_core.tools.tool, langgraph.prebuilt.ToolNode(tools).invoke({"messages": [AIMessage(tool_calls=[...])]})
Tests run ``run()`` with ``StandInToolNode`` from tests/framework_standins.py (a stand-in, not LangGraph)."""
import json
import time

from cortextrace import Cortextrace


def build_tool(client, tool):
    """``tool`` is langchain_core.tools.tool. The guard sits under it, so the tool schema still comes from the function signature."""
    @tool
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"
    return shell


def run(client, tool, ToolNode, AIMessage):
    node = ToolNode([build_tool(client, tool)])
    results = {}
    for n, command in enumerate(("pytest", "rm -rf ./coverage")):
        msg = AIMessage(content="", tool_calls=[{"name": "shell", "args": {"command": command}, "id": f"call_{n}"}])
        # ToolNode turns a tool exception (ActionDenied) into an error ToolMessage, so the model sees why and can choose another way
        out = node.invoke({"messages": [msg]})["messages"][0]
        results[command] = out.content
    return results


if __name__ == "__main__":
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool
    from langgraph.prebuilt import ToolNode

    with Cortextrace("py-langgraph-example", session_id=f"py-langgraph-{int(time.time())}") as client:
        print(json.dumps({"example": "langgraph_tool_node", "results": run(client, tool, ToolNode, AIMessage)}))
