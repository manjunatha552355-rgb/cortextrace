"""LangChain-style tool wrapper. ``ShellTool`` has the shape of a langchain_core tool (name + invoke); pass a real one."""
import json
import time

from cortextrace import ActionDenied, Cortextrace, GuardedLangChainTool


class ShellTool:
    name = "shell"
    description = "runs a shell command"

    def invoke(self, tool_input):
        return f"ran {tool_input['command']}"


results = {}
with Cortextrace("py-langchain-example", session_id=f"py-langchain-{int(time.time())}") as client:
    tool = GuardedLangChainTool(client, ShellTool(), lambda i: {"kind": "command", "target": i["command"]})
    for command in ("pytest", "rm -rf ./coverage"):
        try:
            results[command] = tool.invoke({"command": command})
        except ActionDenied as e:
            results[command] = f"denied: {e.reason}"
print(json.dumps({"example": "langchain_tool", "description": tool.description, "results": results}))
