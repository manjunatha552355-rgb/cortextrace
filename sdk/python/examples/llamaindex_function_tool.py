"""LlamaIndex: a guarded function inside ``FunctionTool`` (what ``FunctionAgent(tools=[...])`` calls).

Real framework:  pip install llama-index-core   then   python llamaindex_function_tool.py
Real API used:   llama_index.core.tools.FunctionTool.from_defaults(fn=..., name=..., description=...); tool.call(**kwargs) -> ToolOutput
Tests run ``run()`` with ``StandInFunctionTool`` from tests/framework_standins.py (a stand-in, not LlamaIndex)."""
import json
import time

from cortextrace import ActionDenied, Cortextrace


def run(client, FunctionTool):
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"

    tool = FunctionTool.from_defaults(fn=shell, name="shell", description="Run a shell command.")
    results = {}
    for command in ("pytest", "rm -rf ./coverage"):
        try:
            results[command] = str(tool.call(command=command).content)
        except ActionDenied as e:  # an agent loop reports this to the model as a tool error
            results[command] = f"denied: {e.reason}"
    return results


if __name__ == "__main__":
    from llama_index.core.tools import FunctionTool

    with Cortextrace("py-llamaindex-example", session_id=f"py-llamaindex-{int(time.time())}") as client:
        print(json.dumps({"example": "llamaindex_function_tool", "results": run(client, FunctionTool)}))
