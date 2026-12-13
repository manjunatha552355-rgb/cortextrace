"""CrewAI: a guarded function turned into a CrewAI tool with ``@tool`` (what ``Agent(tools=[...])`` uses).

Real framework:  pip install crewai   then   python crewai_tool.py
Real API used:   crewai.tools.tool("name") decorator (needs a docstring and type hints); tool.run(**kwargs)
Tests run ``run()`` with ``stand_in_crewai_tool`` from tests/framework_standins.py (a stand-in, not CrewAI)."""
import json
import time

from cortextrace import ActionDenied, Cortextrace


def run(client, tool):
    @tool("shell")
    @client.tool(lambda command: {"kind": "command", "target": command}, name="shell")
    def shell(command: str) -> str:
        """Run a shell command."""
        return f"ran {command}"

    results = {}
    for command in ("pytest", "rm -rf ./coverage"):
        try:
            results[command] = str(shell.run(command=command))
        except ActionDenied as e:
            results[command] = f"denied: {e.reason}"
    return results


if __name__ == "__main__":
    from crewai.tools import tool

    with Cortextrace("py-crewai-example", session_id=f"py-crewai-{int(time.time())}") as client:
        print(json.dumps({"example": "crewai_tool", "results": run(client, tool)}))
