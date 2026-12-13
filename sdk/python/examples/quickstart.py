"""Quickstart: report events and ask the gate before acting. Run while Cortextrace is running."""
import json
import time

from cortextrace import ActionDenied, Cortextrace

with Cortextrace("py-quickstart", session_id=f"py-quickstart-{int(time.time())}") as client:
    client.event("session_started", {"purpose": "sdk quickstart"})
    results = {}
    for command in ("git status", "rm -rf ./build"):
        try:
            client.guard({"kind": "command", "target": command})
            results[command] = "allowed"
            client.event("command_execution", {"command": command})
        except ActionDenied as e:
            results[command] = f"denied: {e.reason}"

    @client.tool(lambda path: {"kind": "file_read", "target": path})
    def read_file(path):
        return f"contents of {path}"

    results["read_file"] = read_file("README.md")
    client.event("session_completed", {})
print(json.dumps({"example": "quickstart", "results": results}))
