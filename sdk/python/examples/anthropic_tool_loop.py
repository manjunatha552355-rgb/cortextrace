"""Anthropic Messages tool-use loop guarded by Cortextrace.

``FakeMessages`` stands in for ``anthropic.Anthropic().messages``; swap in the real client, the loop is unchanged.
"""
import json
import time

from cortextrace import Cortextrace, anthropic_tool_results


class FakeMessages:
    def __init__(self):
        self.script = [
            {"stop_reason": "tool_use", "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "shell", "input": {"command": "ls -la"}},
                {"type": "tool_use", "id": "toolu_2", "name": "shell", "input": {"command": "rm -rf ./dist"}},
            ]},
            {"stop_reason": "end_turn", "content": [{"type": "text", "text": "done"}]},
        ]

    def create(self, **_kwargs):
        return self.script.pop(0)


tools = {"shell": (lambda i: {"kind": "command", "target": i["command"]}, lambda i: f"ran {i['command']}")}
model = FakeMessages()
results = []
with Cortextrace("py-anthropic-example", session_id=f"py-anthropic-{int(time.time())}") as client:
    messages = [{"role": "user", "content": "tidy the repo"}]
    while True:
        res = model.create(model="claude-example", max_tokens=1024, messages=messages)
        messages.append({"role": "assistant", "content": res["content"]})
        if res["stop_reason"] != "tool_use":
            break
        tool_results = anthropic_tool_results(client, res["content"], tools)
        results += tool_results
        messages.append({"role": "user", "content": tool_results})
print(json.dumps({"example": "anthropic_tool_loop", "results": results}))
