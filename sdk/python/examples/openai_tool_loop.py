"""OpenAI chat tool-calling loop guarded by Cortextrace (local fake in place of openai.OpenAI().chat.completions)."""
import json
import time

from cortextrace import Cortextrace, openai_tool_messages

script = [
    {"finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "read_file", "arguments": json.dumps({"path": "README.md"})}},
        {"id": "call_2", "type": "function", "function": {"name": "shell", "arguments": json.dumps({"command": "rm -rf ./node_modules"})}},
    ]}},
    {"finish_reason": "stop", "message": {"role": "assistant", "content": "done"}},
]
tools = {
    "read_file": (lambda i: {"kind": "file_read", "target": i["path"]}, lambda i: f"contents of {i['path']}"),
    "shell": (lambda i: {"kind": "command", "target": i["command"]}, lambda i: f"ran {i['command']}"),
}
results = []
with Cortextrace("py-openai-example", session_id=f"py-openai-{int(time.time())}") as client:
    messages = [{"role": "user", "content": "clean up"}]
    while True:
        choice = script.pop(0)
        messages.append(choice["message"])
        if choice["finish_reason"] != "tool_calls":
            break
        tool_msgs = openai_tool_messages(client, choice["message"]["tool_calls"], tools)
        results += tool_msgs
        messages += tool_msgs
print(json.dumps({"example": "openai_tool_loop", "results": results}))
