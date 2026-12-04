"""Framework helpers. They only reshape vendor objects; no vendor SDK is imported."""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from ._client import ActionDenied, Cortextrace

# name -> (action(input) -> GuardAction dict, run(input) -> result)
ToolHandlers = Mapping[str, "tuple[Callable[[Any], Mapping[str, Any]], Callable[[Any], Any]]"]


def _run(client: Cortextrace, handlers: ToolHandlers, name: str, tool_input: Any) -> tuple[str, bool]:
    """(content, is_error)"""
    h = handlers.get(name)
    if h is None:
        return f"unknown tool {name}", True
    action, run = h
    try:
        out = client.tool(lambda i: action(i), name=name)(run)(tool_input)
    except ActionDenied as e:
        return f"Blocked by Cortextrace: {e.reason}", True
    except Exception as e:  # tool failures go back to the model, like the vendors' own loops
        return f"tool failed: {e}", True
    return out if isinstance(out, str) else json.dumps(out), False


def _get(o: Any, k: str, default: Any = None) -> Any:
    return o.get(k, default) if isinstance(o, Mapping) else getattr(o, k, default)


def anthropic_tool_results(client: Cortextrace, content: list, handlers: ToolHandlers) -> list[dict]:
    """Anthropic Messages tool use: assistant content blocks (dicts or SDK objects) -> tool_result blocks."""
    out = []
    for b in content:
        if _get(b, "type") != "tool_use":
            continue
        text, err = _run(client, handlers, _get(b, "name"), _get(b, "input") or {})
        r = {"type": "tool_result", "tool_use_id": _get(b, "id"), "content": text}
        if err:
            r["is_error"] = True
        out.append(r)
    return out


def openai_tool_messages(client: Cortextrace, tool_calls: list, handlers: ToolHandlers) -> list[dict]:
    """OpenAI chat tool_calls (dicts or SDK objects) -> role "tool" messages."""
    out = []
    for c in tool_calls:
        fn = _get(c, "function")
        try:
            args = json.loads(_get(fn, "arguments") or "{}")
        except ValueError:
            out.append({"role": "tool", "tool_call_id": _get(c, "id"), "content": "invalid JSON arguments"})
            continue
        text, _ = _run(client, handlers, _get(fn, "name"), args)
        out.append({"role": "tool", "tool_call_id": _get(c, "id"), "content": text})
    return out


class GuardedLangChainTool:
    """Wraps a LangChain-style tool (``name`` + ``invoke(input)``): invoke() is guarded; other attributes pass through."""

    def __init__(self, client: Cortextrace, tool: Any, action: Callable[[Any], Mapping[str, Any]]):
        self._tool = tool
        self.name = tool.name
        self._invoke = client.tool(action, name=tool.name)(lambda tool_input, *a, **kw: tool.invoke(tool_input, *a, **kw))

    def invoke(self, tool_input: Any, *args: Any, **kwargs: Any) -> Any:
        return self._invoke(tool_input, *args, **kwargs)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._tool, item)
