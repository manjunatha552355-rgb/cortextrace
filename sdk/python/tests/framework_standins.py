"""STAND-INS, not the real frameworks. None of LangGraph, LlamaIndex, CrewAI, AutoGen, the OpenAI Agents SDK or the MCP SDK is
installed here. Each stand-in implements only the part of the framework's public interface that the matching example in
sdk/python/examples uses (names and call shapes follow the real API), so the example's Cortextrace path (guard, tool_call and
tool_result events, denial handling) is exercised end to end. They prove the integration logic, not framework compatibility:
running the examples against the real frameworks is a manual check (docs/V2_MANUAL_CHECKS.md)."""
import inspect
import json
from contextlib import asynccontextmanager


async def _maybe_await(v):
    return await v if inspect.isawaitable(v) else v


# ---- LangGraph / langchain_core ----
class StandInAIMessage:
    def __init__(self, content="", tool_calls=None):
        self.content, self.tool_calls = content, tool_calls or []


class StandInToolMessage:
    def __init__(self, content, tool_call_id):
        self.content, self.tool_call_id = content, tool_call_id


class StandInLangChainTool:
    def __init__(self, fn):
        self.fn, self.name, self.description = fn, fn.__name__, fn.__doc__


def stand_in_langchain_tool(fn):  # stands in for langchain_core.tools.tool used as a bare decorator
    return StandInLangChainTool(fn)


class StandInToolNode:  # stands in for langgraph.prebuilt.ToolNode: runs tool_calls, tool errors become error messages
    def __init__(self, tools):
        self.tools = {t.name: t for t in tools}

    def invoke(self, state):
        out = []
        for call in state["messages"][-1].tool_calls:
            try:
                content = str(self.tools[call["name"]].fn(**call["args"]))
            except Exception as e:  # real ToolNode (handle_tool_errors) does the same
                content = f"Error: {e!r}"
            out.append(StandInToolMessage(content, call["id"]))
        return {"messages": out}


# ---- LlamaIndex ----
class StandInToolOutput:
    def __init__(self, content):
        self.content = content


class StandInFunctionTool:  # stands in for llama_index.core.tools.FunctionTool
    def __init__(self, fn, name, description):
        self.fn, self.name, self.description = fn, name, description

    @classmethod
    def from_defaults(cls, fn=None, name=None, description=None, **_):
        return cls(fn, name or fn.__name__, description or fn.__doc__)

    def call(self, *args, **kwargs):
        return StandInToolOutput(str(self.fn(*args, **kwargs)))


# ---- CrewAI ----
class StandInCrewTool:
    def __init__(self, fn, name):
        self.fn, self.name, self.description = fn, name, fn.__doc__

    def run(self, **kwargs):
        return self.fn(**kwargs)


def stand_in_crewai_tool(name):  # stands in for crewai.tools.tool("name")
    def deco(fn):
        assert fn.__doc__, "the real @tool also requires a docstring"
        return StandInCrewTool(fn, name)
    return deco


# ---- AutoGen (autogen-core) ----
class StandInCancellationToken:
    pass


class StandInAutoGenFunctionTool:  # stands in for autogen_core.tools.FunctionTool
    def __init__(self, func, description, name=None):
        self.func, self.description, self.name = func, description, name or func.__name__

    async def run_json(self, args, cancellation_token):
        assert isinstance(cancellation_token, StandInCancellationToken)
        return await _maybe_await(self.func(**args))


# ---- OpenAI Agents SDK ----
class StandInRunContext:  # stands in for agents.RunContextWrapper
    def __init__(self, context):
        self.context = context


class StandInAgentsFunctionTool:
    def __init__(self, fn):
        self.fn, self.name, self.description = fn, fn.__name__, fn.__doc__

    async def on_invoke_tool(self, ctx, input_json):
        assert isinstance(ctx, StandInRunContext)
        try:
            return await _maybe_await(self.fn(**json.loads(input_json)))
        except Exception as e:  # the SDK's default failure_error_function sends this text to the model
            return f"An error occurred while running the tool. Please try again. Error: {e}"


def stand_in_function_tool(fn):  # stands in for agents.function_tool used as a bare decorator
    return StandInAgentsFunctionTool(fn)


# ---- MCP Python SDK ----
class StandInToolError(Exception):
    pass


class StandInCallToolResult:
    def __init__(self, text, is_error=False):
        self.content, self.isError = [text], is_error


class StandInFastMCP:  # stands in for mcp.server.fastmcp.FastMCP
    def __init__(self, name):
        self.name, self.tools = name, {}

    def tool(self):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco

    async def call_tool(self, name, arguments):
        try:
            return await _maybe_await(self.tools[name](**arguments))
        except Exception as e:  # FastMCP raises ToolError with the original exception as the cause
            raise StandInToolError(f"Error executing tool {name}: {e}") from e


class StandInClientSession:  # stands in for mcp.ClientSession
    def __init__(self, server):
        self.server = server

    async def call_tool(self, name, arguments=None, *args, **kwargs):
        return StandInCallToolResult(str(await self.server.call_tool(name, arguments or {})))


@asynccontextmanager
async def stand_in_connect(server):  # stands in for mcp.shared.memory.create_connected_server_and_client_session
    yield StandInClientSession(server)
