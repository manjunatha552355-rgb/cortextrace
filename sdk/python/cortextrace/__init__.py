"""Cortextrace SDK: report events and ask the policy gate before an AI agent acts."""
from ._client import (
    ACTION_KINDS, AGENT_EVENT_TYPES, READ_ONLY_KINDS, ActionDenied, Cortextrace, GuardResult, ScanFailed, Secret, SecretDenied, default_data_dir,
    gen_ai_span, guard_outcome, parse_token_file, traceparent,
)
from .integrations import GuardedLangChainTool, GuardedMCPSession, anthropic_tool_results, openai_tool_messages

__version__ = "2.0.0.dev0"
__all__ = [
    "ACTION_KINDS", "AGENT_EVENT_TYPES", "READ_ONLY_KINDS", "ActionDenied", "Cortextrace", "GuardResult", "GuardedLangChainTool", "GuardedMCPSession", "ScanFailed", "Secret", "SecretDenied",
    "anthropic_tool_results", "default_data_dir", "gen_ai_span", "guard_outcome", "openai_tool_messages", "parse_token_file", "traceparent",
]
