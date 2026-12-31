"""The MCP entry point: refusals reach the agent with their reason."""

import asyncio

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from src import server


def test_allowed_call_returns_the_tool_result():
    assert server.deployment_status("d-1")["status"] == "healthy"


def test_refusal_is_sent_to_the_agent_with_its_reason():
    with pytest.raises(ToolError, match="lacks permissions"):
        server.rollback_deployment("d-1", "bad deploy", confirmed=True)


def test_blocked_argument_is_sent_with_its_reason():
    with pytest.raises(ToolError, match="(?i)blocked|not allowed|destructive"):
        server.database_query("DROP TABLE users")


def test_tools_are_listed_over_mcp():
    names = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert names == {"deployment_status", "metrics", "database_query", "rollback_deployment"}
