"""
MCP server entry point.

Wires together the tool registry, guardrails, and audit trail into a
running MCP server. Agents connect via the MCP protocol and can only
invoke tools they are explicitly authorized for.
"""

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from .registry import ToolRegistry, ToolDefinition, RiskLevel
from .guardrails import (
    GuardrailViolationError,
    Guardrails,
    PermissionDeniedError,
    ToolTimeoutError,
)
from .audit import AuditTrail
from .tools.example_tools import (
    read_deployment_status,
    query_metrics,
    run_database_query,
    trigger_rollback,
)

# ── Infrastructure ────────────────────────────────────────────────────────────

audit = AuditTrail()
registry = ToolRegistry()

# Register tools with explicit permissions and risk classification
registry.register(ToolDefinition(
    name="read_deployment_status",
    description="Fetch the current health and status of a deployment by ID.",
    handler=read_deployment_status,
    required_permissions={"deployments:read"},
    risk_level=RiskLevel.LOW,
))

registry.register(ToolDefinition(
    name="query_metrics",
    description="Retrieve metric values for a given metric name and time window.",
    handler=query_metrics,
    required_permissions={"metrics:read"},
    risk_level=RiskLevel.LOW,
))

registry.register(ToolDefinition(
    name="run_database_query",
    description="Execute a read-only SELECT query against the database replica.",
    handler=run_database_query,
    required_permissions={"database:read"},
    risk_level=RiskLevel.MEDIUM,
))

registry.register(ToolDefinition(
    name="trigger_rollback",
    description="Initiate a deployment rollback. HIGH risk — requires explicit confirmation.",
    handler=trigger_rollback,
    required_permissions={"deployments:write", "deployments:rollback"},
    risk_level=RiskLevel.HIGH,
    requires_confirmation=True,
))

# ── Example caller identity (replace with your auth layer) ───────────────────
# In production: derive from the MCP session context, OAuth token, or workload identity.
CALLER_ID = "support-agent-v1"
CALLER_PERMISSIONS = {"deployments:read", "metrics:read", "database:read"}
# Note: deployments:write intentionally excluded — agent cannot trigger rollback

guardrails = Guardrails(registry=registry, audit=audit)

# ── MCP Server ────────────────────────────────────────────────────────────────

mcp = MCPServer("production-mcp-server")


def _invoke(tool_name: str, arguments: dict, **kwargs):
    """Run a call through the guardrails; tell the agent why a call was refused.

    MCP SDK 2.x hides the message of unexpected exceptions from the client,
    so guardrail refusals are re-raised as ToolError, whose message is sent.
    """
    try:
        return guardrails.invoke(
            tool_name=tool_name,
            arguments=arguments,
            caller_id=CALLER_ID,
            caller_permissions=CALLER_PERMISSIONS,
            **kwargs,
        )
    except (PermissionDeniedError, GuardrailViolationError, ToolTimeoutError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def deployment_status(deployment_id: str) -> dict:
    """Get deployment health and status."""
    return _invoke("read_deployment_status", {"deployment_id": deployment_id})


@mcp.tool()
def metrics(metric_name: str, window_minutes: int = 60) -> dict:
    """Retrieve metric values for analysis."""
    return _invoke("query_metrics", {"metric_name": metric_name, "window_minutes": window_minutes})


@mcp.tool()
def database_query(query: str, database: str = "readonly_replica") -> list:
    """Run a read-only database query."""
    return _invoke("run_database_query", {"query": query, "database": database})


@mcp.tool()
def rollback_deployment(deployment_id: str, reason: str, confirmed: bool = False) -> dict:
    """Initiate a deployment rollback. HIGH risk — requires confirmed=True.

    Note: CALLER_PERMISSIONS above intentionally excludes deployments:write
    and deployments:rollback, so this support-agent identity is denied at the
    permission layer regardless of `confirmed`. The endpoint is real and
    reachable via MCP; this example caller just isn't authorized to use it.
    """
    return _invoke(
        "trigger_rollback",
        {"deployment_id": deployment_id, "reason": reason},
        confirmed=confirmed,
    )


if __name__ == "__main__":
    mcp.run()
