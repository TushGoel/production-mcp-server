"""Audit trail: failures are recorded, and callers cannot clear the trail."""

import time

import pytest

from src.audit import AuditEvent, AuditTrail
from src.guardrails import Guardrails, ToolTimeoutError
from src.registry import RiskLevel, ToolDefinition, ToolRegistry


def test_get_events_returns_a_copy():
    audit = AuditTrail()
    audit.record(AuditEvent(tool_name="t", caller_id="a", arguments={}))
    audit.get_events().clear()
    assert len(audit) == 1


def test_timed_out_call_is_recorded_with_its_error():
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="slow_tool",
            description="sleeps",
            handler=lambda: time.sleep(0.5),
            risk_level=RiskLevel.LOW,
        )
    )
    audit = AuditTrail()
    guardrails = Guardrails(registry=registry, audit=audit)
    with pytest.raises(ToolTimeoutError):
        guardrails.invoke("slow_tool", {}, "agent-1", set(), timeout_seconds=0.05)
    event = audit.get_events()[-1]
    assert event.error and "exceeded timeout" in event.error
