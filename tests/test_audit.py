"""Audit trail: failures are recorded, and callers cannot clear the trail."""

import time

import pytest

from src.audit import GENESIS_HASH, AuditEvent, AuditTrail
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


def _trail(n=3):
    audit = AuditTrail()
    for i in range(n):
        audit.record(AuditEvent(tool_name=f"t{i}", caller_id="a", arguments={"i": i}))
    return audit


def test_chain_links_each_event_to_the_one_before():
    audit = _trail()
    events = audit.get_events()
    assert events[0].prev_hash == GENESIS_HASH
    assert events[1].prev_hash == events[0].hash
    assert audit.head == events[-1].hash
    assert audit.verify() is None


def test_empty_trail_verifies():
    audit = AuditTrail()
    assert audit.head == GENESIS_HASH
    assert audit.verify() is None


def test_edited_event_is_detected():
    audit = _trail()
    audit.get_events()[1].arguments["i"] = 99
    assert audit.verify() == 1


def test_rehashed_edit_breaks_the_next_link():
    audit = _trail()
    event = audit.get_events()[1]
    event.permitted = False
    event.hash = event.compute_hash()
    assert audit.verify() == 2


def test_removed_or_reordered_event_is_detected():
    audit = _trail()
    audit._events.pop(1)
    assert audit.verify() == 1
    audit = _trail()
    audit._events[0], audit._events[1] = audit._events[1], audit._events[0]
    assert audit.verify() == 0


def test_truncated_tail_is_detected_against_head():
    audit = _trail()
    audit._events.pop()
    assert audit.verify() == 2


def test_non_json_result_is_hashed():
    audit = AuditTrail()
    audit.record(AuditEvent(tool_name="t", caller_id="a", arguments={}, result={1, 2}))
    assert audit.verify() is None


def test_relinking_the_next_event_is_detected():
    audit = _trail()
    edited, nxt = audit.get_events()[1], audit.get_events()[2]
    edited.permitted = False
    edited.hash = edited.compute_hash()
    nxt.prev_hash = edited.hash
    assert audit.verify() == 2


def test_rewriting_the_whole_tail_is_detected_against_head():
    audit = _trail()
    prev = audit.get_events()[0].hash
    for event in audit.get_events()[1:]:
        event.caller_id = "someone-else"
        event.prev_hash = prev
        event.hash = event.compute_hash()
        prev = event.hash
    assert audit.verify() == 3


def test_caller_changing_its_arguments_later_does_not_alter_the_record():
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(name="echo", description="echo", handler=lambda x: x, risk_level=RiskLevel.LOW)
    )
    audit = AuditTrail()
    args = {"x": {"nested": 1}}
    Guardrails(registry=registry, audit=audit).invoke("echo", args, "agent-1", set())
    args["x"]["nested"] = 2
    assert audit.get_events()[0].arguments == {"x": {"nested": 1}}
    assert audit.verify() is None
