"""Single-use approvals bound to the exact tool call."""

import pytest

from src.audit import AuditTrail
from src.authz import ApprovalError, ApprovalStore, call_fingerprint
from src.guardrails import Guardrails, GuardrailViolationError
from src.registry import RiskLevel, ToolDefinition, ToolRegistry

ARGS_A = {"deployment_id": "d-A", "reason": "error spike"}
ARGS_B = {"deployment_id": "d-B", "reason": "error spike"}


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _stack(store):
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="trigger_rollback",
            description="rollback",
            handler=lambda deployment_id, reason: {"rolled_back": deployment_id},
            risk_level=RiskLevel.HIGH,
        )
    )
    audit = AuditTrail()
    return Guardrails(registry=registry, audit=audit, approvals=store), audit


def _call(guardrails, args, approval_id=None, caller="agent-7", **kw):
    return guardrails.invoke(
        tool_name="trigger_rollback",
        arguments=args,
        caller_id=caller,
        caller_permissions=set(),
        approval_id=approval_id,
        **kw,
    )


class TestStore:
    def test_key_order_does_not_change_the_fingerprint(self):
        assert call_fingerprint("t", {"a": 1, "b": 2}) == call_fingerprint(
            "t", {"b": 2, "a": 1}
        )

    def test_self_approval_is_rejected(self):
        with pytest.raises(ValueError):
            ApprovalStore().approve("agent-7", "agent-7", "trigger_rollback", ARGS_A)

    def test_expired_approval_is_rejected(self):
        clock = Clock()
        store = ApprovalStore(ttl_seconds=60, clock=clock)
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        clock.t = 60
        with pytest.raises(ApprovalError, match="expired"):
            store.consume(aid, "agent-7", "trigger_rollback", ARGS_A)

    def test_failed_check_still_spends_the_approval(self):
        store = ApprovalStore()
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        with pytest.raises(ApprovalError):
            store.consume(aid, "agent-7", "trigger_rollback", ARGS_B)
        with pytest.raises(ApprovalError, match="already used"):
            store.consume(aid, "agent-7", "trigger_rollback", ARGS_A)


class TestGuardrails:
    def test_approved_call_runs_once_and_is_audited(self):
        store = ApprovalStore()
        guardrails, audit = _stack(store)
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        assert _call(guardrails, ARGS_A, aid) == {"rolled_back": "d-A"}
        event = audit.get_events()[-1]
        assert (event.approval_id, event.approved_by) == (aid, "alice")
        with pytest.raises(GuardrailViolationError, match="already used"):
            _call(guardrails, ARGS_A, aid)

    def test_approval_for_a_does_not_approve_b(self):
        store = ApprovalStore()
        guardrails, audit = _stack(store)
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        with pytest.raises(GuardrailViolationError, match="different arguments"):
            _call(guardrails, ARGS_B, aid)
        assert "Approval rejected" in audit.get_events()[-1].error

    def test_reordered_arguments_still_match(self):
        store = ApprovalStore()
        guardrails, _ = _stack(store)
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        reordered = {"reason": "error spike", "deployment_id": "d-A"}
        assert _call(guardrails, reordered, aid) == {"rolled_back": "d-A"}

    def test_approval_is_bound_to_the_caller(self):
        store = ApprovalStore()
        guardrails, _ = _stack(store)
        aid = store.approve("alice", "agent-7", "trigger_rollback", ARGS_A)
        with pytest.raises(GuardrailViolationError, match="different caller"):
            _call(guardrails, ARGS_A, aid, caller="agent-9")

    def test_missing_approval_is_rejected(self):
        guardrails, _ = _stack(ApprovalStore())
        with pytest.raises(GuardrailViolationError, match="approval required"):
            _call(guardrails, ARGS_A)

    def test_confirmed_flag_is_not_enough_when_approvals_are_on(self):
        guardrails, _ = _stack(ApprovalStore())
        with pytest.raises(GuardrailViolationError):
            _call(guardrails, ARGS_A, confirmed=True)

    def test_without_a_store_the_confirmed_flag_still_works(self):
        guardrails, _ = _stack(None)
        assert _call(guardrails, ARGS_A, confirmed=True) == {"rolled_back": "d-A"}
