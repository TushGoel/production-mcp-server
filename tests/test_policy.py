"""Cedar policy decisions and the policy layer in Guardrails."""

from pathlib import Path

import pytest

from src.audit import AuditTrail
from src.authz import TokenIssuer, TokenVerifier
from src.authz.policy import PolicyEngine, Resource
from src.authz.tokens import Principal
from src.guardrails import Guardrails, PermissionDeniedError
from src.registry import RiskLevel, ToolDefinition, ToolRegistry

POLICIES = (Path(__file__).parent.parent / "policies" / "agent.cedar").read_text()
SCHEMA = (Path(__file__).parent.parent / "policies" / "agent.cedarschema").read_text()
ACME_DEPLOYMENT = Resource("Deployment", "d-1", "acme")


def _principal(tenant="acme", scopes=("deployments:read",)):
    s = frozenset(scopes)
    return Principal("agent-7", tenant, s, s, "run-1", "j1", 0)


@pytest.fixture(scope="module")
def engine():
    return PolicyEngine(POLICIES, SCHEMA)


class TestDecisions:
    def test_allows_read_in_own_tenant(self, engine):
        d = engine.decide(_principal(), "read_deployment_status", ACME_DEPLOYMENT)
        assert d.allowed
        assert d.policies == ("read-deployments-in-own-tenant",)

    def test_forbids_other_tenant_even_with_scope(self, engine):
        d = engine.decide(
            _principal(),
            "read_deployment_status",
            Resource("Deployment", "d-9", "globex"),
        )
        assert not d.allowed
        assert d.policies == ("never-cross-tenant",)

    def test_denies_without_the_scope(self, engine):
        d = engine.decide(
            _principal(scopes=()), "read_deployment_status", ACME_DEPLOYMENT
        )
        assert not d.allowed

    def test_default_deny_when_no_policy_permits(self, engine):
        d = engine.decide(
            _principal(scopes=("database:read",)),
            "run_database_query",
            Resource("Database", "db-1", "acme"),
        )
        assert (d.allowed, d.policies, d.errors) == (False, (), ())

    def test_unknown_action_is_denied(self, engine):
        d = engine.decide(_principal(), "delete_everything", ACME_DEPLOYMENT)
        assert not d.allowed
        assert d.errors

    def test_wrong_resource_type_is_denied(self, engine):
        d = engine.decide(
            _principal(), "read_deployment_status", Resource("Metric", "m-1", "acme")
        )
        assert not d.allowed

    def test_scope_hierarchy_from_the_token_applies(self, engine):
        key, iss, aud = b"k" * 32, "https://auth.example.com", "https://mcp.example.com"
        token = TokenIssuer(key, iss).issue(
            "agent-7", "acme", ["deployments:write"], aud, "run-1", now=1_800_000_000
        )
        verifier = TokenVerifier(
            key,
            iss,
            aud,
            {"deployments:read", "deployments:write"},
            scope_implies={"deployments:write": ["deployments:read"]},
        )
        p = verifier.verify(token, now=1_800_000_010)
        assert engine.decide(p, "read_deployment_status", ACME_DEPLOYMENT).allowed


class TestFailClosed:
    def test_policy_typo_fails_at_startup(self):
        with pytest.raises(ValueError, match="tenat"):
            PolicyEngine(POLICIES.replace("resource.tenant", "resource.tenat"), SCHEMA)

    def test_forbid_that_errors_still_denies(self):
        # Cedar skips a policy that errors at runtime, so on its own this request
        # would be allowed by the permit. The engine denies any errored evaluation.
        broken = POLICIES + (
            '\n@id("broken-forbid")\n'
            "forbid (principal, action, resource) when { 9223372036854775807 + 1 > 0 };\n"
        )
        d = PolicyEngine(broken, SCHEMA).decide(
            _principal(), "read_deployment_status", ACME_DEPLOYMENT
        )
        assert not d.allowed
        assert "overflow" in d.errors[0]


def _guardrails(engine):
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="read_deployment_status",
            description="status",
            handler=lambda deployment_id: {"id": deployment_id, "status": "healthy"},
            required_permissions={"deployments:read"},
            risk_level=RiskLevel.LOW,
        )
    )
    audit = AuditTrail()
    return Guardrails(registry=registry, audit=audit, policy=engine), audit


class TestGuardrailsPolicyLayer:
    def _call(self, guardrails, **kwargs):
        return guardrails.invoke(
            tool_name="read_deployment_status",
            arguments={"deployment_id": "d-1"},
            caller_id="agent-7",
            caller_permissions={"deployments:read"},
            **kwargs,
        )

    def test_allowed_call_runs(self, engine):
        guardrails, _ = _guardrails(engine)
        result = self._call(
            guardrails, principal=_principal(), resource=ACME_DEPLOYMENT
        )
        assert result["status"] == "healthy"

    def test_cross_tenant_call_is_blocked_and_audited(self, engine):
        guardrails, audit = _guardrails(engine)
        with pytest.raises(PermissionDeniedError):
            self._call(
                guardrails,
                principal=_principal(),
                resource=Resource("Deployment", "d-9", "globex"),
            )
        event = audit.get_events()[-1]
        assert not event.permitted
        assert "never-cross-tenant" in event.error

    def test_missing_principal_or_resource_is_denied(self, engine):
        guardrails, _ = _guardrails(engine)
        with pytest.raises(PermissionDeniedError):
            self._call(guardrails, resource=ACME_DEPLOYMENT)
        with pytest.raises(PermissionDeniedError):
            self._call(guardrails, principal=_principal())
