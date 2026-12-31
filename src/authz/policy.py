"""
Cedar policy decisions: may this principal call this tool on this resource?

Default deny: a call is allowed only if some ``permit`` matches and no
``forbid`` does. Policies are validated against a schema when the engine is
built, so a typo such as ``resource.tenat`` fails at startup instead of
silently never matching.

Fail closed: Cedar skips a policy that errors while evaluating, which could let
a broken ``forbid`` stop protecting anything. This engine denies any request
whose evaluation produced an error.

Request shape:

- principal: ``Agent::"<sub>"`` with ``tenant`` and ``scopes`` from the verified
  token (``scopes`` is the effective set, so the scope hierarchy applies)
- action: ``Action::"<tool name>"``
- resource: ``<type>::"<id>"`` with the ``tenant`` that owns it
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import cedarpy

from .tokens import Principal


@dataclass(frozen=True)
class Resource:
    """The thing a tool acts on, with the tenant that owns it."""

    type: str
    id: str
    tenant: str


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    policies: tuple[str, ...] = ()  # @id of the policies that decided it
    errors: tuple[str, ...] = field(default=())


class PolicyEngine:
    """Evaluates Cedar policies. Build once at startup; ``decide`` per call."""

    def __init__(self, policies: str, schema: str) -> None:
        result = cedarpy.validate_policies(policies, schema)
        if not result.validation_passed:
            raise ValueError(
                "invalid Cedar policies: " + "; ".join(e.error for e in result.errors)
            )
        # Cedar names policies policy0, policy1, ...; report their @id instead.
        static = json.loads(cedarpy.policies_to_json_str(policies))["staticPolicies"]
        self._names = {
            pid: body.get("annotations", {}).get("id", pid)
            for pid, body in static.items()
        }
        self._policies = cedarpy.PolicySet.from_str(policies)
        self._schema = cedarpy.Schema.from_str(schema)

    def decide(
        self,
        principal: Principal,
        action: str,
        resource: Resource,
    ) -> PolicyDecision:
        entities = [
            {
                "uid": {"type": "Agent", "id": principal.subject},
                "attrs": {
                    "tenant": principal.tenant,
                    "scopes": sorted(principal.effective_scopes),
                },
                "parents": [],
            },
            {
                "uid": {"type": resource.type, "id": resource.id},
                "attrs": {"tenant": resource.tenant},
                "parents": [],
            },
        ]
        request = {
            "principal": {"type": "Agent", "id": principal.subject},
            "action": {"type": "Action", "id": action},
            "resource": {"type": resource.type, "id": resource.id},
            "context": {},
        }
        # A request that does not fit the schema (unknown action, wrong resource
        # type) comes back as NoDecision with an error, so it is denied below.
        result = cedarpy.is_authorized(
            request, self._policies, entities, schema=self._schema
        )
        errors = tuple(str(e) for e in result.diagnostics.errors)
        policies = tuple(self._names.get(p, p) for p in result.diagnostics.reasons)
        return PolicyDecision(result.allowed_without_errors, policies, errors)
