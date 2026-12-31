"""Per-call cost of each guardrail layer.

Run: python benchmarks/bench_invoke.py [iterations]

Prints the median and p95 time per call in microseconds. Numbers depend on
the machine; compare rows with each other, not with other machines.
"""

import logging
import math
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.audit import AuditEvent, AuditTrail  # noqa: E402
from src.authz import TokenIssuer, TokenVerifier  # noqa: E402
from src.authz.approvals import ApprovalStore  # noqa: E402
from src.authz.policy import PolicyEngine, Resource  # noqa: E402
from src.guardrails import Guardrails  # noqa: E402
from src.registry import RiskLevel, ToolDefinition, ToolRegistry  # noqa: E402

POLICIES = Path(__file__).resolve().parent.parent / "policies"
KEY = b"k" * 32
TOOL = "read_deployment_status"
ARGS = {"deployment_id": "d-1"}
PERMS = {"deployments:read"}


def handler(deployment_id: str) -> dict:
    return {"deployment_id": deployment_id, "status": "healthy"}


def registry(risk: RiskLevel = RiskLevel.LOW) -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(
        ToolDefinition(
            name=TOOL,
            description="read a deployment",
            handler=handler,
            required_permissions=PERMS,
            risk_level=risk,
        )
    )
    return reg


def measure(fn, iterations: int) -> tuple[float, float]:
    for _ in range(min(200, iterations)):  # warm-up
        fn()
    samples = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - start) / 1000)
    samples.sort()
    return statistics.median(samples), samples[math.ceil(0.95 * len(samples)) - 1]


def main(iterations: int) -> None:
    logging.disable(logging.CRITICAL)  # measure the checks, not log formatting

    verifier = TokenVerifier(KEY, "bench", "mcp", known_scopes=PERMS)
    token = TokenIssuer(KEY, "bench").issue(
        "agent-1", "acme", PERMS, "mcp", "run-1", ttl_seconds=900
    )
    principal = verifier.verify(token)
    resource = Resource("Deployment", "d-1", "acme")
    engine = PolicyEngine(
        (POLICIES / "agent.cedar").read_text(), (POLICIES / "agent.cedarschema").read_text()
    )

    plain = Guardrails(registry=registry(), audit=AuditTrail())
    with_policy = Guardrails(registry=registry(), audit=AuditTrail(), policy=engine)
    store = ApprovalStore()
    with_approval = Guardrails(
        registry=registry(RiskLevel.HIGH), audit=AuditTrail(), approvals=store
    )
    trail = AuditTrail()

    def approved_call():
        approval_id = store.approve("human-1", "agent-1", TOOL, ARGS)
        with_approval.invoke(TOOL, ARGS, "agent-1", PERMS, approval_id=approval_id)

    full_store = ApprovalStore()
    full = Guardrails(
        registry=registry(RiskLevel.HIGH), audit=AuditTrail(), policy=engine, approvals=full_store
    )

    def every_layer():
        caller = verifier.verify(token)
        approval_id = full_store.approve("human-1", "agent-1", TOOL, ARGS)
        full.invoke(
            TOOL,
            ARGS,
            "agent-1",
            PERMS,
            principal=caller,
            resource=resource,
            approval_id=approval_id,
        )

    rows = [
        ("handler called directly (baseline)", lambda: handler(**ARGS)),
        ("audit record (SHA-256 chain)", lambda: trail.record(AuditEvent(TOOL, "agent-1", ARGS))),
        ("token verify (HS256 JWT)", lambda: verifier.verify(token)),
        ("Cedar decision", lambda: engine.decide(principal, TOOL, resource)),
        (
            "invoke: permissions + args + timeout thread + audit",
            lambda: plain.invoke(TOOL, ARGS, "agent-1", PERMS),
        ),
        (
            "invoke + Cedar policy",
            lambda: with_policy.invoke(
                TOOL, ARGS, "agent-1", PERMS, principal=principal, resource=resource
            ),
        ),
        ("invoke + approve and consume an approval", approved_call),
        ("every layer: token + Cedar + approval + audit", every_layer),
    ]
    print(f"Python {sys.version.split()[0]}, {iterations} calls per row, microseconds per call\n")
    print(f"{'layer':<54}{'median':>9}{'p95':>9}")
    for name, fn in rows:
        median, p95 = measure(fn, iterations)
        print(f"{name:<54}{median:>9.1f}{p95:>9.1f}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 2000)
