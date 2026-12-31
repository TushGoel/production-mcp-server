# production-mcp-server

![CI](https://github.com/TushGoel/production-mcp-server/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-120%20passing-brightgreen)

An MCP (Model Context Protocol) server that puts permission checks, optional token verification and Cedar policies, a confirmation gate for high-risk tools, argument checks, timeouts and a hash-chained audit log in front of every tool call.

Most MCP examples show how to *connect* tools to agents. This repo shows the controls around each call: who the caller is, what it may touch, what needs confirmation, and what was recorded.

## Quick start

```bash
pip install -e ".[dev]"
python examples/basic_usage.py
pytest tests/ -q
```

Output of the example (timings vary; the audit log line goes to stderr and is not shown):

```
=== Permitted invocations ===
Deployment status: {'deployment_id': 'deploy-abc123', 'status': 'healthy', 'last_updated': '2026-08-26T12:00:00Z'}
Metrics: {'metric': 'error_rate', 'window_minutes': 30, 'value': 42.0, 'unit': 'Count'}

=== Denied invocation (missing permission) ===
Blocked: Caller 'restricted-agent' lacks permissions {'metrics:read'} for tool 'metrics'

=== Audit trail ===
Total events: 3
Denied requests: 1
Hash chain intact: True
  ✓ [support-agent] deployment_status (0.8ms)
  ✓ [support-agent] metrics (0.1ms)
  ✗ [restricted-agent] metrics (0.0ms)
```

---

## The Problem → Solution → Impact

| | |
|---|---|
| **Problem** | Agents need tool access to be useful, but without controls they call tools they shouldn't, nobody can reconstruct what they did, and permission errors get swallowed. |
| **Solution** | A layer between every agent and every tool: verified identity, permission and policy checks, single-use approvals for high-risk calls, and an audit record of every call. |
| **Impact** | Every call passes the same checks and is recorded, including denials and their reason. |

---

## System Design

```mermaid
graph TD
    A[🤖 AI Agent] -->|MCP request| T{Token check<br/>src/authz · caller wires it in}
    T -->|verified principal| R{Registered tool?}
    R -->|yes| C{1 · Permission check}
    C -->|ok| P{1b · Cedar policy<br/>optional · default deny}
    P -->|allowed| E{2 · HIGH risk?<br/>approval for this exact call}
    E -->|approved, or not HIGH| G{3 · Argument checks}
    G -->|ok| I[✅ 4 · Handler runs with timeout]
    I --> K[📋 Audit trail<br/>hash-chained · verify]

    T -.->|invalid token · 401<br/>unknown scope · 403| T1[❌ WWW-Authenticate challenge]
    R -.->|unknown tool| X[❌ Denied<br/>reason sent to the agent<br/>and recorded in the audit trail]
    C -.->|missing permission| X
    P -.->|no permit · forbid · eval error| X
    E -.->|missing · spent · expired ·<br/>different caller or arguments| X
    G -.->|.. in path · destructive SQL keyword| X
    I -.->|timeout| X
```

`server.py` runs with a static example identity and no policy engine. Token verification and Cedar are library pieces in `src/authz`; see [Integrating Your Auth Layer](#integrating-your-auth-layer) to wire them in.

---

## Layer Breakdown

| Layer | What It Does | Why It Matters |
|-------|-------------|----------------|
| **Token Verification** (library, caller wires it in) | Verifies the bearer token: signature (JWKS, RS256/ES256), audience = this server, issuer, 15-minute maximum lifetime | The server decides who the caller is; a token issued for another service is rejected |
| **Tool Registry** | Stores name, description, required permissions, and risk level for every tool | Single source of truth — no tool runs without being registered |
| **Permission Enforcement** | Checks caller permissions against tool requirements before execution | Agents can only call tools they are explicitly authorized for |
| **Cedar Policy** (optional: `Guardrails(policy=engine)`) | Per-tenant, per-resource rules; default deny, schema-checked at startup, fails closed | A valid scope is not enough: the agent may only touch resources its policy allows |
| **Blast-Radius Guard** | HIGH risk tools need a single-use approval for this exact call (with `Guardrails(approvals=store)`), or `confirmed=True` without a store | An agent cannot approve its own destructive call, and one approval cannot be reused for a different one |
| **Argument Checks** | Blocks `..` in a `path` argument and the keywords `drop table`, `delete from`, `truncate` in a `query` argument | A denylist example, not SQL-injection protection; use a read-only database role for real enforcement |
| **Execution Timeout** | Bounds how long a permitted handler can run | A hung tool cannot stall the agent loop |
| **Audit Trail** | Append-only, hash-chained, in-process log of every invocation, permitted or denied | Every call can be traced, including why it was denied; `verify()` shows whether any record was edited, removed or reordered |

## Architecture

```
Agent (Claude / any LLM)
        │
        ▼ MCP Protocol
┌─────────────────────────────┐
│        MCP Server           │
│  ┌──────────────────────┐   │
│  │   Token Verification │   │  ← signature, audience, issuer, expiry → Principal
│  └──────────┬───────────┘   │
│             │               │
│  ┌──────────▼───────────┐   │
│  │    Guardrail Layer   │   │  ← permission check → Cedar policy → approval check → arg validation → timeout
│  └──────────┬───────────┘   │
│             │               │
│  ┌──────────▼───────────┐   │
│  │    Tool Registry     │   │  ← name, description, required_permissions, risk_level
│  └──────────┬───────────┘   │
│             │               │
│  ┌──────────▼───────────┐   │
│  │    Tool Handlers     │   │  ← plain Python functions, no security logic here
│  └──────────────────────┘   │
│             │               │
│  ┌──────────▼───────────┐   │
│  │     Audit Trail      │   │  ← every invocation logged and hash-chained, permitted or denied
│  └──────────────────────┘   │
└─────────────────────────────┘
```

## Key Patterns

### 1. Governed Tool Access

Every tool is registered with explicit permission requirements:

```python
registry.register(ToolDefinition(
    name="trigger_rollback",
    description="Initiate a deployment rollback.",
    handler=trigger_rollback,
    required_permissions={"deployments:write", "deployments:rollback"},
    risk_level=RiskLevel.HIGH,
    requires_confirmation=True,  # blast-radius guard
))
```

### 2. Permission Enforcement

The guardrail layer checks permissions before any handler runs:

```python
# Agent tries to trigger rollback but lacks deployments:write
guardrails.invoke(
    tool_name="trigger_rollback",
    arguments={"deployment_id": "d-123", "reason": "high error rate"},
    caller_id="monitoring-agent",
    caller_permissions={"deployments:read"},  # missing write permission
)
# → PermissionDeniedError: Caller 'monitoring-agent' lacks permissions
#   {'deployments:write', 'deployments:rollback'} for tool 'trigger_rollback'
```

### 3. Blast-Radius Controls and Approvals

HIGH risk tools never run on the agent's word alone. With an `ApprovalStore`, a separate approver approves one specific call, and the approval is checked against that exact call:

```python
from src.authz import ApprovalStore

approvals = ApprovalStore()                    # approvals expire after 10 minutes
guardrails = Guardrails(registry=registry, audit=audit, approvals=approvals)

# The approval channel (chat, ticket, review UI) calls approve() for one call
aid = approvals.approve(approver="alice", caller="support-agent-v1",
                        tool_name="trigger_rollback",
                        arguments={"deployment_id": "d-A", "reason": "error spike"})

guardrails.invoke("trigger_rollback", {"deployment_id": "d-A", "reason": "error spike"},
                  caller_id="support-agent-v1", caller_permissions=perms, approval_id=aid)  # runs

guardrails.invoke("trigger_rollback", {"deployment_id": "d-B", "reason": "error spike"},
                  caller_id="support-agent-v1", caller_permissions=perms, approval_id=aid)
# → GuardrailViolationError: ... unknown or already used approval
```

- **Bound to the call:** the approval stores a SHA-256 fingerprint of the tool name and arguments (key order does not matter). Approving deployment A does not approve deployment B.
- **Single use:** the approval is spent on its first check, even if that check fails.
- **No self-approval:** the approver must differ from the caller.
- **Audited:** the record of the call includes `approval_id` and `approved_by`.

Without an `ApprovalStore`, the older `confirmed=True` flag is used. It blocks accidents, but any caller can set it.

### 4. Argument Checks

Two simple checks run before any tool handler (tool names below are illustrative; the tool must be registered):

```python
# ".." in an argument named path — blocked
guardrails.invoke("read_file", {"path": "../../etc/passwd"}, ...)
# → GuardrailViolationError: Path traversal detected

# "drop table", "delete from" or "truncate" in an argument named query — blocked
guardrails.invoke("run_database_query", {"query": "DROP TABLE users"}, ...)
# → GuardrailViolationError: Destructive SQL pattern detected
```

This is a keyword denylist, not SQL-injection protection: `UPDATE …` or `DROP  TABLE` (two spaces) pass. For real enforcement, give the tool a read-only database role.

### 5. Structured Audit Trail

Every invocation — permitted or denied — is recorded:

```python
# After some invocations
events = audit.get_events()
print(events[0].to_json())
# {
#   "tool_name": "read_deployment_status",
#   "caller_id": "support-agent-v1",
#   "arguments": {"deployment_id": "d-abc"},
#   "result": "{'status': 'healthy', ...}",
#   "permitted": true,
#   "timestamp": "2026-08-26T14:30:00+00:00",
#   "duration_ms": 12.4,
#   "approval_id": null,
#   "approved_by": null,
#   "prev_hash": "0000…0000",
#   "hash": "9f2c…41ab"
# }

print(f"Denied requests: {audit.denied_count()}")
print(audit.verify())  # None when the chain is intact, else the index of the first bad event
checkpoint = audit.head  # store outside the process to detect events cut off the end
```

## Cost per call

`python benchmarks/bench_invoke.py` times each layer. One run, Python 3.12, 5,000 calls per row:

| Layer | Median (µs) | p95 (µs) |
|---|---:|---:|
| Handler called directly (baseline) | 0.2 | 0.2 |
| Audit record (SHA-256 chain) | 16 | 19 |
| Token verify (HS256 JWT) | 38 | 43 |
| Cedar decision | 46 | 51 |
| `invoke`: permissions, argument checks, timeout thread, audit | 56 | 70 |
| `invoke` + Cedar policy | 110 | 150 |
| `invoke` + approve and consume an approval | 71 | 119 |
| **Every layer: token, Cedar, approval, audit** | **201** | **287** |

With every layer on, a call costs about 0.2 ms before the tool runs, small next to a tool that makes a network call. The timeout thread is the largest fixed cost inside `invoke`. Numbers vary by machine; compare rows with each other.

## Project Structure

```
production-mcp-server/
├── src/
│   ├── server.py          # MCP server entry point — tool registration + MCPServer wiring
│   ├── registry.py        # Tool registry — metadata, permissions, risk classification
│   ├── guardrails.py      # Guardrail layer — layered checks on every invocation
│   ├── audit.py           # Structured audit trail — append-only, hash-chained
│   ├── authz/
│   │   ├── tokens.py      # Token verification (JWKS / HS256), scope hierarchy, WWW-Authenticate
│   │   ├── policy.py      # Cedar policy engine — default deny, fail closed
│   │   └── approvals.py   # Single-use approvals bound to the exact call
│   └── tools/
│       └── example_tools.py  # Example handlers — swap with your real data sources
├── policies/
│   ├── agent.cedar           # Example policies: per tenant and resource
│   └── agent.cedarschema     # Types the policies are validated against
├── tests/
│   ├── test_guardrails.py    # Permission enforcement, blast-radius, input validation
│   ├── test_registry.py      # Tool registration and lookup
│   ├── test_tokens.py        # Token claims, expiry, audience, issuer
│   ├── test_jwks.py          # JWKS keys, rotation, algorithm pinning, scope hierarchy
│   ├── test_policy.py        # Cedar decisions and the policy layer
│   ├── test_audit.py         # Audit copies, timeout records, hash chain
│   └── test_approvals.py     # Approvals: exact call, single use, expiry, no self-approval
├── examples/
│   └── basic_usage.py        # Standalone usage without the MCP server
├── benchmarks/
│   └── bench_invoke.py       # Per-call cost of each layer
├── .github/workflows/        # CI (tests, example, benchmark smoke run) and CodeQL
├── SECURITY.md               # Threat model and design principles
├── CHANGELOG.md              # Release notes
├── LICENSE
└── pyproject.toml
```

## Installation

```bash
pip install -e ".[dev]"
```

## Running the Server

```bash
python -m src.server
```

Connect any MCP-compatible client (Claude Desktop, Claude Code, etc.) to the server.

## Running Tests

```bash
pytest tests/ -v
```

## Extending

### Adding a New Tool

1. Write the handler function in `src/tools/`:
```python
PUBLIC_CONFIG = {"region": "us-east-1", "log_level": "INFO"}  # only values safe to show an agent

def read_config(config_key: str) -> str:
    return PUBLIC_CONFIG.get(config_key, "not_found")
```

2. Register it with permissions and risk level:
```python
registry.register(ToolDefinition(
    name="read_config",
    description="Read a configuration value by key.",
    handler=read_config,
    required_permissions={"config:read"},
    risk_level=RiskLevel.LOW,
))
```

3. Expose it on the MCP server (`MCPServer`, MCP Python SDK 2.x) through the `_invoke` helper in `server.py`, which sends the refusal reason back to the agent:
```python
@mcp.tool()
def config(config_key: str) -> str:
    return _invoke("read_config", {"config_key": config_key})
```

The guardrail and audit layers apply automatically — no changes needed there.

### Integrating Your Auth Layer

Replace the static `CALLER_ID` / `CALLER_PERMISSIONS` in `server.py` with verified tokens from `src/authz`. The checks follow the MCP authorization spec (2026-07-28): the token must name this server as its audience, invalid or expired tokens get a 401, and missing scopes get a 403 that lists every scope the operation needs.

```python
from src.authz import JwksKeySource, TokenError, TokenVerifier, https_jwks_fetcher, www_authenticate

PRM = "https://mcp.example.com/.well-known/oauth-protected-resource"

verifier = TokenVerifier(
    JwksKeySource(https_jwks_fetcher("https://auth.example.com/.well-known/jwks.json")),
    issuer="https://auth.example.com",
    audience="https://mcp.example.com",          # this server's canonical URI
    known_scopes={"deployments:read", "deployments:write"},
    scope_implies={"deployments:write": ["deployments:read"]},
)

def authorize(bearer_token: str, needed: set[str]):
    try:
        principal = verifier.verify(bearer_token)
        principal.require_scopes(needed)
        return principal
    except TokenError as err:
        # Send err.http_status with this header value.
        raise HTTPError(err.http_status, www_authenticate(PRM, err))
```

Key handling:

- **JWKS (RS256/ES256):** the key is chosen by the token's `kid`, and the token's `alg` must match that key, so a token cannot switch to a weaker algorithm. An unknown `kid` triggers one refresh to pick up a rotated key, at most once per `min_refresh_seconds` (default 300). If the refresh fails, the previous keys stay in use and the unknown key is rejected.
- **HS256 with a local key:** for the demo and tests only.
- **Scope hierarchy:** `scope_implies` lets a broader scope satisfy the narrower ones it covers. `Principal.scopes` keeps what the token granted; checks use `Principal.effective_scopes`.

`HTTPError` above stands for whatever your HTTP framework uses to return a status and header.

### Policy: what may this agent touch?

A verified token says who is calling. A Cedar policy decides what that caller may do, per tenant and resource. `policies/agent.cedar` holds the rules and `policies/agent.cedarschema` the types they are checked against.

```cedar
@id("read-deployments-in-own-tenant")
permit (principal is Agent, action == Action::"read_deployment_status", resource is Deployment)
when { principal.scopes.contains("deployments:read") };

@id("never-cross-tenant")
forbid (principal, action, resource)
when { principal.tenant != resource.tenant };
```

```python
from pathlib import Path
from src.authz import PolicyEngine, Resource

engine = PolicyEngine(Path("policies/agent.cedar").read_text(), Path("policies/agent.cedarschema").read_text())
guardrails = Guardrails(registry=registry, audit=audit, policy=engine)

guardrails.invoke(
    tool_name="read_deployment_status",
    arguments={"deployment_id": "d-1"},
    caller_id=principal.subject,
    caller_permissions=set(principal.effective_scopes),
    principal=principal,                                  # from TokenVerifier.verify
    resource=Resource("Deployment", "d-1", tenant="acme"), # owner looked up server-side
)
```

Behaviour:

- **Default deny.** A call runs only if a `permit` matches and no `forbid` does. `run_database_query` has no permit in the example policy, so it is refused.
- **Checked at startup.** Policies are validated against the schema when the engine is built; a typo such as `resource.tenat` raises instead of silently never matching.
- **Fail closed.** Cedar skips a policy that errors while evaluating, which would let a broken `forbid` stop protecting anything. The engine denies any request whose evaluation produced an error.
- **Audited.** A denied call is recorded with the `@id` of the `forbid` policy that denied it, or `no permit matched`.
- **The resource's tenant comes from the server**, never from the agent's arguments. The policy is only as good as that lookup.

## Design Decisions & Trade-offs

### 1. Why these layers — and why in this order

The guardrail layers run in this sequence: **permission check → Cedar policy (if configured) → approval check for HIGH risk tools → argument checks → execution timeout**. The rule behind the order: decide whether the caller is allowed before touching its untrusted input.

**Permission check first:** a set difference between the tool's required permissions and the caller's. If anything is missing, reject before looking at the arguments.

**Cedar policy next (if configured):** decides whether this principal may call this tool on this resource, per tenant. Default deny; any evaluation error denies.

**Blast-radius guard third:** if the operation is HIGH risk and has no valid approval for this exact call, reject before any argument parsing. `ToolDefinition.__post_init__` forces `requires_confirmation=True` whenever `risk_level` is HIGH, so this isn't a flag a caller can forget to set — it's enforced at construction time.

**Argument checks fourth:** they only run on requests that have already passed the authorization checks. Running them first would process potentially adversarial input before deciding whether the caller is even permitted.

**Execution timeout last:** Once a call is authorized and validated, it still needs a bound on how long it can run — a hung handler shouldn't hang the caller indefinitely. This layer wraps the actual handler invocation; the timeout thread is not killed on expiry (Python has no safe way to do that), so a handler that ignores the timeout keeps running in the background — the caller gets its error back, the process doesn't leak indefinitely for tools that respect cancellation.

**Inverting this order** (validate args first, check permissions last) means you're parsing `../../etc/passwd` before you've determined whether the caller can even call the tool. Authorization decisions come first; inspecting untrusted input comes after.

---

### 2. Why `confirmed=False` is the default for HIGH risk tools

The blast-radius guard requires `confirmed=True` to execute HIGH risk operations. The default is `False` — callers must explicitly pass `confirmed=True`.

**Why not the reverse (default=True, override to False)?** Because defaults get inherited. If a caller copies a code pattern and forgets to handle the confirmation, the default should be safe (blocked), not unsafe (executed). Opt-in risk means accidental omissions fail closed.

This mirrors the principle behind IAM deny-by-default: absence of explicit allowance is a denial.

---

### 3. Rate limiting — where it belongs and why

Rate limiting is intentionally not implemented in this layer. The correct placement depends on your deployment pattern:

| Deployment | Rate limit placement |
|-----------|---------------------|
| Single agent, one MCP server | In the LLM gateway (upstream) — limit by model tokens/min |
| Multiple agents, shared MCP server | In the MCP server — limit by caller_id |
| Multi-tenant | At the API gateway in front of the MCP server — limit by tenant |

For a shared MCP server with multiple agents, one pattern is a sliding-window counter per `caller_id`:

```python
from collections import defaultdict
import time

class RateLimiter:
    def __init__(self, calls_per_minute: int = 60):
        self._buckets: dict[str, list[float]] = defaultdict(list)
        self._limit = calls_per_minute
        self._window = 60.0

    def check(self, caller_id: str) -> bool:
        now = time.monotonic()
        bucket = self._buckets[caller_id]
        # Evict calls outside the window
        self._buckets[caller_id] = [t for t in bucket if now - t < self._window]
        if len(self._buckets[caller_id]) >= self._limit:
            return False  # rate limited
        self._buckets[caller_id].append(now)
        return True
```

**Why a sliding window over a fixed window:** fixed windows allow 2× the configured rate at window boundaries (a burst at the end of one window plus a burst at the start of the next). A sliding window counts the last 60 seconds from now, so that double burst cannot happen. For agentic systems where tool calls can cascade, burst control matters more than for human-driven APIs.

---

### 4. Why the audit log is append-only and hash-chained

Every invocation — permitted or denied, including timeouts — is written to an append-only log. There is no delete method, and `get_events()` returns a new list, so callers cannot clear the trail.

Each event also stores `prev_hash`, the hash of the event before it, and `hash`, a SHA-256 over all of its own fields including `prev_hash`. `verify()` walks the chain and returns the index of the first event that no longer matches, so an edited, removed or reordered record shows up. Rewriting every event after an edit produces a valid-looking chain with a different `head`, which is why `head` should be stored somewhere the process cannot write.

**Why:** audit trails are for incident reviews. A log that can be changed without trace is not evidence.

**Limits:** the chain shows that a record changed; it does not stop the change. The log is in-process and lost on restart. For durable evidence, ship events to write-once storage (for example S3 Object Lock in compliance mode) and keep `head` checkpoints there.

---

### 5. Why MCP — not a custom protocol

MCP is an open protocol (published by Anthropic, 2024). Building a custom protocol has two costs:

1. **Client compatibility:** Every LLM client would need a custom integration. MCP-compatible clients (Claude Desktop, Claude Code, any MCP SDK) work out of the box.
2. **Security review surface:** Protocol parsing is an attack surface. Inheriting a reviewed, published protocol is safer than reviewing your own.

The guardrail, audit, and registry layers here are application-level logic on top of MCP — they're independent of the protocol choice and would work equally well over gRPC or REST.

---

### 6. Human-in-the-loop is a design constraint, not a feature flag

The most important principle in this system: **the agent never takes an irreversible action without an explicit confirmation gate.** This is not implemented as a prompt instruction ("please ask before deleting"). It's enforced in the server's guardrail layer — the MCP gateway will not execute a HIGH-risk, irreversible operation without `confirmed=True`. With an `ApprovalStore`, the gate is a single-use approval for that exact call, issued by someone other than the caller. Connecting `approve()` to the channel your approvers use (chat, ticket, review UI) is the integration work left to a deployment.

Why this matters: LLMs can be confidently wrong. A well-designed agentic system doesn't trust the model's judgment on irreversible actions — it requires an explicit confirmation gate before proceeding. The blast-radius guard enforces this principle in code; who sits behind `approve()` is the deployment's choice.

**What "irreversible" means in practice:**
- Production rollbacks affecting more than N deployments
- Any write to a dataset the agent hasn't operated on before
- Deletions of any kind
- Actions that affect external parties (posting to ticketing systems, sending notifications)

All of these should be HIGH risk, `requires_confirmation=True` in your tool registry. No exceptions.

## Why This Matters

AI agents operating with tool access in production need the same controls as any privileged service: least-privilege authorization, input validation, blast-radius limits, and a complete audit trail. This repo is a reference implementation of those patterns using the MCP protocol.

## License

MIT

---

## Part of the Agentic Infrastructure Stack

| Repo | What it is |
|------|-----------|
| **[production-mcp-server](https://github.com/TushGoel/production-mcp-server)** | ← You are here: Identity, Cedar policy, single-use approvals and a hash-chained audit log around MCP tool calls (Python) |
| **[agent-eval-framework](https://github.com/TushGoel/agent-eval-framework)** | Agent evaluation: accuracy, baseline regression checks, CI gate (Python) |
| **[agent-observability](https://github.com/TushGoel/agent-observability)** | Per-run record of model calls, tool calls, eval scores and estimated cost (Python) |
| **[agent-sop-framework](https://github.com/TushGoel/agent-sop-framework)** | Define and run Standard Operating Procedures for AI agents (Python) |
| **[llm-orchestration](https://github.com/TushGoel/llm-orchestration)** | LLM gateway: failover and round-robin routing, similarity cache, RAG injection (Python) |
| **[rag-patterns](https://github.com/TushGoel/rag-patterns)** | Retrieval: multimodal ingestion, chunking, hybrid search, role-filtered retrieval, evaluation (Python) |
| **[iam-policy-scanner](https://github.com/TushGoel/iam-policy-scanner)** | Scanner that flags over-permissive IAM policies, with SARIF output (Go) |
| **[platform-observability](https://github.com/TushGoel/platform-observability)** | SLO and error-budget tracking, burn-rate alerts, tracing and metrics (Python) |
| **[kafka-patterns](https://github.com/TushGoel/kafka-patterns)** | Kafka producer and consumer patterns and LLM inference telemetry, with simulated clients (Python, Go) |
| **[terraform-patterns](https://github.com/TushGoel/terraform-patterns)** | Terraform modules, remote state with locking, CI/CD gates with production approval |
| **[workflow-orchestration-patterns](https://github.com/TushGoel/workflow-orchestration-patterns)** | CDK stack (Step Functions, SQS, Lambda, DynamoDB) and Python resilience primitives (TypeScript, Python) |
