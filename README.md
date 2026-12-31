# production-mcp-server

![CI](https://github.com/TushGoel/production-mcp-server/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-95%20passing-brightgreen)

An MCP (Model Context Protocol) server that puts permission checks, optional token verification and Cedar policies, a confirmation gate for high-risk tools, argument checks, timeouts and an audit log in front of every tool call.

Most MCP examples show how to *connect* tools to agents. This repo shows the controls around each call: who the caller is, what it may touch, what needs confirmation, and what was recorded.

---

## The Problem → Solution → Impact

| | |
|---|---|
| **Problem** | AI agents need tool access to be useful — but unconstrained tool access causes production incidents. Teams either lock agents down (useless) or give full access (dangerous). |
| **Solution** | A governed MCP gateway layer that sits between every agent and every tool: permission-checked, blast-radius controlled, and fully audited on every call. |
| **Impact** | Every call passes the same checks and is recorded, including denials and their reason. |

---

## System Design

```mermaid
graph TD
    A[🤖 AI Agent<br/>Claude / Any LLM] -->|MCP Protocol| B

    subgraph MCP_Gateway
        B[Request Received] --> T{Token Check<br/>src/authz · caller wires it in}
        T -->|Invalid or expired| T1[❌ 401<br/>WWW-Authenticate]
        T -->|Unknown scope| T2[❌ 403<br/>insufficient_scope]
        T -->|Verified principal| R{Tool Registry lookup<br/>name · permissions · risk_level}
        R -->|Unknown tool| R1[❌ Denied<br/>Audit logged]
        R -->|Registered| C{Layer 1<br/>Permission Check}
        C -->|Missing permissions| D[❌ Denied<br/>Audit logged]
        C -->|Permitted| P{Layer 1b · optional<br/>Cedar Policy<br/>default deny}
        P -->|No permit, forbid, or<br/>no principal/resource| P1[❌ Denied<br/>reason logged]
        P -->|Permitted| E{Layer 2<br/>Blast-Radius Guard}
        E -->|HIGH risk, no confirmation| F[❌ Blocked<br/>Audit logged]
        E -->|Confirmed or LOW/MED| G{Layer 3<br/>Argument Checks}
        G -->|.. in path, or destructive-SQL keyword| H[❌ Blocked<br/>Audit logged]
        G -->|Passed| I{Layer 4<br/>Handler runs with timeout}
        I -->|Too slow| I1[❌ ToolTimeoutError<br/>Audit logged]
    end

    I -->|Result| K[📋 Audit Trail<br/>every call · permitted or denied]

    subgraph Tools_Layer
        I --> L0[📦 Deployment Status]
        I --> L[📊 Read Metrics]
        I --> M[🔍 Query Database]
        I --> N[🚀 Trigger Rollback<br/>HIGH RISK — requires confirmed=True]
    end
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
| **Blast-Radius Guard** | Requires `confirmed=True` for HIGH risk operations | Agents cannot accidentally trigger destructive operations |
| **Argument Checks** | Blocks `..` in a `path` argument and the keywords `drop table`, `delete from`, `truncate` in a `query` argument | A denylist example, not SQL-injection protection; use a read-only database role for real enforcement |
| **Execution Timeout** | Bounds how long a permitted handler can run | A hung tool cannot stall the agent loop |
| **Audit Trail** | Append-only, in-process log of every invocation, permitted or denied | Every call can be traced, including why it was denied |

## The Problem

When AI agents gain tool access, three failure modes emerge immediately:

1. **Unconstrained access** — agents call tools they shouldn't, causing unintended side effects
2. **No audit trail** — when something goes wrong, you can't reconstruct what the agent did
3. **Silent failures** — permission errors are swallowed, making debugging impossible

This server addresses all three.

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
│  │    Guardrail Layer   │   │  ← permission check → Cedar policy → blast-radius guard → arg validation → timeout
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
│  │     Audit Trail      │   │  ← every invocation logged, permitted or denied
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

### 3. Blast-Radius Controls

HIGH risk tools require an explicit confirmation flag — agents cannot accidentally trigger destructive operations:

```python
# Without confirmation — blocked
guardrails.invoke("trigger_rollback", {...}, confirmed=False)
# → GuardrailViolationError: HIGH risk tool requires confirmed=True

# With confirmation — permitted
guardrails.invoke("trigger_rollback", {...}, confirmed=True)
```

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
#   "duration_ms": 12.4
# }

print(f"Denied requests: {audit.denied_count()}")
```

## Project Structure

```
production-mcp-server/
├── src/
│   ├── server.py          # MCP server entry point — tool registration + FastMCP wiring
│   ├── registry.py        # Tool registry — metadata, permissions, risk classification
│   ├── guardrails.py      # Guardrail layer — 4-layer enforcement on every invocation
│   ├── audit.py           # Structured audit trail — append-only event log
│   ├── authz/
│   │   ├── tokens.py      # Token verification (JWKS / HS256), scope hierarchy, WWW-Authenticate
│   │   └── policy.py      # Cedar policy engine — default deny, fail closed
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
│   └── test_audit.py         # Audit copies and timeout records
├── examples/
│   └── basic_usage.py        # Standalone usage without the MCP server
├── .github/workflows/        # CI (tests) and CodeQL
├── SECURITY.md               # Threat model and design principles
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
def read_config(config_key: str) -> str:
    return os.environ.get(config_key, "not_found")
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

3. Expose via FastMCP:
```python
@mcp.tool()
def config(config_key: str) -> str:
    return guardrails.invoke("read_config", {"config_key": config_key}, ...)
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

The guardrail layers run in this sequence: **permission check → Cedar policy (if configured) → blast-radius guard → argument checks → execution timeout**. The rule behind the order: decide whether the caller is allowed before touching its untrusted input.

**Permission check first:** a set difference between the tool's required permissions and the caller's. If anything is missing, reject before looking at the arguments.

**Cedar policy next (if configured):** decides whether this principal may call this tool on this resource, per tenant. Default deny; any evaluation error denies.

**Blast-radius guard second:** If the operation is HIGH risk and unconfirmed, reject before any argument parsing. `ToolDefinition.__post_init__` forces `requires_confirmation=True` whenever `risk_level` is HIGH, so this isn't a flag a caller can forget to set — it's enforced at construction time.

**Argument checks third:** they only run on requests that have already passed the authorization checks. Running them first would process potentially adversarial input before deciding whether the caller is even permitted.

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

### 4. Why the audit log is append-only

Every invocation — permitted or denied, including timeouts — is written to an append-only log. There is no delete method, and `get_events()` returns a new list, so callers cannot clear the trail.

**Why:** audit trails are for incident reviews. A log that callers can edit or clear is not evidence.

**Limits:** the log is in-process and lost on restart, and the event objects themselves are plain Python objects. For durable evidence, ship events to write-once storage (for example S3 Object Lock in compliance mode).

---

### 5. Why MCP — not a custom protocol

MCP is an open protocol (published by Anthropic, 2024). Building a custom protocol has two costs:

1. **Client compatibility:** Every LLM client would need a custom integration. MCP-compatible clients (Claude Desktop, Claude Code, any MCP SDK) work out of the box.
2. **Security review surface:** Protocol parsing is an attack surface. Inheriting a reviewed, published protocol is safer than reviewing your own.

The guardrail, audit, and registry layers here are application-level logic on top of MCP — they're independent of the protocol choice and would work equally well over gRPC or REST.

---

### 6. Human-in-the-loop is a design constraint, not a feature flag

The most important principle in this system: **the agent never takes an irreversible action without an explicit confirmation gate.** This is not implemented as a prompt instruction ("please ask before deleting"). It's enforced in the server's guardrail layer — the MCP gateway will not execute a HIGH-risk, irreversible operation without `confirmed=True`. This reference implementation gates on that flag; wiring `confirmed` to an actual human-approval step (a separate identity/session check, not just a caller-supplied boolean) is the integration work a production deployment still needs to do.

Why this matters: LLMs can be confidently wrong. A well-designed agentic system doesn't trust the model's judgment on irreversible actions — it requires an explicit confirmation gate before proceeding. The blast-radius guard is the infrastructure enforcement of this principle; whether that gate is actually backed by a human, and not just another automated caller passing `confirmed=True`, is the integration work noted above.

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

This repo is one piece of a set of AI agent infrastructure repos:

| Repo | What It Is |
|------|-----------|
| **[production-mcp-server](https://github.com/TushGoel/production-mcp-server)** | ← You are here: the MCP governance layer |
| **[agent-eval-framework](https://github.com/TushGoel/agent-eval-framework)** | How agent quality is measured and regressions caught before they ship |
