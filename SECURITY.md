# Security Model

This document describes the security principles embedded in the production-mcp-server design.

## Threat Model

When AI agents gain tool access, the primary threats are:

| Threat | Example | Mitigation |
|--------|---------|-----------|
| **Stolen or misdirected token** | A token issued for another service is replayed here | Token verification (when wired in): signature, issuer, audience = this server, 15-minute maximum lifetime |
| **Privilege escalation** | Agent calls a tool it isn't authorized for | Permission enforcement layer — every call checked before execution |
| **Cross-tenant access** | Agent with a valid scope reads another tenant's resource | Cedar policy (when configured): default deny, `never-cross-tenant` forbid, fails closed on evaluation errors |
| **Blast-radius explosion** | Agent triggers a rollback affecting 50 services instead of 1 | HIGH risk tools need a single-use approval for that exact call from someone other than the caller (`ApprovalStore`), or `confirmed=True` without a store |
| **Prompt injection via tools** | Malicious data in a tool response tricks the agent | Tool results truncated to 500 chars before logging; output validation against injected content is not yet implemented |
| **Path traversal** | Agent passes `../../etc/passwd` to a file-reading tool | Argument check blocks `..` in an argument named `path` |
| **Destructive SQL** | Agent constructs a destructive query | Keyword denylist (`drop table`, `delete from`, `truncate`) in an argument named `query`. Not SQL-injection protection: use a read-only database role |
| **Audit tampering** | A caller clears or edits the record of what it did | Append-only trail with no delete method; `get_events()` returns a copy; a SHA-256 hash chain makes an edited, removed or reordered event show up in `verify()`. Detects changes, does not prevent them; in-process only, so ship events and `head` checkpoints to write-once storage |
| **Credential exposure** | Agent inadvertently logs secrets | Audit trail logs full tool arguments, untruncated — callers must never pass credentials as tool arguments |

## Design Principles Applied

### Principle of Least Privilege
Every agent identity holds only the permissions required for its specific workflow. Read-only agents cannot hold write permissions. The registry makes this explicit and auditable.

```python
# Read-only support agent
CALLER_PERMISSIONS = {"deployments:read", "metrics:read", "database:read"}
# deployments:write intentionally absent — agent cannot trigger rollbacks
```

### Defense in Depth
Independent layers between an agent request and tool execution:
0. Token verification (library; the caller wires it in)
1. Permission check (authorization), then Cedar policy if configured
2. Blast-radius guard (HIGH risk tools: single-use approval bound to the exact call, or `confirmed=True` without an approval store)
3. Argument checks (`..` in paths, destructive-SQL keywords)
4. Execution timeout (bounds how long a handler can run)

Any single layer failing does not bypass the others.

### Append-only, Hash-chained Audit Trail
Every tool call — permitted, denied or timed out — is recorded with: caller identity, arguments, result or error, timestamp, duration. The trail has no delete method and `get_events()` returns a copy. Each event carries the hash of the one before it, so `verify()` reports the first event that was edited, removed or reordered; events cut off the end are caught by comparing `head` with a copy stored elsewhere. It is in-process and lost on restart; in production, emit events and `head` checkpoints to your SIEM or write-once storage.

### Fail Closed
When in doubt, deny. Unknown tool → KeyError. Missing permission or policy denial → PermissionDeniedError. Cedar evaluation error → denied. Invalid input → GuardrailViolationError. The agent never silently degrades to a lower-security path.

### Workload Identity
Caller identity is passed explicitly on every invocation — not inferred from environment. In production, derive from your OAuth token, service account, or SPIFFE/SPIRE workload identity.

## Compliance Considerations

These patterns map to controls that the following frameworks ask for (this repo alone does not make a system compliant):

- **SOC 2 Type II** — an audit trail of privileged actions (durable storage needed)
- **ISO 27001** — access control, least privilege, audit logging
- **GDPR / CCPA** — tool results are truncated to 500 chars before logging; arguments are logged in full, so PII/credentials must never be passed as tool arguments
- **NIST AI RMF** — risk classification per tool (LOW/MEDIUM/HIGH), mandatory confirmation gate for HIGH-risk actions (see README's Human-in-the-loop section for what `confirmed=True` does and does not guarantee)

## Reporting Security Issues

If you find a security issue in this reference implementation, open a GitHub issue with the label `security`.
