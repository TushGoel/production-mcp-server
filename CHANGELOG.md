# Changelog

## 0.2.0 — 2026-12-31

### Added
- **Token verification from a JWKS** (`src/authz/tokens.py`): RS256 and ES256 keys chosen by `kid`, algorithm pinned to the key, rate-limited key refresh, scope hierarchy, and `WWW-Authenticate` challenges for 401 and 403 responses, following the MCP authorization spec (2026-07-28).
- **Cedar policy layer** (`src/authz/policy.py`, `policies/`): per-tenant, per-resource rules, schema-checked at startup, default deny, fails closed on evaluation errors.
- **Single-use approvals** (`src/authz/approvals.py`): a HIGH-risk call needs an approval bound to the exact tool and arguments; approvals expire after 10 minutes, are consumed on use, and cannot be self-approved.
- **Hash-chained audit trail**: each event stores the SHA-256 of the one before it; `AuditTrail.verify()` returns the first edited, removed or reordered event, and `head` can be stored elsewhere to detect truncation.
- **Per-layer benchmark** (`benchmarks/bench_invoke.py`), run in CI as a smoke test.

### Changed
- MCP Python SDK 2.x (`MCPServer`). Guardrail refusals are re-raised as `ToolError` so the agent receives the reason.
- Audit events store a copy of the call arguments, so later changes by the caller do not alter the record.
- Timed-out calls are recorded with their error; `get_events()` returns a copy.
- CI tests Python 3.12 and 3.13; GitHub Actions on current majors; least-privilege workflow token.

## 0.1.0

- Tool registry with permissions and risk levels, guardrail layer (permission check, confirmation gate, argument checks, timeout), audit trail, example tools and MCP server entry point.
