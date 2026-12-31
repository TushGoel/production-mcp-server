"""
Single-use approvals bound to the exact tool call they approve.

A HIGH-risk tool should not run because the agent itself passed
``confirmed=True``. Instead, a separate approver (a person, or a review
service) calls ``approve()`` for one specific call: this caller, this tool,
these arguments. The returned approval ID is then passed with the call.

- Bound to the call: the approval stores a SHA-256 fingerprint of the tool
  name and the arguments (JSON with sorted keys). Approving
  ``rollback(deployment="A")`` does not approve ``rollback(deployment="B")``.
- Single use: an approval is spent the first time it is checked, whether or
  not the check passes, so a guessed or leaked ID cannot be retried.
- Short-lived: approvals expire (default 10 minutes).
- No self-approval: the approver must differ from the caller.

The store is in memory. How the approver is reached (a chat message, a ticket,
a review UI) is outside this module: that channel calls ``approve()``.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

DEFAULT_TTL_SECONDS = 10 * 60


class ApprovalError(Exception):
    """The approval is missing, spent, expired, or for a different call."""


def call_fingerprint(tool_name: str, arguments: Mapping[str, Any]) -> str:
    """SHA-256 of the tool name and arguments; key order does not matter."""
    canonical = json.dumps(
        {"tool": tool_name, "arguments": arguments},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class Approval:
    approval_id: str
    approver: str
    caller: str
    tool_name: str
    fingerprint: str
    expires_at: float


class ApprovalStore:
    """Issues and checks single-use approvals."""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._ttl = ttl_seconds
        self._clock = clock
        self._pending: dict[str, Approval] = {}

    def approve(
        self,
        approver: str,
        caller: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> str:
        """Approve one call. Returns the approval ID to pass with that call."""
        if not approver or not caller:
            raise ValueError("approver and caller are required")
        if approver == caller:
            raise ValueError("an approver cannot approve their own call")
        approval = Approval(
            approval_id=secrets.token_urlsafe(24),
            approver=approver,
            caller=caller,
            tool_name=tool_name,
            fingerprint=call_fingerprint(tool_name, arguments),
            expires_at=self._clock() + self._ttl,
        )
        self._pending[approval.approval_id] = approval
        return approval.approval_id

    def consume(
        self,
        approval_id: str | None,
        caller: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> Approval:
        """Spend an approval for this exact call, or raise ``ApprovalError``."""
        if not approval_id:
            raise ApprovalError("approval required for this tool")
        approval = self._pending.pop(approval_id, None)  # spent on first use
        if approval is None:
            raise ApprovalError("unknown or already used approval")
        if self._clock() >= approval.expires_at:
            raise ApprovalError("approval has expired")
        if approval.caller != caller or approval.tool_name != tool_name:
            raise ApprovalError("approval was issued for a different caller or tool")
        if approval.fingerprint != call_fingerprint(tool_name, arguments):
            raise ApprovalError("approval was issued for different arguments")
        return approval
