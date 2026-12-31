"""Structured audit trail for every MCP tool invocation."""

import hashlib
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class AuditEvent:
    tool_name: str
    caller_id: str
    arguments: dict[str, Any]
    result: Optional[Any] = None
    error: Optional[str] = None
    permitted: bool = True
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: Optional[float] = None
    approval_id: Optional[str] = None
    approved_by: Optional[str] = None
    prev_hash: Optional[str] = None
    hash: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    def compute_hash(self) -> str:
        """SHA-256 over every field except ``hash``, chained through ``prev_hash``."""
        body = {k: v for k, v in self.to_dict().items() if k != "hash"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()


GENESIS_HASH = "0" * 64


class AuditTrail:
    """
    Append-only, in-process audit log for all tool invocations.

    Every call — permitted or denied — is recorded with caller identity,
    arguments, result, and timing. There is no delete method, and
    ``get_events`` returns a new list, so callers cannot clear the trail.

    Each event stores the hash of the event before it, so ``verify()``
    detects an event that was edited, removed or reordered after it was
    recorded. Cutting events off the end is only detectable against a
    ``head`` value kept somewhere else. The log lives in memory and is lost
    on restart; for durable evidence, ship events to write-once storage.
    """

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._head = GENESIS_HASH

    @property
    def head(self) -> str:
        """Hash of the newest event (``GENESIS_HASH`` when empty). Store it elsewhere to detect truncation."""
        return self._head

    def record(self, event: AuditEvent) -> None:
        event.prev_hash = self._head
        event.hash = event.compute_hash()
        self._head = event.hash
        self._events.append(event)
        level = logging.WARNING if not event.permitted or event.error else logging.INFO
        logger.log(level, "AUDIT %s", event.to_json())

    def get_events(
        self,
        tool_name: Optional[str] = None,
        caller_id: Optional[str] = None,
        permitted_only: bool = False,
    ) -> list[AuditEvent]:
        events = list(self._events)
        if tool_name:
            events = [e for e in events if e.tool_name == tool_name]
        if caller_id:
            events = [e for e in events if e.caller_id == caller_id]
        if permitted_only:
            events = [e for e in events if e.permitted]
        return events

    def verify(self) -> Optional[int]:
        """Return the index of the first event that fails the hash chain, or None if the chain is intact."""
        prev = GENESIS_HASH
        for i, event in enumerate(self._events):
            if event.prev_hash != prev or event.compute_hash() != event.hash:
                return i
            prev = event.hash
        return None if prev == self._head else len(self._events)

    def denied_count(self) -> int:
        return sum(1 for e in self._events if not e.permitted)

    def __len__(self) -> int:
        return len(self._events)
