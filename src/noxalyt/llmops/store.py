"""Audit and LLMOps storage boundary."""

from typing import Protocol

from noxalyt.contracts import AuditEvent


class AuditStore(Protocol):
    """Append-only boundary for redacted investigation audit events."""

    def append_audit(self, event: AuditEvent, payload: dict | None = None) -> None:
        """Persist one redacted audit event."""
        ...

    def list_audit_events(self, *, case_id: str | None = None,
                          run_id: str | None = None) -> list[dict]:
        """List audit events, optionally scoped to one case or run."""
        ...
