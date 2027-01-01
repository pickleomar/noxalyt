"""Audit and LLMOps storage boundaries."""

from typing import Any, Protocol

from noxalyt.contracts import AuditEvent, RunRecord


class AuditStore(Protocol):
    """Append-only boundary for redacted investigation audit events."""

    def append_audit(self, event: AuditEvent, payload: dict | None = None) -> None:
        """Persist one redacted audit event."""
        ...

    def list_audit_events(self, *, case_id: str | None = None,
                          run_id: str | None = None,
                          event_type: str | None = None,
                          limit: int | None = None,
                          offset: int = 0) -> list[dict]:
        """List audit events, optionally scoped/filtered and paginated."""
        ...

    def count_audit_events(self, *, case_id: str | None = None,
                           run_id: str | None = None,
                           event_type: str | None = None) -> int:
        """Count audit events matching the supplied filters."""
        ...


class LLMOpsStore(Protocol):
    """Read/write boundary for configuration versions and run records."""

    def save_config_version(self, *, kind: str, config: dict[str, Any]) -> dict[str, Any]:
        """Persist an immutable content-addressed configuration version."""
        ...

    def get_config_version(self, config_version: str) -> dict[str, Any] | None:
        """Return one configuration version, if present."""
        ...

    def list_config_versions(self, *, limit: int = 50,
                             offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        """List configuration versions with pagination."""
        ...

    def save_llmops_run(
        self,
        record: RunRecord,
        *,
        source_type: str,
        status: str,
        source_ref: str | None = None,
        detail: dict[str, Any] | None = None,
        audit_event: AuditEvent | None = None,
        audit_payload: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Upsert one redacted run record; return ``(saved, inserted)``."""
        ...

    def get_llmops_run(self, run_id: str) -> dict[str, Any] | None:
        """Return one run record, if present."""
        ...

    def list_llmops_runs(self, *, source_type: str | None = None,
                         dataset: str | None = None, model: str | None = None,
                         config_version: str | None = None,
                         status: str | None = None,
                         limit: int = 25, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        """List run records with optional filters and pagination."""
        ...
