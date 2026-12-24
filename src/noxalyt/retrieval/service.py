"""Retrieval service interfaces and Phase 1 adapters."""

from typing import Protocol

from noxalyt.contracts import RetrievalRequest, RetrievalResult


class RetrievalService(Protocol):
    """Read-only retrieval boundary used by the workflow tool gateway."""

    def retrieve(self, request: RetrievalRequest) -> RetrievalResult:
        """Return passages and graph facts with provenance."""
        ...
