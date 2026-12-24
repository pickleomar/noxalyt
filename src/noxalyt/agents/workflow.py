"""Investigation workflow boundary."""

from typing import Any, Protocol

from noxalyt.contracts import InvestigationResult, WorkflowConfig
from noxalyt.retrieval.service import RetrievalService


class WorkflowRunner(Protocol):
    """Stateful investigation workflow boundary used by the analyst API."""

    def run(self, case_id: str, config: WorkflowConfig, case: dict[str, Any],
            retrieval: RetrievalService) -> InvestigationResult:
        """Investigate a case and return findings, checkpoints, and proposals."""
        ...
