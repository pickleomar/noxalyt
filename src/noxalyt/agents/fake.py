"""Deterministic offline workflow runner.

Used as the analyst API default when no serving profile is configured and by
tests to exercise the shared contracts, retrieval boundary, proposal lifecycle,
and audit trail without calling a model or executing a real lab action.
"""

from typing import Any
from uuid import uuid4

from noxalyt.contracts import (
    ActionProposal,
    InvestigationResult,
    RetrievalRequest,
    WorkflowConfig,
)
from noxalyt.retrieval.service import RetrievalService

VALID_RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}
VALID_AGENT_MODES = {"single", "multi"}


def _evidence_ids(case: dict[str, Any]) -> list[str]:
    alert = case.get("alert") if isinstance(case, dict) else None
    ids = alert.get("evidence_ids") if isinstance(alert, dict) else None
    if not isinstance(ids, list):
        return []
    return [item for item in ids if isinstance(item, str)]


class FakeWorkflowRunner:
    """Offline fallback workflow with no model or lab-action dependencies."""

    def __init__(self, *, propose_action: bool = True):
        self.propose_action = propose_action

    def run(self, case_id: str, config: WorkflowConfig, case: dict[str, Any],
            retrieval: RetrievalService) -> InvestigationResult:
        if config.retrieval_mode not in VALID_RETRIEVAL_MODES:
            raise ValueError(f"unsupported retrieval mode: {config.retrieval_mode}")
        if config.agent_mode not in VALID_AGENT_MODES:
            raise ValueError(f"unsupported agent mode: {config.agent_mode}")

        run_id = str(uuid4())
        retrieval_result = retrieval.retrieve(RetrievalRequest(
            query=f"case:{case_id}",
            case_id=case_id,
            mode=config.retrieval_mode,
            limit=3,
        ))
        evidence_ids = _evidence_ids(case)
        retrieval_refs = [
            *(passage.passage_id for passage in retrieval_result.passages),
            *(f"{fact.subject}:{fact.predicate}:{fact.object}" for fact in retrieval_result.graph_facts),
        ]
        findings = [{
            "finding": "Phase 1 walking-skeleton investigation completed with a stub workflow.",
            "status": "stub",
            "evidence_ids": evidence_ids,
            "limitations": ["Stub workflow; no SLM or approved retrieval evidence was used."],
        }]
        proposed_actions = []
        if self.propose_action:
            proposed_actions.append(ActionProposal(
                proposal_id=str(uuid4()),
                case_id=case_id,
                action_type="sandbox_noop",
                target="stub-sandbox",
                parameters={"case_id": case_id, "mode": "walking_skeleton"},
                evidence_ids=evidence_ids,
                rationale="Phase 1 stub proposal to exercise the approval and audit contracts.",
                risk="low",
                status="proposed",
            ))

        return InvestigationResult(
            run_id=run_id,
            case_id=case_id,
            status="completed",
            findings=findings,
            evidence_ids=evidence_ids,
            retrieval_refs=retrieval_refs,
            proposed_actions=proposed_actions,
            checkpoints=[
                {"step": "retrieval", "status": "complete", "mode": config.retrieval_mode},
                {"step": "proposal", "status": "complete" if proposed_actions else "skipped"},
            ],
            tool_traces=[{
                "tool": "retrieval",
                "mode": config.retrieval_mode,
                "passages": len(retrieval_result.passages),
                "graph_facts": len(retrieval_result.graph_facts),
            }],
            limitations=[
                "Phase 1 stub workflow; not an operational finding.",
                "Stub retrieval context is not approved knowledge.",
            ],
        )
