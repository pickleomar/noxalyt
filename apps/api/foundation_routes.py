"""Phase 1 walking-skeleton routes for workflow, proposals, approval, and audit."""

from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, HTTPException

from noxalyt.agents.fake import FakeWorkflowRunner
from noxalyt.agents.workflow import WorkflowRunner
from noxalyt.contracts import (
    ActionProposal,
    ApprovalDecision,
    AuditEvent,
    ExecutionReceipt,
    InvestigationResult,
    WorkflowConfig,
)
from noxalyt.response.fake import FakeApprovalGate, FakeSandboxExecutor
from noxalyt.response.service import ApprovalGate, SandboxExecutor
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.retrieval.service import RetrievalService
from noxalyt.state.store import SqliteStateStore

RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}
AGENT_MODES = {"single", "multi"}
CONFIG_FIELDS = {"model", "prompt_version", "retrieval_mode", "agent_mode", "serving_config_id"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _config_from_payload(payload: dict[str, Any] | None) -> WorkflowConfig:
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise HTTPException(422, "Workflow configuration must be a JSON object.")
    unknown = set(payload) - CONFIG_FIELDS
    if unknown:
        raise HTTPException(422, f"Unknown workflow config fields: {', '.join(sorted(unknown))}.")

    #post payloads defaults -d '{"model": "stub", "prompt_version": "phase-1-stub", "retrieval_mode": "hybrid", "agent_mode": "single"}'
    model = payload.get("model", "stub")
    prompt_version = payload.get("prompt_version", "phase-1-stub")
    retrieval_mode = payload.get("retrieval_mode", "hybrid")
    agent_mode = payload.get("agent_mode", "single")
    serving_config_id = payload.get("serving_config_id")

    if not isinstance(model, str) or not model.strip():
        raise HTTPException(422, "model must be a non-empty string.")
    if not isinstance(prompt_version, str) or not prompt_version.strip():
        raise HTTPException(422, "prompt_version must be a non-empty string.")
    if retrieval_mode not in RETRIEVAL_MODES:
        raise HTTPException(422, "retrieval_mode must be none, vector, graph, or hybrid.")
    if agent_mode not in AGENT_MODES:
        raise HTTPException(422, "agent_mode must be single or multi.")
    if serving_config_id is not None and not isinstance(serving_config_id, str):
        raise HTTPException(422, "serving_config_id must be a string or null.")

    return WorkflowConfig(
        model=model.strip(),
        prompt_version=prompt_version.strip(),
        retrieval_mode=retrieval_mode,
        agent_mode=agent_mode,
        serving_config_id=serving_config_id,
    )


def _proposal_from_dict(data: dict[str, Any]) -> ActionProposal:
    return ActionProposal(
        proposal_id=data["proposal_id"],
        case_id=data["case_id"],
        action_type=data["action_type"],
        target=data["target"],
        parameters=data["parameters"],
        evidence_ids=data["evidence_ids"],
        rationale=data["rationale"],
        risk=data["risk"],
        status=data["status"],
    )


def create_foundation_router(
    database,
    *,
    state_store: SqliteStateStore | None = None,
    retrieval_service: RetrievalService | None = None,
    workflow_runner: WorkflowRunner | None = None,
    approval_gate: ApprovalGate | None = None,
    sandbox_executor: SandboxExecutor | None = None,
) -> APIRouter:
    """Wire the Phase 1 walking skeleton against the shared state store.

    The defaults are deterministic stubs. Phase 2 replaces retrieval, Phase 3
    replaces the workflow, and Phase 4 replaces the no-op response adapter.
    """
    store = state_store or SqliteStateStore(database)
    retrieval = retrieval_service or FakeRetrievalService()
    workflow = workflow_runner or FakeWorkflowRunner()
    gate = approval_gate or FakeApprovalGate()
    executor = sandbox_executor or FakeSandboxExecutor()

    router = APIRouter(prefix="/api", tags=["phase-1-foundation"])

    def require_case(case_id: str) -> dict[str, Any]:
        case = store.get_case(case_id)
        if case is None:
            raise HTTPException(404, "Case not found.")
        return case

    def require_proposal(proposal_id: str) -> dict[str, Any]:
        proposal = store.get_proposal(proposal_id)
        if proposal is None:
            raise HTTPException(404, "Proposal not found.")
        return proposal

    def persist_result(result: InvestigationResult, config: WorkflowConfig, *,
                       resumed: bool = False) -> None:
        store.save_workflow_run(config, result)
        if resumed:
            store.append_audit(AuditEvent(
                run_id=result.run_id,
                case_id=result.case_id,
                event_type="workflow.resumed",
                payload_ref=f"run:{result.run_id}",
                timestamp=_now(),
            ), payload={"status": "resumed", "config": asdict(config)})
        event_type = (
            "workflow.completed" if result.status == "completed"
            else f"workflow.{result.status}"
        )
        store.append_audit(AuditEvent(
            run_id=result.run_id,
            case_id=result.case_id,
            event_type=event_type,
            payload_ref=f"run:{result.run_id}",
            timestamp=_now(),
        ), payload={"status": result.status, "config": asdict(config)})
        for proposal in result.proposed_actions:
            store.append_audit(AuditEvent(
                run_id=result.run_id,
                case_id=result.case_id,
                event_type="proposal.created",
                payload_ref=f"proposal:{proposal.proposal_id}",
                timestamp=_now(),
            ), payload={"action_type": proposal.action_type, "status": proposal.status})

    @router.post("/cases/{case_id}/workflow-runs", status_code=201)
    def start_workflow(case_id: str, payload: dict[str, Any] | None = Body(default=None)):
        case = require_case(case_id)
        inference = getattr(workflow, "inference", None)
        if inference is not None:
            default = inference.config(inference.profile.alias)
            payload = {"model": default.model_config.alias,
                       "prompt_version": default.prompt_config.prompt_version,
                       "serving_config_id": default.serving_config_id, **(payload or {})}
        config = _config_from_payload(payload)
        try:
            #Investigator, investigate this case number, follow these instructions, 
            # use the information in this case folder, and consult this knowledge library. 
            # Return your investigation report.
            result = workflow.run(case_id, config, case, retrieval)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        persist_result(result, config)
        return {
            "run_id": result.run_id,
            "case_id": case_id,
            "status": result.status,
            "config": asdict(config),
            "result": asdict(result),
        }

    @router.post("/workflow-runs/{run_id}/resume")
    def resume_workflow(run_id: str):
        run = store.get_workflow_run(run_id)
        checkpoint = store.get_latest_checkpoint(run_id)
        if run is None and checkpoint is None:
            raise HTTPException(404, "Workflow run not found.")
        if run is not None and run["status"] == "completed":
            raise HTTPException(409, "Workflow run is already completed.")
        resume_fn = getattr(workflow, "resume", None)
        if not callable(resume_fn):
            raise HTTPException(409, "Workflow runner does not support resume.")
        if checkpoint is None:
            raise HTTPException(409, "Workflow run has no checkpoint to resume.")
        case_id = run["case_id"] if run is not None else checkpoint["case_id"]
        config = _config_from_payload(run["config"] if run is not None else checkpoint["config"])
        case = require_case(case_id)
        try:
            result = resume_fn(run_id, case, retrieval)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        persist_result(result, config, resumed=True)
        return {
            "run_id": result.run_id,
            "case_id": case_id,
            "status": result.status,
            "config": asdict(config),
            "result": asdict(result),
        }

    @router.get("/workflow-runs/{run_id}/checkpoints")
    def list_workflow_checkpoints(run_id: str):
        run = store.get_workflow_run(run_id)
        checkpoints = store.list_workflow_checkpoints(run_id)
        if run is None and not checkpoints:
            raise HTTPException(404, "Workflow run not found.")
        return {"run_id": run_id, "items": checkpoints}

    @router.get("/cases/{case_id}/workflow-runs")
    def list_workflow_runs(case_id: str):
        require_case(case_id)
        return {"items": store.list_workflow_runs(case_id)}

    @router.get("/workflow-runs/{run_id}")
    def get_workflow_run(run_id: str):
        run = store.get_workflow_run(run_id)
        if run is None:
            raise HTTPException(404, "Workflow run not found.")
        return run

    @router.get("/cases/{case_id}/proposals")
    def list_proposals(case_id: str):
        require_case(case_id)
        return {"items": store.list_proposals(case_id)}

    @router.get("/proposals/{proposal_id}")
    def get_proposal(proposal_id: str):
        proposal = require_proposal(proposal_id)
        return {
            "proposal": proposal,
            "approvals": store.list_approvals(proposal_id),
            "receipts": store.list_receipts(proposal_id),
        }

    @router.post("/proposals/{proposal_id}/decision")
    def decide_proposal(proposal_id: str, payload: dict[str, Any] = Body(...)):
        if not isinstance(payload, dict):
            raise HTTPException(422, "Decision payload must be a JSON object.")
        unknown = set(payload) - {"decision", "actor", "reason"}
        if unknown:
            raise HTTPException(422, f"Unknown decision fields: {', '.join(sorted(unknown))}.")
        decision = payload.get("decision")
        actor = payload.get("actor")
        reason = payload.get("reason")
        if decision not in {"approved", "rejected"}:
            raise HTTPException(422, "decision must be approved or rejected.")
        if not isinstance(actor, str) or not actor.strip():
            raise HTTPException(422, "actor is required.")
        if reason is not None and not isinstance(reason, str):
            raise HTTPException(422, "reason must be a string or null.")

        proposal_data = require_proposal(proposal_id)
        if proposal_data["status"] != "proposed":
            raise HTTPException(409, "Proposal is not awaiting a decision.")
        proposal = _proposal_from_dict(proposal_data)
        try:
            decision_obj = gate.decide(
                proposal, decision=decision, actor=actor.strip(), reason=reason
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

        store.save_approval(decision_obj, proposal_status=decision)
        store.append_audit(AuditEvent(
            run_id=proposal_data["run_id"],
            case_id=proposal_data["case_id"],
            event_type=f"proposal.{decision}",
            payload_ref=f"decision:{proposal_id}",
            timestamp=_now(),
        ), payload={"decision": decision, "actor": actor.strip()})

        receipt_obj: ExecutionReceipt | None = None
        if decision == "approved":
            try:
                receipt_obj = executor.execute(proposal, decision_obj)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc
            receipt_status = "executed" if receipt_obj.status == "succeeded" else "failed"
            store.save_receipt(receipt_obj, proposal_status=receipt_status)
            store.append_audit(AuditEvent(
                run_id=proposal_data["run_id"],
                case_id=proposal_data["case_id"],
                event_type=f"execution.{receipt_obj.status}",
                payload_ref=f"receipt:{proposal_id}",
                timestamp=_now(),
            ), payload={"status": receipt_obj.status, "outcome": receipt_obj.outcome})

        return {
            "proposal": store.get_proposal(proposal_id),
            "decision": asdict(decision_obj),
            "receipt": asdict(receipt_obj) if receipt_obj is not None else None,
        }

    @router.get("/cases/{case_id}/audit-events")
    def list_audit_events(case_id: str):
        require_case(case_id)
        return {"items": store.list_audit_events(case_id=case_id)}

    return router
