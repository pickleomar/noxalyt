"""Workflow, proposal, approval, execution, and audit routes."""

from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException

from apps.api.auth import LocalAuth, Principal
from noxalyt.agents.fake import FakeWorkflowRunner
from noxalyt.agents.workflow import WorkflowRunner
from noxalyt.contracts import (
    AuditEvent,
    InvestigationResult,
    WorkflowConfig,
)
from noxalyt.llmops.registry import record_workflow_result
from noxalyt.response.fake import AllowListedSandboxExecutor, PolicyApprovalGate
from noxalyt.response.policy import ProposalValidationError
from noxalyt.response.service import (
    ApprovalGate,
    ControlledResponseService,
    ResponseConflictError,
    ResponseNotFoundError,
    SandboxExecutor,
)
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


def create_foundation_router(
    database,
    *,
    state_store: SqliteStateStore | None = None,
    retrieval_service: RetrievalService | None = None,
    workflow_runner: WorkflowRunner | None = None,
    inference_manager=None,
    workflow_factory=None,
    approval_gate: ApprovalGate | None = None,
    sandbox_executor: SandboxExecutor | None = None,
    auth: LocalAuth | None = None,
) -> APIRouter:
    """Wire workflow, exact-proposal approval, execution, and audit routes."""
    store = state_store or SqliteStateStore(database)
    retrieval = retrieval_service or FakeRetrievalService()
    workflow = workflow_runner
    if workflow is None and workflow_factory is None:
        workflow = FakeWorkflowRunner()
    auth = auth or LocalAuth.disabled()
    response = ControlledResponseService(
        store,
        gate=approval_gate or PolicyApprovalGate(),
        executor=sandbox_executor or AllowListedSandboxExecutor(),
    )

    router = APIRouter(prefix="/api", tags=["foundation"])
    viewer = auth.dependency("viewer")
    analyst = auth.dependency("analyst")
    admin = auth.dependency("admin")

    def require_case(case_id: str) -> dict[str, Any]:
        case = store.get_case(case_id)
        if case is None:
            raise HTTPException(404, "Case not found.")
        return case

    def require_writable_case(case_id: str) -> dict[str, Any]:
        case = require_case(case_id)
        source = case.get("source")
        if isinstance(source, dict) and (
            source.get("read_only") is True or source.get("kind") == "shadow"
            or source.get("lab") == "shadow"
        ):
            raise HTTPException(409, "Shadow cases are read-only.")
        return case

    def require_proposal(proposal_id: str) -> dict[str, Any]:
        proposal = store.get_proposal(proposal_id)
        if proposal is None:
            raise HTTPException(404, "Proposal not found.")
        return proposal

    def runner_for(snapshot=None):
        if workflow_factory is not None:
            return workflow_factory(snapshot)
        return workflow

    def persist_result(result: InvestigationResult, config: WorkflowConfig, *,
                       resumed: bool = False) -> None:
        store.save_workflow_run(config, result)
        record_workflow_result(store, config, result)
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
            saved = store.get_proposal(proposal.proposal_id)
            store.append_audit(AuditEvent(
                run_id=result.run_id,
                case_id=result.case_id,
                event_type="proposal.created",
                payload_ref=f"proposal:{proposal.proposal_id}",
                timestamp=_now(),
            ), payload={
                "action_type": proposal.action_type,
                "status": proposal.status,
                "proposal_sha256": saved["proposal_sha256"] if saved else None,
                "proposal_version": saved["proposal_version"] if saved else None,
            })

    @router.post("/cases/{case_id}/workflow-runs", status_code=201)
    def start_workflow(case_id: str, payload: dict[str, Any] | None = Body(default=None),
                       _principal: Principal = Depends(analyst)):
        case = require_writable_case(case_id)
        snapshot = inference_manager.current() if inference_manager is not None else None
        runner = runner_for(snapshot)
        inference = snapshot.adapter if snapshot is not None else getattr(runner, "inference", None)
        if inference is not None:
            default = inference.config(inference.profile.alias)
            payload = {"model": default.model_config.alias,
                       "prompt_version": default.prompt_config.prompt_version,
                       "serving_config_id": default.serving_config_id, **(payload or {})}
        config = _config_from_payload(payload)
        try:
            result = runner.run(case_id, config, case, retrieval)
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
    def resume_workflow(run_id: str, _principal: Principal = Depends(analyst)):
        run = store.get_workflow_run(run_id)
        checkpoint = store.get_latest_checkpoint(run_id)
        if run is None and checkpoint is None:
            raise HTTPException(404, "Workflow run not found.")
        if run is not None and run["status"] == "completed":
            raise HTTPException(409, "Workflow run is already completed.")
        if checkpoint is None:
            raise HTTPException(409, "Workflow run has no checkpoint to resume.")
        snapshot = None
        if inference_manager is not None:
            fingerprint = (checkpoint.get("state") or {}).get("inference_profile")
            if not isinstance(fingerprint, str) or not fingerprint:
                raise HTTPException(
                    409,
                    "Checkpoint has no inference profile snapshot and cannot be resumed safely.",
                )
            snapshot = inference_manager.for_fingerprint(fingerprint)
            if snapshot is None:
                raise HTTPException(
                    409,
                    "The inference profile used by this checkpoint is not available.",
                )
        runner = runner_for(snapshot)
        resume_fn = getattr(runner, "resume", None)
        if not callable(resume_fn):
            raise HTTPException(409, "Workflow runner does not support resume.")
        case_id = run["case_id"] if run is not None else checkpoint["case_id"]
        config = _config_from_payload(run["config"] if run is not None else checkpoint["config"])
        case = require_writable_case(case_id)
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
    def list_workflow_checkpoints(run_id: str, _principal: Principal = Depends(viewer)):
        run = store.get_workflow_run(run_id)
        checkpoints = store.list_workflow_checkpoints(run_id)
        if run is None and not checkpoints:
            raise HTTPException(404, "Workflow run not found.")
        return {"run_id": run_id, "items": checkpoints}

    @router.get("/cases/{case_id}/workflow-runs")
    def list_workflow_runs(case_id: str, _principal: Principal = Depends(viewer)):
        require_case(case_id)
        return {"items": store.list_workflow_runs(case_id)}

    @router.get("/workflow-runs/{run_id}")
    def get_workflow_run(run_id: str, _principal: Principal = Depends(viewer)):
        run = store.get_workflow_run(run_id)
        if run is None:
            raise HTTPException(404, "Workflow run not found.")
        return run

    @router.get("/cases/{case_id}/proposals")
    def list_proposals(case_id: str, _principal: Principal = Depends(viewer)):
        require_case(case_id)
        return {"items": store.list_proposals(case_id)}

    @router.get("/proposals/{proposal_id}")
    def get_proposal(proposal_id: str, _principal: Principal = Depends(viewer)):
        proposal = require_proposal(proposal_id)
        return {
            "proposal": proposal,
            "approvals": store.list_approvals(proposal_id),
            "receipts": store.list_receipts(proposal_id),
        }

    @router.get("/proposals/{proposal_id}/receipts")
    def list_proposal_receipts(proposal_id: str, _principal: Principal = Depends(viewer)):
        require_proposal(proposal_id)
        return {"items": store.list_receipts(proposal_id)}

    @router.post("/proposals/{proposal_id}/decision")
    def decide_proposal(proposal_id: str, payload: dict[str, Any] = Body(...),
                        principal: Principal = Depends(analyst)):
        if not isinstance(payload, dict):
            raise HTTPException(422, "Decision payload must be a JSON object.")
        unknown = set(payload) - {"decision", "actor", "reason"}
        if unknown:
            raise HTTPException(422, f"Unknown decision fields: {', '.join(sorted(unknown))}.")
        decision = payload.get("decision")
        supplied_actor = payload.get("actor")
        reason = payload.get("reason")
        if not isinstance(decision, str) or decision not in {"approved", "rejected"}:
            raise HTTPException(422, "decision must be approved or rejected.")
        if reason is not None and not isinstance(reason, str):
            raise HTTPException(422, "reason must be a string or null.")
        if auth.enabled:
            if supplied_actor is not None and (
                not isinstance(supplied_actor, str) or supplied_actor.strip() != principal.actor
            ):
                raise HTTPException(422, "actor must match the authenticated principal.")
            actor = principal.actor
        else:
            if not isinstance(supplied_actor, str) or not supplied_actor.strip():
                raise HTTPException(422, "actor is required.")
            actor = supplied_actor.strip()
        try:
            return response.decide(proposal_id, decision=decision, actor=actor, reason=reason)
        except ResponseNotFoundError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ProposalValidationError as exc:
            raise HTTPException(422, str(exc)) from exc
        except ResponseConflictError as exc:
            raise HTTPException(409, str(exc)) from exc

    @router.post("/proposals/{proposal_id}/execute")
    def execute_proposal(proposal_id: str, _principal: Principal = Depends(admin)):
        try:
            return response.execute(proposal_id)
        except ResponseNotFoundError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (ProposalValidationError, ResponseConflictError) as exc:
            raise HTTPException(409, str(exc)) from exc

    @router.get("/cases/{case_id}/audit-events")
    def list_audit_events(case_id: str, _principal: Principal = Depends(viewer)):
        require_case(case_id)
        return {"items": store.list_audit_events(case_id=case_id)}

    return router
