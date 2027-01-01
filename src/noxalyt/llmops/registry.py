"""LLMOps run registration and safe detail projections."""

from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from noxalyt.contracts import AuditEvent, InvestigationResult, RunRecord, WorkflowConfig


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _workflow_config_payload(config: WorkflowConfig) -> dict[str, Any]:
    return asdict(config)


def record_workflow_result(
    store: Any,
    config: WorkflowConfig,
    result: InvestigationResult,
) -> dict[str, Any]:
    """Register or update the LLMOps record for a persisted workflow run."""
    if not isinstance(config, WorkflowConfig):
        raise ValueError("config must be a WorkflowConfig")
    if not isinstance(result, InvestigationResult):
        raise ValueError("result must be an InvestigationResult")
    saved_config = store.save_config_version(
        kind="workflow", config=_workflow_config_payload(config)
    )
    metrics = {
        "status": result.status,
        "findings": len(result.findings),
        "evidence_ids": len(result.evidence_ids),
        "retrieval_refs": len(result.retrieval_refs),
        "retrieval_provenance": len(result.retrieval_provenance),
        "tool_traces": len(result.tool_traces),
        "checkpoints": len(result.checkpoints),
        "proposed_actions": len(result.proposed_actions),
        "limitations": len(result.limitations),
    }
    failures = [] if result.status == "completed" else [f"workflow_status:{result.status}"]
    record = RunRecord(
        run_id=result.run_id,
        config_version=saved_config["config_version"],
        dataset="case-workflow",
        model=config.model,
        prompt_version=config.prompt_version,
        retrieval_mode=config.retrieval_mode,
        agent_mode=config.agent_mode,
        metrics=metrics,
        failures=failures,
    )
    detail = {
        "case_id": result.case_id,
        "workflow_run_id": result.run_id,
        "status": result.status,
    }
    saved, _inserted = store.save_llmops_run(
        record,
        source_type="workflow",
        source_ref=result.case_id,
        status=result.status,
        detail=detail,
    )
    return saved


def _slm_config_payload(config: dict[str, Any] | None, model: str) -> dict[str, Any]:
    payload = dict(config or {})
    payload.setdefault("model_alias", model)
    payload.setdefault("prompt_version", "unknown")
    return payload


def _append_slm_audit(store: Any, *, run_id: str, case_id: str, event_type: str,
                      status: str, model: str) -> None:
    if store.list_audit_events(run_id=run_id, event_type=event_type):
        return
    store.append_audit(
        AuditEvent(
            run_id=run_id,
            case_id=case_id,
            event_type=event_type,
            payload_ref=f"run:{run_id}",
            timestamp=_now(),
        ),
        payload={"status": status, "model": model},
    )


def record_slm_investigation(
    store: Any,
    *,
    run_id: str,
    case_id: str,
    model: str,
    config: dict[str, Any] | None,
    state: str,
    result: dict[str, Any] | None = None,
    error: str | None = None,
    failure_metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Register/update one redacted local SLM investigation run."""
    for name, value in (("run_id", run_id), ("case_id", case_id), ("model", model), ("state", state)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    config_payload = _slm_config_payload(config, model)
    saved_config = store.save_config_version(kind="slm_investigation", config=config_payload)
    status = {"complete": "completed", "completed": "completed"}.get(state, state)
    metrics: dict[str, Any] = {"state": state}
    if isinstance(result, dict) and isinstance(result.get("metrics"), dict):
        metrics.update(result["metrics"])
    if isinstance(failure_metrics, dict):
        metrics.update(failure_metrics)
    failures: list[str] = []
    if status == "failed":
        reason = failure_metrics.get("failure_reason") if isinstance(failure_metrics, dict) else None
        failures.append(str(reason) if isinstance(reason, str) and reason.strip() else "investigation_failed")
    detail = {
        "case_id": case_id,
        "state": state,
        "decision": result.get("decision") if isinstance(result, dict) else None,
        "error": error if status == "failed" else None,
    }
    record = RunRecord(
        run_id=run_id,
        config_version=saved_config["config_version"],
        dataset="case-slm-investigation",
        model=model,
        prompt_version=str(config_payload.get("prompt_version") or "unknown"),
        retrieval_mode="none",
        agent_mode="single",
        metrics=metrics,
        failures=failures,
    )
    saved, inserted = store.save_llmops_run(
        record,
        source_type="slm_investigation",
        source_ref=case_id,
        status=status,
        detail=detail,
    )
    if state == "running" and inserted:
        _append_slm_audit(
            store, run_id=run_id, case_id=case_id, event_type="slm.started",
            status=status, model=model,
        )
    elif status in {"completed", "failed"}:
        _append_slm_audit(
            store,
            run_id=run_id,
            case_id=case_id,
            event_type="slm.completed" if status == "completed" else "slm.failed",
            status=status,
            model=model,
        )
    return saved


def build_run_detail(store: Any, run: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded, redacted detail projection for one LLMOps run."""
    details = dict(run.get("detail") or {})
    if run.get("source_type") != "workflow":
        return details
    workflow_run = store.get_workflow_run(run["run_id"])
    if workflow_run is None:
        details["workflow"] = None
        return details
    result = workflow_run.get("result") or {}
    details["case_id"] = workflow_run.get("case_id") or details.get("case_id")
    details["workflow"] = {
        "status": workflow_run.get("status"),
        "findings": result.get("findings", []),
        "evidence_ids": result.get("evidence_ids", []),
        "retrieval_refs": result.get("retrieval_refs", []),
        "retrieval_provenance": result.get("retrieval_provenance", []),
        "tool_traces": result.get("tool_traces", []),
        "checkpoints": result.get("checkpoints", []),
        "limitations": result.get("limitations", []),
    }
    proposals = []
    for action in result.get("proposed_actions", []):
        if not isinstance(action, dict):
            continue
        proposal_id = action.get("proposal_id")
        if not isinstance(proposal_id, str):
            continue
        proposal = store.get_proposal(proposal_id)
        if proposal is None:
            continue
        proposals.append({
            "proposal": proposal,
            "approvals": store.list_approvals(proposal_id),
            "receipts": store.list_receipts(proposal_id),
        })
    details["proposals"] = proposals
    return details
