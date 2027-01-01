"""Shared, versioned workflow state and finding validation.

The state is intentionally JSON-serializable so it can be stored in SQLite
checkpoints and passed through the LangGraph state wrapper. It contains only
validated, redacted investigation metadata and citations; raw evidence payloads,
raw prompts, and raw model responses do not belong here.
"""

from dataclasses import asdict
import hashlib
import json
from typing import Any

from noxalyt.contracts import ActionProposal, InvestigationResult, WorkflowConfig
from noxalyt.knowledge.redaction import redact_text

STATE_SCHEMA_VERSION = "workflow-state-v1"

NODE_SEQUENCE = (
    "triage",
    "investigation",
    "rag",
    "knowledge_graph",
    "threat_intelligence",
    "response",
)
END_NODE = "__end__"

FINDING_STATUSES = frozenset({
    "observed",
    "hypothesis",
    "reference",
    "limitation",
    "recommendation",
})

FINDING_FIELDS = frozenset({
    "finding_id",
    "epistemic_status",
    "text",
    "evidence_ids",
    "retrieval_refs",
    "supporting_refs",
})

ALLOWED_PROVENANCE_KEYS = frozenset({
    "backend",
    "kind",
    "status",
    "mode",
    "reason",
    "error_type",
    "rank",
    "passage_id",
    "document_id",
    "chunk_index",
    "title",
    "source_type",
    "source_id",
    "source_version",
    "retrieved_at",
    "allowed_scopes",
    "source_refs",
    "evidence_ids",
    "content_sha256",
    "chunking_version",
    "license",
    "attribution",
    "score",
    "query_sha256",
    "subject",
    "predicate",
    "object",
    "embedding_model",
    "embedding_dimension",
    "embedding_version",
    "index_version",
    "hit_count",
    "fact_count",
    "passage_count",
    "graph_fact_count",
    "limit_requested",
    "limit_applied",
    "scopes",
})

ACTORS_BY_MODE = {
    "single": {
        node: "single-agent" for node in NODE_SEQUENCE
    },
    "multi": {
        "triage": "triage-agent",
        "investigation": "investigation-agent",
        "rag": "knowledge-agent",
        "knowledge_graph": "knowledge-agent",
        "threat_intelligence": "intelligence-agent",
        "response": "response-agent",
    },
}


def config_to_dict(config: WorkflowConfig) -> dict[str, Any]:
    if not isinstance(config, WorkflowConfig):
        raise ValueError("config must be a WorkflowConfig")
    return asdict(config)


def config_from_dict(value: dict[str, Any]) -> WorkflowConfig:
    if not isinstance(value, dict):
        raise ValueError("workflow config must be a JSON object")
    return WorkflowConfig(
        model=value["model"],
        prompt_version=value["prompt_version"],
        retrieval_mode=value["retrieval_mode"],
        agent_mode=value["agent_mode"],
        serving_config_id=value.get("serving_config_id"),
    )


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def config_hash(config: dict[str, Any]) -> str:
    return canonical_sha256(config)


def case_snapshot_sha256(case: dict[str, Any]) -> str:
    return canonical_sha256(case)


def extract_evidence_ids(case: dict[str, Any]) -> list[str]:
    alert = case.get("alert") if isinstance(case, dict) else None
    ids = alert.get("evidence_ids") if isinstance(alert, dict) else None
    if not isinstance(ids, list):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in ids:
        if isinstance(item, str) and item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def safe_case_context(case: dict[str, Any]) -> dict[str, Any]:
    """Return only a small, safe alert summary for deterministic nodes."""
    alert = case.get("alert") if isinstance(case, dict) else None
    context: dict[str, Any] = {}
    if isinstance(alert, dict):
        for key in ("alert_id", "rule_id", "triggered_at"):
            value = alert.get(key)
            if isinstance(value, str) and value.strip():
                context[key] = redact_text(value).text.strip()[:160]
    context["evidence_count"] = len(extract_evidence_ids(case))
    return context


def new_workflow_state(run_id: str, case_id: str, config: WorkflowConfig,
                       case: dict[str, Any]) -> dict[str, Any]:
    config_data = config_to_dict(config)
    evidence_ids = extract_evidence_ids(case)
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "run_id": run_id,
        "case_id": case_id,
        "config": config_data,
        "config_hash": config_hash(config_data),
        "case_snapshot_sha256": case_snapshot_sha256(case),
        "case_context": safe_case_context(case),
        "status": "running",
        "current_node": None,
        "next_node": NODE_SEQUENCE[0],
        "completed_nodes": [],
        "last_completed_node": None,
        "last_actor": None,
        "evidence_ids": evidence_ids,
        "observed_facts": [],
        "hypotheses": [],
        "findings": [],
        "retrieval_refs": [],
        "retrieval_provenance": [],
        "retrieval_topics": [],
        "tool_traces": [],
        "limitations": [],
        "proposed_actions": [],
        "failure": None,
    }


def make_finding(
    finding_id: str,
    epistemic_status: str,
    text: str,
    *,
    evidence_ids: list[str] | None = None,
    retrieval_refs: list[str] | None = None,
    supporting_refs: list[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("finding_id must be a non-empty string")
    if epistemic_status not in FINDING_STATUSES:
        raise ValueError(f"unsupported epistemic status: {epistemic_status}")
    if not isinstance(text, str) or not text.strip() or len(text) > 500:
        raise ValueError("finding text must be a non-empty string of at most 500 characters")
    return {
        "finding_id": finding_id,
        "epistemic_status": epistemic_status,
        "text": text.strip(),
        "evidence_ids": _string_list(evidence_ids, "evidence_ids"),
        "retrieval_refs": _string_list(retrieval_refs, "retrieval_refs"),
        "supporting_refs": _string_list(supporting_refs, "supporting_refs"),
    }


def _string_list(value: list[str] | None, name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{name} must be a list of non-empty strings")
    if len(set(value)) != len(value):
        raise ValueError(f"{name} must not contain duplicate entries")
    return list(value)


def validate_findings(
    findings: list[dict[str, Any]],
    *,
    valid_evidence_ids: list[str] | set[str],
    valid_retrieval_refs: list[str] | set[str],
) -> None:
    """Validate finding citations and observed/reference/hypothesis boundaries."""
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    evidence_set = set(valid_evidence_ids)
    retrieval_set = set(valid_retrieval_refs)
    seen_ids: set[str] = set()
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ValueError(f"finding {index} must be an object")
        if set(finding) - FINDING_FIELDS:
            raise ValueError(f"finding {index} has unexpected fields")
        required = {"finding_id", "epistemic_status", "text", "evidence_ids", "retrieval_refs"}
        if not required <= set(finding):
            raise ValueError(f"finding {index} is missing required fields")
        finding_id = finding["finding_id"]
        if not isinstance(finding_id, str) or not finding_id or finding_id in seen_ids:
            raise ValueError(f"finding {index} has an invalid or duplicate finding_id")
        seen_ids.add(finding_id)
        status = finding["epistemic_status"]
        if status not in FINDING_STATUSES:
            raise ValueError(f"finding {finding_id} has an invalid epistemic status")
        text = finding["text"]
        if not isinstance(text, str) or not text.strip() or len(text) > 500:
            raise ValueError(f"finding {finding_id} has invalid text")
        evidence_ids = finding["evidence_ids"]
        retrieval_refs = finding["retrieval_refs"]
        supporting_refs = finding.get("supporting_refs", [])
        for name, values in (
            ("evidence_ids", evidence_ids),
            ("retrieval_refs", retrieval_refs),
            ("supporting_refs", supporting_refs),
        ):
            if not isinstance(values, list) or not all(
                isinstance(item, str) and item for item in values
            ):
                raise ValueError(f"finding {finding_id} has invalid {name}")
            if len(set(values)) != len(values):
                raise ValueError(f"finding {finding_id} has duplicate {name}")
        if not set(evidence_ids) <= evidence_set:
            raise ValueError(f"finding {finding_id} cites unknown evidence IDs")
        if not set(retrieval_refs) <= retrieval_set:
            raise ValueError(f"finding {finding_id} cites unknown retrieval provenance")
        if not set(supporting_refs) <= (evidence_set | retrieval_set):
            raise ValueError(f"finding {finding_id} cites unknown supporting refs")
        if status == "observed" and not evidence_ids:
            raise ValueError(f"observed finding {finding_id} must cite evidence IDs")
        if status == "reference" and not retrieval_refs:
            raise ValueError(f"reference finding {finding_id} must cite retrieval provenance")
        if status == "hypothesis" and not (evidence_ids or retrieval_refs):
            raise ValueError(f"hypothesis finding {finding_id} must cite supporting context")


def next_node_after(node: str) -> str:
    try:
        index = NODE_SEQUENCE.index(node)
    except ValueError as exc:
        raise ValueError(f"unknown workflow node: {node}") from exc
    if index + 1 >= len(NODE_SEQUENCE):
        return END_NODE
    return NODE_SEQUENCE[index + 1]


def actor_for(agent_mode: str, node: str) -> str:
    try:
        return ACTORS_BY_MODE[agent_mode][node]
    except KeyError as exc:
        raise ValueError(f"unsupported agent mode or node: {agent_mode}/{node}") from exc


def safe_provenance(entries: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Strip raw query text and any non-allow-listed retrieval fields."""
    if not isinstance(entries, list):
        return []
    safe: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        item = {
            key: value for key, value in entry.items()
            if key in ALLOWED_PROVENANCE_KEYS
        }
        if "status" not in item:
            item["status"] = "ok"
        safe.append(item)
    return safe


def build_investigation_result(
    state: dict[str, Any],
    *,
    checkpoints: list[dict[str, Any]] | None = None,
    status: str | None = None,
) -> InvestigationResult:
    """Build the shared result contract from validated workflow state."""
    findings = list(state.get("findings", []))
    validate_findings(
        findings,
        valid_evidence_ids=state.get("evidence_ids", []),
        valid_retrieval_refs=state.get("retrieval_refs", []),
    )
    actions: list[ActionProposal] = []
    for data in state.get("proposed_actions", []):
        if not isinstance(data, dict):
            raise ValueError("proposed action must be an object")
        try:
            actions.append(ActionProposal(
                proposal_id=data["proposal_id"],
                case_id=data["case_id"],
                action_type=data["action_type"],
                target=data["target"],
                parameters=dict(data.get("parameters", {})),
                evidence_ids=list(data.get("evidence_ids", [])),
                rationale=str(data.get("rationale", "")),
                risk=str(data.get("risk", "unknown")),
                status=str(data.get("status", "proposed")),
            ))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("proposed action is malformed") from exc

    result_status = status or str(state.get("status", "completed"))
    limitations = [str(item) for item in state.get("limitations", [])]
    if state.get("failure") and not any("failed" in item.lower() for item in limitations):
        failure = state["failure"]
        limitations.append(
            f"Workflow failed safely at {failure.get('node', 'unknown node')}: "
            f"{failure.get('reason', 'unknown error')}."
        )
    return InvestigationResult(
        run_id=str(state["run_id"]),
        case_id=str(state["case_id"]),
        status=result_status,
        findings=findings,
        evidence_ids=list(state.get("evidence_ids", [])),
        retrieval_refs=list(state.get("retrieval_refs", [])),
        proposed_actions=actions,
        checkpoints=list(checkpoints or []),
        tool_traces=list(state.get("tool_traces", [])),
        limitations=limitations,
        retrieval_provenance=list(state.get("retrieval_provenance", [])),
    )
