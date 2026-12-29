"""Deterministic workflow nodes for Phase 3.1.

The nodes establish orchestration, citation validation, retrieval boundaries,
and checkpoint-safe state transitions. Model-backed analysis is added in the
later Phase 3 serving slice; these deterministic nodes deliberately avoid
reading raw incident payloads or executing response actions.
"""

from dataclasses import asdict, dataclass
import hashlib
from typing import Any, Callable
from uuid import uuid4

from noxalyt.agents.state import (
    NODE_SEQUENCE,
    actor_for,
    make_finding,
    next_node_after,
    safe_provenance,
)
from noxalyt.contracts import ActionProposal, RetrievalRequest, RetrievalResult
from noxalyt.retrieval.service import RetrievalService

ThreatIntelLookup = Callable[[str, str], RetrievalResult]


@dataclass
class NodeDependencies:
    retrieval: RetrievalService
    propose_action: bool = False
    threat_intel_lookup: ThreatIntelLookup | None = None


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _clip(value: Any, limit: int = 120) -> str:
    text = str(value) if value is not None else "unknown"
    return text[:limit]


def _clone_state(state: dict[str, Any]) -> dict[str, Any]:
    cloned = dict(state)
    for key in (
        "completed_nodes",
        "evidence_ids",
        "observed_facts",
        "hypotheses",
        "findings",
        "retrieval_refs",
        "retrieval_provenance",
        "tool_traces",
        "limitations",
        "proposed_actions",
    ):
        value = state.get(key, [])
        cloned[key] = list(value) if isinstance(value, list) else []
    if isinstance(state.get("config"), dict):
        cloned["config"] = dict(state["config"])
    if isinstance(state.get("case_context"), dict):
        cloned["case_context"] = dict(state["case_context"])
    return cloned


def _append_unique(items: list[str], values: list[str]) -> None:
    for value in values:
        if value not in items:
            items.append(value)


def _append_finding(state: dict[str, Any], finding: dict[str, Any]) -> None:
    state["findings"].append(finding)
    if finding.get("epistemic_status") == "observed":
        state["observed_facts"].append(finding)
    elif finding.get("epistemic_status") == "hypothesis":
        state["hypotheses"].append(finding)


def _append_trace(state: dict[str, Any], *, tool: str, node: str, actor: str,
                  status: str, **fields: Any) -> None:
    trace = {
        "trace_id": f"trace-{len(state['tool_traces']) + 1:02d}",
        "tool": tool,
        "node": node,
        "actor": actor,
        "status": status,
    }
    trace.update(fields)
    state["tool_traces"].append(trace)


def _retrieval_status(provenance: list[dict[str, Any]], ref_count: int) -> str:
    statuses = {str(item.get("status", "")) for item in provenance if isinstance(item, dict)}
    if not statuses:
        return "ok" if ref_count else "unavailable"
    if "error" in statuses and "ok" not in statuses:
        return "error"
    if "unavailable" in statuses and "ok" not in statuses:
        return "unavailable"
    return "ok"


def _record_retrieval_result(
    state: dict[str, Any],
    *,
    node: str,
    actor: str,
    tool: str,
    mode: str,
    query: str,
    result: RetrievalResult,
    limit: int,
) -> list[str]:
    provenance = safe_provenance(result.provenance)
    state["retrieval_provenance"].extend(provenance)
    refs = [
        *(passage.passage_id for passage in result.passages),
        *(f"{fact.subject}:{fact.predicate}:{fact.object}" for fact in result.graph_facts),
    ]
    _append_unique(state["retrieval_refs"], refs)
    backends = [
        str(item.get("backend")) for item in provenance
        if isinstance(item.get("backend"), str) and item.get("backend")
    ]
    _append_trace(
        state,
        tool=tool,
        node=node,
        actor=actor,
        status=_retrieval_status(provenance, len(refs)),
        mode=mode,
        backend=(backends[0] if backends else "unknown"),
        query_sha256=_sha256_text(query),
        limit=limit,
        result_count=len(refs),
        passage_count=len(result.passages),
        graph_fact_count=len(result.graph_facts),
        provenance_count=len(provenance),
    )
    return refs


def _safe_retrieve(
    state: dict[str, Any],
    *,
    node: str,
    actor: str,
    tool: str,
    mode: str,
    query: str,
    request_mode: str,
    deps: NodeDependencies,
    limit: int = 3,
) -> RetrievalResult | None:
    try:
        result = deps.retrieval.retrieve(RetrievalRequest(
            query=query,
            case_id=state["case_id"],
            mode=request_mode,  # type: ignore[arg-type]
            limit=limit,
        ))
        if not isinstance(result, RetrievalResult):
            raise TypeError("retrieval service returned an invalid result")
    except Exception as exc:  # noqa: BLE001 - safe failure is recorded, never raised raw
        _append_trace(
            state,
            tool=tool,
            node=node,
            actor=actor,
            status="error",
            mode=mode,
            query_sha256=_sha256_text(query),
            limit=limit,
            error_type=type(exc).__name__,
        )
        state["limitations"].append(
            f"{tool} was unavailable during this step ({type(exc).__name__})."
        )
        return None
    _record_retrieval_result(
        state,
        node=node,
        actor=actor,
        tool=tool,
        mode=mode,
        query=query,
        result=result,
        limit=limit,
    )
    return result


def _triage(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    context = state.get("case_context", {})
    evidence_ids = list(state.get("evidence_ids", []))
    alert_id = _clip(context.get("alert_id", "unknown"), 80)
    rule = context.get("rule_id")
    rule_part = f" using rule {_clip(rule, 80)}" if rule else ""
    if evidence_ids:
        finding = make_finding(
            "triage-alert-evidence",
            "observed",
            f"Alert {alert_id}{rule_part} cites {len(evidence_ids)} case evidence record(s).",
            evidence_ids=evidence_ids,
        )
        _append_finding(state, finding)
    else:
        state["limitations"].append("No cited evidence IDs were provided by the case.")
    _append_trace(
        state,
        tool="evidence.case_context",
        node="triage",
        actor=actor,
        status="ok" if evidence_ids else "unavailable",
        referenced_evidence_count=len(evidence_ids),
    )


def _investigation(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    evidence_ids = list(state.get("evidence_ids", []))
    context = state.get("case_context", {})
    if not evidence_ids:
        state["limitations"].append(
            "Investigation could not establish observed facts without cited evidence."
        )
    else:
        alert_id = _clip(context.get("alert_id", "unknown"), 80)
        finding = make_finding(
            "investigation-evidence-inventory",
            "observed",
            f"Evidence inventory for alert {alert_id} contains {len(evidence_ids)} "
            "cited case record(s) available for analyst review.",
            evidence_ids=evidence_ids,
        )
        _append_finding(state, finding)
    _append_trace(
        state,
        tool="evidence.inventory",
        node="investigation",
        actor=actor,
        status="ok" if evidence_ids else "unavailable",
        referenced_evidence_count=len(evidence_ids),
    )


def _rag(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    mode = state["config"]["retrieval_mode"]
    if mode not in {"vector", "hybrid"}:
        _append_trace(
            state,
            tool="retrieval.rag",
            node="rag",
            actor=actor,
            status="skipped",
            mode=mode,
            reason="retrieval_mode_without_vector",
        )
        if mode == "none":
            state["limitations"].append(
                "Reference knowledge retrieval is disabled by retrieval_mode=none."
            )
        return
    query = f"case:{state['case_id']} approved reference knowledge"
    result = _safe_retrieve(
        state,
        node="rag",
        actor=actor,
        tool="retrieval.rag",
        mode=mode,
        query=query,
        request_mode="vector",
        deps=deps,
    )
    if result is None:
        return
    for index, passage in enumerate(result.passages[:3], 1):
        finding = make_finding(
            f"rag-reference-{index}",
            "reference",
            "Approved reference passage from "
            f"{_clip(passage.source_id)} (version {_clip(passage.source_version)}).",
            retrieval_refs=[passage.passage_id],
        )
        _append_finding(state, finding)
    if not result.passages:
        state["limitations"].append("Approved reference retrieval returned no passages.")


def _knowledge_graph(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    mode = state["config"]["retrieval_mode"]
    if mode not in {"graph", "hybrid"}:
        _append_trace(
            state,
            tool="retrieval.graph",
            node="knowledge_graph",
            actor=actor,
            status="skipped",
            mode=mode,
            reason="retrieval_mode_without_graph",
        )
        return
    query = f"case:{state['case_id']} approved knowledge graph facts"
    result = _safe_retrieve(
        state,
        node="knowledge_graph",
        actor=actor,
        tool="retrieval.graph",
        mode=mode,
        query=query,
        request_mode="graph",
        deps=deps,
    )
    if result is None:
        return
    for index, fact in enumerate(result.graph_facts[:3], 1):
        ref = f"{fact.subject}:{fact.predicate}:{fact.object}"
        finding = make_finding(
            f"graph-reference-{index}",
            "reference",
            _clip(
                f"Approved graph fact: {fact.subject} {fact.predicate} {fact.object}.",
                500,
            ),
            retrieval_refs=[ref],
        )
        _append_finding(state, finding)
    if not result.graph_facts:
        state["limitations"].append("Approved knowledge graph query returned no facts.")


def _threat_intelligence(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    mode = state["config"]["retrieval_mode"]
    if mode == "none":
        _append_trace(
            state,
            tool="threat_intel.lookup",
            node="threat_intelligence",
            actor=actor,
            status="skipped",
            mode=mode,
            reason="retrieval_mode_none",
        )
        return
    if deps.threat_intel_lookup is None:
        _append_trace(
            state,
            tool="threat_intel.lookup",
            node="threat_intelligence",
            actor=actor,
            status="unavailable",
            mode=mode,
            reason="threat_intel_provider_not_configured",
        )
        state["limitations"].append(
            "Threat-intelligence lookup is unavailable in this workflow build."
        )
        return
    query = f"case:{state['case_id']} threat intelligence context"
    try:
        result = deps.threat_intel_lookup(query, state["case_id"])
        if not isinstance(result, RetrievalResult):
            raise TypeError("threat-intelligence provider returned an invalid result")
    except Exception as exc:  # noqa: BLE001 - safe failure is recorded
        _append_trace(
            state,
            tool="threat_intel.lookup",
            node="threat_intelligence",
            actor=actor,
            status="error",
            mode=mode,
            query_sha256=_sha256_text(query),
            error_type=type(exc).__name__,
        )
        state["limitations"].append(
            f"Threat-intelligence lookup failed safely ({type(exc).__name__})."
        )
        return
    _record_retrieval_result(
        state,
        node="threat_intelligence",
        actor=actor,
        tool="threat_intel.lookup",
        mode=mode,
        query=query,
        result=result,
        limit=3,
    )
    for index, passage in enumerate(result.passages[:3], 1):
        finding = make_finding(
            f"threat-intel-reference-{index}",
            "reference",
            "Approved threat-intelligence passage from "
            f"{_clip(passage.source_id)} (version {_clip(passage.source_version)}).",
            retrieval_refs=[passage.passage_id],
        )
        _append_finding(state, finding)
    for offset, fact in enumerate(result.graph_facts[:3], 1):
        ref = f"{fact.subject}:{fact.predicate}:{fact.object}"
        finding = make_finding(
            f"threat-intel-graph-{offset}",
            "reference",
            _clip(
                f"Approved threat-intelligence graph fact: "
                f"{fact.subject} {fact.predicate} {fact.object}.",
                500,
            ),
            retrieval_refs=[ref],
        )
        _append_finding(state, finding)
    if not result.passages and not result.graph_facts:
        state["limitations"].append("Threat-intelligence lookup returned no approved context.")


def _response(state: dict[str, Any], deps: NodeDependencies, actor: str) -> None:
    evidence_ids = list(state.get("evidence_ids", []))
    finding = make_finding(
        "response-analyst-review",
        "recommendation",
        "Analyst review is required before any response action; "
        "this workflow did not execute an automatic response.",
        evidence_ids=evidence_ids,
    )
    _append_finding(state, finding)
    if deps.propose_action:
        proposal = ActionProposal(
            proposal_id=str(uuid4()),
            case_id=state["case_id"],
            action_type="sandbox_noop",
            target="stub-sandbox",
            parameters={
                "case_id": state["case_id"],
                "agent_mode": state["config"]["agent_mode"],
            },
            evidence_ids=evidence_ids,
            rationale=(
                "Deterministic Phase 3 workflow proposal to exercise approval "
                "and audit contracts without executing a response."
            ),
            risk="low",
            status="proposed",
        )
        state["proposed_actions"].append(asdict(proposal))
    _append_trace(
        state,
        tool="response.safeguard",
        node="response",
        actor=actor,
        status="ok",
        action_proposed=deps.propose_action,
    )


_HANDLERS: dict[str, Callable[[dict[str, Any], NodeDependencies, str], None]] = {
    "triage": _triage,
    "investigation": _investigation,
    "rag": _rag,
    "knowledge_graph": _knowledge_graph,
    "threat_intelligence": _threat_intelligence,
    "response": _response,
}


def run_node(node: str, state: dict[str, Any], deps: NodeDependencies) -> dict[str, Any]:
    """Execute one workflow node and return a new JSON-serializable state."""
    if node not in NODE_SEQUENCE:
        raise ValueError(f"unknown workflow node: {node}")
    if node in state.get("completed_nodes", []):
        raise ValueError(f"workflow node already completed: {node}")
    agent_mode = state.get("config", {}).get("agent_mode", "single")
    actor = actor_for(agent_mode, node)
    next_state = _clone_state(state)
    _HANDLERS[node](next_state, deps, actor)
    next_state["current_node"] = node
    next_state["last_completed_node"] = node
    next_state["last_actor"] = actor
    next_state["completed_nodes"].append(node)
    next_state["next_node"] = next_node_after(node)
    return next_state
