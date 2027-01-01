"""Checkpoint-safe workflow nodes with optional evidence-only model advice."""

from dataclasses import asdict, dataclass
from typing import Any, Callable
from uuid import uuid4

from noxalyt.agents.state import (
    NODE_SEQUENCE,
    actor_for,
    make_finding,
    next_node_after,
    safe_provenance,
)
from noxalyt.contracts import ActionProposal, RetrievalResult
from noxalyt.knowledge.retrieval_plan import (
    plan_retrieval,
    topics_from_case_context,
    topics_from_events,
)
from noxalyt.serving import VersionedServingAdapter
from noxalyt.slm.investigate import InvestigationError
from noxalyt.tools.gateway import ReadOnlyToolGateway, ThreatIntelLookup, ToolCallResult


@dataclass
class NodeDependencies:
    gateway: ReadOnlyToolGateway
    propose_action: bool = False
    inference: VersionedServingAdapter | None = None


_TOOL_LABELS = {
    "evidence.search": "Operational evidence search",
    "retrieval.search": "Reference retrieval",
    "graph.query": "Knowledge graph query",
    "threat_intel.lookup": "Threat-intelligence lookup",
}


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
        "retrieval_topics",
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


def _tool_limitation(outcome: ToolCallResult, tool: str) -> str:
    label = _TOOL_LABELS.get(tool, tool)
    trace = outcome.trace
    status = outcome.status
    if status == "unavailable":
        if trace.get("reason") == "provider_not_configured":
            return f"{label} is unavailable because its read-only provider is not configured."
        return f"{label} is unavailable during this step."
    if status == "timeout":
        return f"{label} timed out safely."
    if status == "denied":
        reason = trace.get("reason", "denied")
        return f"{label} was denied by read-only tool policy ({reason})."
    if status == "limit_exceeded":
        reason = trace.get("reason", "limit")
        return f"{label} was skipped because the tool call budget was reached ({reason})."
    if status == "invalid_arguments":
        return f"{label} arguments were rejected by schema validation."
    if status == "error":
        error_type = trace.get("error_type")
        if isinstance(error_type, str) and error_type:
            return f"{label} failed safely ({error_type})."
        return f"{label} failed safely."
    return f"{label} returned status {status}."


def _call_tool(
    state: dict[str, Any],
    deps: NodeDependencies,
    *,
    tool: str,
    arguments: dict[str, Any],
    node: str,
    actor: str,
) -> ToolCallResult:
    outcome = deps.gateway.call(tool, arguments, actor=actor, node=node)
    state["tool_traces"].append(dict(outcome.trace))
    return outcome


def _record_retrieval_result(state: dict[str, Any], result: RetrievalResult) -> list[str]:
    provenance = safe_provenance(result.provenance)
    state["retrieval_provenance"].extend(provenance)
    refs = [
        *(passage.passage_id for passage in result.passages),
        *(f"{fact.subject}:{fact.predicate}:{fact.object}" for fact in result.graph_facts),
    ]
    _append_unique(state["retrieval_refs"], refs)
    return refs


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


def _model_review(state, client, actor, events, unavailable, omitted=None):
    # Derive observations locally. Model prose may repeat sensitive data or
    # contradict the event kind, so checkpoint only validated codes and IDs.
    groups = {}
    for event in events:
        groups.setdefault(event["kind"], []).append(event["evidence_id"])
    for index, (kind, ids) in enumerate(groups.items()):
        _append_finding(state, make_finding(
            f"verified-kind-{index}", "observed",
            f"Verified {len(ids)} event(s) of kind {kind}.", evidence_ids=ids,
        ))
    packet = {"events": events, "unavailable_evidence_count": unavailable}
    if omitted is not None:
        packet["omitted_evidence_count"] = omitted
    try:
        result = client.investigate(state["config"]["model"], packet)
    except InvestigationError as exc:
        state["limitations"].append("Model investigation unavailable or invalid. Verified facts retained.")
        metrics, status = exc.metrics, "failed"
    else:
        metrics, status = result["metrics"], "ok"
        decision = result["decision"]
        cited = list(dict.fromkeys(i for claim in decision["claims"] for i in claim["evidence_ids"]))
        if metrics["uncited_kinds"]:
            state["limitations"].append("Model omitted verified event kinds. Review the full evidence.")
        if decision["limitations"]:
            state["limitations"].append("Model reported limitations requiring analyst review.")
        _append_finding(state, make_finding(
            "model-advice", "recommendation",
            f"Model assessment: {decision['verdict']} (risk {decision['risk']}). "
            f"Suggested step: {decision['next_step']}.",
            evidence_ids=cited,
        ))
    fields = {k: metrics[k] for k in ("input_tokens", "output_tokens", "first_visible_token_s",
              "investigation_s", "uncited_events", "uncited_kinds") if type(metrics.get(k)) in (float, int)}
    _append_trace(state, tool="inference.investigate", node="investigation", actor=actor,
                  status=status, provider=client.profile.provider, **fields)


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
        outcome = _call_tool(
            state,
            deps,
            tool="evidence.search",
            arguments={
                "case_id": state["case_id"],
                "max_records": min(32, len(evidence_ids)),
            },
            node="investigation",
            actor=actor,
        )
        if isinstance(outcome.value, dict):
            events = outcome.value.get("events", [])
            if not isinstance(events, list):
                events = []
            observed_topics = topics_from_events(events)
            if observed_topics:
                state["retrieval_topics"] = observed_topics
            resolved_ids = [
                event["evidence_id"]
                for event in events
                if isinstance(event, dict) and isinstance(event.get("evidence_id"), str)
            ]
            if resolved_ids:
                _append_finding(state, make_finding(
                    "investigation-verified-evidence",
                    "observed",
                    f"Verified evidence search resolved {len(resolved_ids)} "
                    "cited case record(s) through the safe evidence view.",
                    evidence_ids=resolved_ids,
                ))
            unavailable = outcome.value.get("unavailable_evidence_count", 0)
            if type(unavailable) is int and unavailable > 0:
                state["limitations"].append(
                    f"Operational evidence search reported {unavailable} "
                    "unavailable cited record(s)."
                )
            projection = outcome.value.get("projection")
            omitted = outcome.value.get("omitted_evidence_count", 0)
            if type(omitted) is not int or omitted < 0:
                omitted = 0
            truncated = outcome.value.get("truncated_count", 0)
            if projection == "safe-evidence-v2":
                if omitted > 0:
                    state["limitations"].append(
                        f"Operational evidence search omitted {omitted} verified cited "
                        "record(s) to stay within the evidence budget."
                    )
            elif type(truncated) is int and truncated > 0:
                state["limitations"].append(
                    f"Operational evidence search window was truncated by {truncated} record(s)."
                )
            if deps.inference and events:
                if projection == "safe-evidence-v1":
                    _model_review(state, deps.inference, actor, events, unavailable + truncated)
                elif projection == "safe-evidence-v2":
                    _model_review(state, deps.inference, actor, events, unavailable, omitted)
                else:
                    state["limitations"].append("Model skipped because the evidence projection is unknown.")
        else:
            state["limitations"].append(
                _tool_limitation(outcome, "evidence.search")
            )
    if not state.get("retrieval_topics"):
        state["retrieval_topics"] = topics_from_case_context(context)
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
    plan = plan_retrieval(state.get("retrieval_topics", []))
    arguments = {
        "case_id": state["case_id"],
        "query": plan.query,
        "mode": "vector",
        "limit": 3,
    }
    if plan.scopes:
        arguments["scopes"] = list(plan.scopes)
    outcome = _call_tool(
        state,
        deps,
        tool="retrieval.search",
        arguments=arguments,
        node="rag",
        actor=actor,
    )
    result = outcome.value if isinstance(outcome.value, RetrievalResult) else None
    if result is None:
        state["limitations"].append(_tool_limitation(outcome, "retrieval.search"))
        return
    _record_retrieval_result(state, result)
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
    plan = plan_retrieval(state.get("retrieval_topics", []))
    arguments = {
        "case_id": state["case_id"],
        "query": plan.query,
        "limit": 3,
    }
    if plan.scopes:
        arguments["scopes"] = list(plan.scopes)
    outcome = _call_tool(
        state,
        deps,
        tool="graph.query",
        arguments=arguments,
        node="knowledge_graph",
        actor=actor,
    )
    result = outcome.value if isinstance(outcome.value, RetrievalResult) else None
    if result is None:
        state["limitations"].append(_tool_limitation(outcome, "graph.query"))
        return
    _record_retrieval_result(state, result)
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
    plan = plan_retrieval(state.get("retrieval_topics", []))
    query = f"{plan.query} threat intelligence context case:{state['case_id']}"
    outcome = _call_tool(
        state,
        deps,
        tool="threat_intel.lookup",
        arguments={
            "case_id": state["case_id"],
            "query": query,
            "limit": 3,
        },
        node="threat_intelligence",
        actor=actor,
    )
    result = outcome.value if isinstance(outcome.value, RetrievalResult) else None
    if result is None:
        state["limitations"].append(
            _tool_limitation(outcome, "threat_intel.lookup")
        )
        return
    _record_retrieval_result(state, result)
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
