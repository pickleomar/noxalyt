"""Bounded, read-only tool gateway for workflow execution.

The gateway is the only path workflow nodes use to call read-only tools. It
validates strict schemas, enforces per-run case scope and role permissions,
applies call budgets and timeouts, and returns redacted audit traces. Response
actions are intentionally not representable here.
"""

from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
import hashlib
import json
import time
from typing import Any, Callable, Sequence

from noxalyt.agents.state import safe_provenance
from noxalyt.contracts import RetrievalRequest, RetrievalResult
from noxalyt.retrieval.service import RetrievalService
from noxalyt.tools.policy import TOOL_NAMES, ToolPolicy
from noxalyt.tools.schemas import ToolValidationError, validate_tool_arguments

ThreatIntelLookup = Callable[[str, str], RetrievalResult]
EvidenceSearchProvider = Callable[[dict[str, Any]], dict[str, Any]]
GATEWAY_VERSION = "read-only-v1"
READ_ONLY_TOOLS = frozenset(TOOL_NAMES)


class ToolTimeoutError(Exception):
    """Internal signal that a provider exceeded the policy timeout."""


@dataclass(frozen=True)
class ToolCallResult:
    status: str
    trace: dict[str, Any]
    value: Any = None


def _safe_label(value: Any, default: str = "unknown") -> str:
    if not isinstance(value, str):
        return default
    text = value.strip()
    if not text:
        return default
    return text[:80]


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _arguments_sha256(arguments: Any) -> str:
    try:
        encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, default=str)
    except (TypeError, ValueError):
        encoded = type(arguments).__name__
    return _sha256_text(encoded)


def _argument_keys(arguments: Any) -> list[str]:
    if not isinstance(arguments, dict):
        return []
    keys = [str(key)[:40] for key in arguments.keys()]
    return sorted(keys)[:12]


def _query_sha256(arguments: Any) -> str | None:
    if isinstance(arguments, dict) and isinstance(arguments.get("query"), str):
        return _sha256_text(arguments["query"])
    return None


def _retrieval_status(provenance: list[dict[str, Any]], ref_count: int) -> str:
    statuses = {str(item.get("status", "")) for item in provenance if isinstance(item, dict)}
    if not statuses:
        return "ok" if ref_count else "unavailable"
    if "error" in statuses and "ok" not in statuses:
        return "error"
    if "unavailable" in statuses and "ok" not in statuses:
        return "unavailable"
    return "ok"


def _summarize_retrieval(result: RetrievalResult) -> tuple[str, dict[str, Any]]:
    provenance = safe_provenance(result.provenance)
    refs = [
        *(passage.passage_id for passage in result.passages),
        *(f"{fact.subject}:{fact.predicate}:{fact.object}" for fact in result.graph_facts),
    ]
    backends = [
        str(item.get("backend")) for item in provenance
        if isinstance(item.get("backend"), str) and item.get("backend")
    ]
    fields = {
        "backend": (backends[0] if backends else "unknown"),
        "limit": None,
        "result_count": len(refs),
        "passage_count": len(result.passages),
        "graph_fact_count": len(result.graph_facts),
        "provenance_count": len(provenance),
    }
    return _retrieval_status(provenance, len(refs)), fields


class ReadOnlyToolGateway:
    """Execute only the four registered read-only tools with bounded scope."""

    READ_ONLY = True
    TOOLS = READ_ONLY_TOOLS

    def __init__(
        self,
        *,
        bound_case_id: str,
        policy: ToolPolicy,
        retrieval: RetrievalService | None = None,
        evidence_provider: EvidenceSearchProvider | None = None,
        threat_intel_lookup: ThreatIntelLookup | None = None,
        allowed_evidence_ids: Sequence[str] = (),
        initial_traces: Sequence[dict[str, Any]] | None = None,
    ) -> None:
        if not isinstance(bound_case_id, str) or not bound_case_id.strip():
            raise ValueError("bound_case_id must be a non-empty string")
        if not isinstance(policy, ToolPolicy):
            raise ValueError("policy must be a ToolPolicy")
        if isinstance(allowed_evidence_ids, str):
            raise ValueError("allowed_evidence_ids must be a sequence of strings")
        evidence_ids = tuple(allowed_evidence_ids)
        if not all(isinstance(item, str) and item for item in evidence_ids):
            raise ValueError("allowed_evidence_ids must contain non-empty strings")
        self.bound_case_id = bound_case_id.strip()
        self.policy = policy
        self._retrieval = retrieval
        self._evidence_provider = evidence_provider
        self._threat_intel_lookup = threat_intel_lookup
        self._allowed_evidence_order = tuple(dict.fromkeys(evidence_ids))
        self._allowed_evidence_set = frozenset(self._allowed_evidence_order)
        self._call_index = 0
        self._consumed_total = 0
        self._consumed_by_tool: dict[str, int] = {}
        self._consumed_by_node: dict[str, int] = {}
        self._seed_budgets(initial_traces or ())

    @property
    def tools(self) -> tuple[str, ...]:
        return tuple(sorted(READ_ONLY_TOOLS))

    def _seed_budgets(self, traces: Sequence[dict[str, Any]]) -> None:
        for trace in traces:
            if not isinstance(trace, dict) or trace.get("gateway") != GATEWAY_VERSION:
                continue
            index = trace.get("call_index")
            if type(index) is int and index > self._call_index:
                self._call_index = index
            if trace.get("budget_consumed") is not True:
                continue
            tool = trace.get("tool")
            node = trace.get("node")
            if tool not in READ_ONLY_TOOLS or not isinstance(node, str):
                continue
            self._consumed_total += 1
            self._consumed_by_tool[tool] = self._consumed_by_tool.get(tool, 0) + 1
            self._consumed_by_node[node] = self._consumed_by_node.get(node, 0) + 1

    def _budget_reason(self, tool: str, node: str) -> str | None:
        if self._consumed_total >= self.policy.max_calls_per_run:
            return "max_calls_per_run"
        if self._consumed_by_tool.get(tool, 0) >= self.policy.max_calls_per_tool:
            return "max_calls_per_tool"
        if self._consumed_by_node.get(node, 0) >= self.policy.max_calls_per_node:
            return "max_calls_per_node"
        return None

    def _consume_budget(self, tool: str, node: str) -> None:
        self._consumed_total += 1
        self._consumed_by_tool[tool] = self._consumed_by_tool.get(tool, 0) + 1
        self._consumed_by_node[node] = self._consumed_by_node.get(node, 0) + 1

    @staticmethod
    def _invoke(provider: Callable[[dict[str, Any]], Any], arguments: dict[str, Any],
                timeout: float) -> Any:
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(provider, arguments)
        try:
            value = future.result(timeout=timeout)
        except FuturesTimeoutError as exc:
            executor.shutdown(wait=False, cancel_futures=True)
            raise ToolTimeoutError() from exc
        except Exception:
            executor.shutdown(wait=True)
            raise
        else:
            executor.shutdown(wait=True)
            return value

    def _trace(
        self,
        *,
        call_index: int,
        tool_label: str,
        actor: str,
        node: str,
        arguments: Any,
        status: str,
        budget_consumed: bool,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        trace: dict[str, Any] = {
            "trace_id": f"tool-{call_index:02d}",
            "gateway": GATEWAY_VERSION,
            "call_index": call_index,
            "tool": tool_label,
            "node": node,
            "actor": actor,
            "status": status,
            "budget_consumed": budget_consumed,
            "args_sha256": _arguments_sha256(arguments),
            "arg_keys": _argument_keys(arguments),
        }
        query_hash = _query_sha256(arguments)
        if query_hash is not None:
            trace["query_sha256"] = query_hash
        if extra:
            trace.update(extra)
        return trace

    def call(
        self,
        tool: str,
        arguments: Any,
        *,
        actor: str,
        node: str,
    ) -> ToolCallResult:
        self._call_index += 1
        call_index = self._call_index
        actor_label = _safe_label(actor)
        node_label = _safe_label(node)
        known_tool = tool if isinstance(tool, str) and tool in READ_ONLY_TOOLS else None
        tool_label = known_tool or "unknown"

        def result(status: str, *, budget_consumed: bool = False,
                   extra: dict[str, Any] | None = None, value: Any = None) -> ToolCallResult:
            trace = self._trace(
                call_index=call_index,
                tool_label=tool_label,
                actor=actor_label,
                node=node_label,
                arguments=arguments,
                status=status,
                budget_consumed=budget_consumed,
                extra=extra,
            )
            return ToolCallResult(status=status, trace=trace, value=value)

        if known_tool is None:
            return result("denied", extra={"reason": "unknown_tool"})
        if not self.policy.allows(actor, known_tool):
            return result("denied", extra={"reason": "actor_not_permitted"})

        try:
            normalized = validate_tool_arguments(known_tool, arguments)
        except ToolValidationError as exc:
            return result(
                "invalid_arguments",
                extra={"reason": "invalid_arguments", "validation_error": str(exc)},
            )

        if normalized["case_id"] != self.bound_case_id:
            return result("denied", extra={"reason": "case_scope_mismatch"})
        if known_tool == "evidence.search":
            requested = normalized.get("evidence_ids")
            if requested is None:
                requested = list(self._allowed_evidence_order)
            elif not set(requested) <= self._allowed_evidence_set:
                return result("denied", extra={"reason": "evidence_id_out_of_scope"})
            normalized["evidence_ids"] = requested
        if known_tool == "retrieval.search" and normalized["mode"] not in self.policy.retrieval_search_modes:
            return result("denied", extra={"reason": "mode_not_allowed"})

        limit_reason = self._budget_reason(known_tool, node_label)
        if limit_reason is not None:
            return result("limit_exceeded", extra={"reason": limit_reason})

        self._consume_budget(known_tool, node_label)
        extra: dict[str, Any] = {}
        if known_tool == "retrieval.search":
            extra["mode"] = normalized["mode"]
        if known_tool == "graph.query":
            extra["mode"] = "graph"
        if known_tool in {"retrieval.search", "graph.query", "threat_intel.lookup"}:
            extra["limit"] = normalized["limit"]
        if known_tool == "evidence.search":
            extra["max_records"] = normalized["max_records"]
            extra["requested_evidence_count"] = len(normalized["evidence_ids"])

        provider = self._provider_for(known_tool, normalized)
        if provider is None:
            return result(
                "unavailable",
                budget_consumed=True,
                extra={**extra, "reason": "provider_not_configured"},
            )

        try:
            value = self._invoke(provider, normalized, self.policy.timeout_seconds)
        except ToolTimeoutError:
            return result(
                "timeout",
                budget_consumed=True,
                extra={**extra, "reason": "timeout", "error_type": "TimeoutError"},
            )
        except Exception as exc:  # noqa: BLE001 - trace only the exception type
            return result(
                "error",
                budget_consumed=True,
                extra={**extra, "reason": "provider_error", "error_type": type(exc).__name__},
            )

        if known_tool == "evidence.search":
            try:
                fields = self._validate_evidence_result(value, normalized)
            except (TypeError, ValueError) as exc:
                return result(
                    "error",
                    budget_consumed=True,
                    extra={
                        **extra,
                        "reason": "invalid_provider_result",
                        "error_type": type(exc).__name__,
                    },
                )
            return result("ok", budget_consumed=True, extra={**extra, **fields}, value=value)

        if not isinstance(value, RetrievalResult):
            return result(
                "error",
                budget_consumed=True,
                extra={
                    **extra,
                    "reason": "invalid_provider_result",
                    "error_type": "TypeError",
                },
            )
        status, summary = _summarize_retrieval(value)
        summary["limit"] = normalized["limit"]
        if known_tool == "retrieval.search":
            summary["mode"] = normalized["mode"]
        return result(status, budget_consumed=True, extra={**extra, **summary}, value=value)

    def _provider_for(
        self,
        tool: str,
        arguments: dict[str, Any],
    ) -> Callable[[dict[str, Any]], Any] | None:
        if tool == "evidence.search":
            provider = self._evidence_provider
            return (lambda args: provider(dict(args))) if provider is not None else None
        if tool == "threat_intel.lookup":
            lookup = self._threat_intel_lookup
            if lookup is None:
                return None
            return lambda args: lookup(args["query"], args["case_id"])
        if self._retrieval is None:
            return None
        retrieval = self._retrieval
        mode = "graph" if tool == "graph.query" else arguments["mode"]
        return lambda args: retrieval.retrieve(RetrievalRequest(
            query=args["query"],
            case_id=args["case_id"],
            mode=mode,
            limit=args["limit"],
            scopes=list(args["scopes"]) if "scopes" in args else None,
        ))

    def _validate_evidence_result(
        self,
        value: Any,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise TypeError("evidence provider returned a non-object")
        events = value.get("events")
        if not isinstance(events, list):
            raise TypeError("evidence provider returned invalid events")
        seen: set[str] = set()
        for event in events:
            if not isinstance(event, dict):
                raise TypeError("evidence event is not an object")
            evidence_id = event.get("evidence_id")
            if not isinstance(evidence_id, str) or not evidence_id:
                raise ValueError("evidence event has no evidence_id")
            if evidence_id not in self._allowed_evidence_set:
                raise ValueError("evidence event is outside case scope")
            if evidence_id in seen:
                raise ValueError("evidence event is duplicated")
            seen.add(evidence_id)
        unavailable = value.get("unavailable_evidence_count", 0)
        if type(unavailable) is not int or unavailable < 0:
            raise ValueError("unavailable_evidence_count is invalid")
        truncated = value.get("truncated_count", 0)
        if type(truncated) is not int or truncated < 0:
            raise ValueError("truncated_count is invalid")
        projection = value.get("projection", "safe-evidence-v1")
        if projection not in {"safe-evidence-v1", "safe-evidence-v2"}:
            raise ValueError("projection is invalid")
        omitted = value.get("omitted_evidence_count", 0)
        if type(omitted) is not int or omitted < 0:
            raise ValueError("omitted_evidence_count is invalid")
        fields = {
            "projection": projection,
            "requested_evidence_count": len(arguments["evidence_ids"]),
            "returned_count": len(events),
            "unavailable_evidence_count": unavailable,
            "truncated_count": truncated,
        }
        if projection == "safe-evidence-v2" or "omitted_evidence_count" in value:
            fields["omitted_evidence_count"] = omitted
        return fields
