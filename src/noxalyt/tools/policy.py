"""Read-only tool permissions, call budgets, and timeout policy."""

from dataclasses import dataclass
import math

TOOL_NAMES = (
    "evidence.search",
    "retrieval.search",
    "graph.query",
    "threat_intel.lookup",
)
VALID_RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}
VALID_AGENT_MODES = {"single", "multi"}
VALID_TOOL_RETRIEVAL_MODES = {"vector", "graph", "hybrid"}


@dataclass(frozen=True)
class ToolPolicy:
    """Scoped tool allow-list and bounded-call settings for one workflow run."""

    permissions: dict[str, frozenset[str]]
    retrieval_search_modes: frozenset[str]
    max_calls_per_run: int = 8
    max_calls_per_tool: int = 3
    max_calls_per_node: int = 3
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.permissions, dict):
            raise ValueError("permissions must be a mapping")
        normalized: dict[str, frozenset[str]] = {}
        for actor, tools in self.permissions.items():
            if not isinstance(actor, str) or not actor.strip():
                raise ValueError("permission actors must be non-empty strings")
            if isinstance(tools, (str, bytes)):
                raise ValueError("permission tool sets must contain strings")
            try:
                tool_set = set(tools)
            except TypeError as exc:
                raise ValueError("permission tool sets must be iterable") from exc
            if not all(isinstance(tool, str) for tool in tool_set):
                raise ValueError("permission tool sets must contain strings")
            unknown = tool_set - set(TOOL_NAMES)
            if unknown:
                raise ValueError("permission sets may only contain registered tools")
            normalized[actor] = frozenset(tool_set)
        object.__setattr__(self, "permissions", normalized)

        modes = self.retrieval_search_modes
        if isinstance(modes, (str, bytes)):
            raise ValueError("retrieval_search_modes must contain strings")
        try:
            mode_set = set(modes)
        except TypeError as exc:
            raise ValueError("retrieval_search_modes must be iterable") from exc
        if not all(isinstance(mode, str) for mode in mode_set):
            raise ValueError("retrieval_search_modes must contain strings")
        if not mode_set <= VALID_TOOL_RETRIEVAL_MODES:
            raise ValueError("retrieval_search_modes contains an unsupported mode")
        object.__setattr__(self, "retrieval_search_modes", frozenset(mode_set))

        for name in ("max_calls_per_run", "max_calls_per_tool", "max_calls_per_node"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        timeout = self.timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout_seconds must be numeric")
        if not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        object.__setattr__(self, "timeout_seconds", float(timeout))

    def allows(self, actor: str, tool: str) -> bool:
        if not isinstance(actor, str):
            return False
        return tool in self.permissions.get(actor, frozenset())


def policy_for_workflow(
    agent_mode: str,
    retrieval_mode: str,
    *,
    max_calls_per_run: int = 8,
    max_calls_per_tool: int = 3,
    max_calls_per_node: int = 3,
    timeout_seconds: float = 5.0,
) -> ToolPolicy:
    """Build least-privilege permissions for a workflow configuration."""
    if agent_mode not in VALID_AGENT_MODES:
        raise ValueError(f"unsupported agent mode: {agent_mode}")
    if retrieval_mode not in VALID_RETRIEVAL_MODES:
        raise ValueError(f"unsupported retrieval mode: {retrieval_mode}")

    has_vector = retrieval_mode in {"vector", "hybrid"}
    has_graph = retrieval_mode in {"graph", "hybrid"}
    retrieval_search_modes: frozenset[str] = frozenset()
    if retrieval_mode == "vector":
        retrieval_search_modes = frozenset({"vector"})
    elif retrieval_mode == "hybrid":
        retrieval_search_modes = frozenset({"vector", "hybrid"})

    if agent_mode == "single":
        tools = {"evidence.search"}
        if has_vector:
            tools.add("retrieval.search")
        if has_graph:
            tools.add("graph.query")
        if retrieval_mode != "none":
            tools.add("threat_intel.lookup")
        permissions = {"single-agent": frozenset(tools)}
    else:
        knowledge_tools: set[str] = set()
        if has_vector:
            knowledge_tools.add("retrieval.search")
        if has_graph:
            knowledge_tools.add("graph.query")
        permissions = {
            "triage-agent": frozenset({"evidence.search"}),
            "investigation-agent": frozenset({"evidence.search"}),
            "knowledge-agent": frozenset(knowledge_tools),
            "intelligence-agent": (
                frozenset({"threat_intel.lookup"})
                if retrieval_mode != "none" else frozenset()
            ),
            "response-agent": frozenset(),
        }

    return ToolPolicy(
        permissions=permissions,
        retrieval_search_modes=retrieval_search_modes,
        max_calls_per_run=max_calls_per_run,
        max_calls_per_tool=max_calls_per_tool,
        max_calls_per_node=max_calls_per_node,
        timeout_seconds=timeout_seconds,
    )
