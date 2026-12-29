"""LangGraph execution adapter for the stateful investigation workflow.

LangGraph is the primary orchestration engine. The small
sequential fallback keeps the base library and system-Python test suite
runnable when the optional agent runtime is not installed; both engines execute
the same deterministic node functions and the same persisted checkpoints.
"""

from typing import Any, Iterator, TypedDict

from noxalyt.agents.nodes import NodeDependencies, run_node
from noxalyt.agents.state import END_NODE, NODE_SEQUENCE

try:  # pragma: no cover - availability is environment-dependent
    from importlib.metadata import PackageNotFoundError, version as _version

    from langgraph.graph import END, START, StateGraph

    LANGGRAPH_AVAILABLE = True
    try:
        LANGGRAPH_VERSION: str | None = _version("langgraph")
    except PackageNotFoundError:
        LANGGRAPH_VERSION = "unknown"
except ImportError:  # pragma: no cover - exercised by the base test environment
    END = None
    START = None
    StateGraph = None
    LANGGRAPH_AVAILABLE = False
    LANGGRAPH_VERSION = None


class _GraphState(TypedDict, total=False):
    data: dict[str, Any]


class WorkflowGraph:
    """Compile and stream the six-node workflow using LangGraph when present."""

    def __init__(self, dependencies: NodeDependencies) -> None:
        self.dependencies = dependencies
        self.engine_name = "langgraph" if LANGGRAPH_AVAILABLE else "sequential-fallback"
        self._app: Any = None
        if LANGGRAPH_AVAILABLE:
            self._app = self._compile_langgraph()

    def _compile_langgraph(self) -> Any:
        builder = StateGraph(_GraphState)
        for node_name in NODE_SEQUENCE:
            def make_node(name: str):
                def execute(graph_state: _GraphState) -> _GraphState:
                    data = graph_state.get("data")
                    if not isinstance(data, dict):
                        raise ValueError("workflow graph state is malformed")
                    return {"data": run_node(name, data, self.dependencies)}
                return execute
            builder.add_node(node_name, make_node(node_name))

        entry_map = {name: name for name in NODE_SEQUENCE}
        entry_map[END_NODE] = END
        builder.add_conditional_edges(
            START,
            lambda state: state["data"].get("next_node") or NODE_SEQUENCE[0],
            entry_map,
        )
        for current, following in zip(NODE_SEQUENCE, NODE_SEQUENCE[1:]):
            builder.add_edge(current, following)
        builder.add_edge(NODE_SEQUENCE[-1], END)
        return builder.compile()

    def stream(self, state: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Yield the state after each completed node, starting at next_node."""
        if self._app is not None:
            first = True
            for value in self._app.stream({"data": state}, stream_mode="values"):
                data = value.get("data")
                if not isinstance(data, dict):
                    raise ValueError("workflow graph returned malformed state")
                if first:
                    first = False
                    continue
                yield data
            return

        current = state
        node = current.get("next_node") or NODE_SEQUENCE[0]
        while node != END_NODE and node in NODE_SEQUENCE:
            current = run_node(node, current, self.dependencies)
            yield current
            node = current.get("next_node") or END_NODE
