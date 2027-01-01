"""Read-only global Knowledge Graph Explorer service.

The service sits between the analyst API and a graph repository
(``Neo4jKnowledgeGraph`` in production, ``InMemoryKnowledgeGraph`` in tests).
It validates filters, bounds every query, paginates deterministically, and
returns only stable graph IDs and redacted provenance fields.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Iterable, Mapping, Protocol, Sequence

from noxalyt.knowledge.graph import (
    DEFAULT_SNAPSHOT_NODES,
    DEFAULT_SNAPSHOT_RELATIONSHIPS,
    GraphNode,
    GraphRelationship,
    GraphSnapshot,
)

MAX_SNAPSHOT_SCOPE = "all"
MAX_SEARCH_LIMIT = 200
MAX_RELATIONSHIPS_LIMIT = 500
MAX_EXPAND_DEPTH = 3
MAX_EXPAND_NODES = 500
MAX_EXPAND_EDGES = 1000
MAX_EXPAND_ROOTS = 50
MAX_PROPERTY_FILTERS = 12
TIMESTAMP_PATTERN = re.compile(
    r"^(?P<seconds>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<offset>Z|[+-]\d{2}:\d{2})$"
)
_PROPERTY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


class GraphExplorerError(RuntimeError):
    """Base error for the graph explorer boundary."""


class GraphUnavailableError(GraphExplorerError):
    """The graph backend is not configured or could not be read."""


class GraphNotFoundError(GraphExplorerError):
    """A requested entity or relationship does not exist."""


class GraphValidationError(GraphExplorerError):
    """The caller supplied invalid or unbounded query parameters."""


class SnapshotRepository(Protocol):
    def snapshot(
        self,
        *,
        max_nodes: int = DEFAULT_SNAPSHOT_NODES,
        max_edges: int = DEFAULT_SNAPSHOT_RELATIONSHIPS,
        scope: str | None = None,
    ) -> GraphSnapshot: ...


def parse_utc_timestamp(value: Any, name: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise GraphValidationError(f"{name} must be an ISO timestamp string.")
    match = TIMESTAMP_PATTERN.fullmatch(value.strip())
    if match is None:
        raise GraphValidationError(f"{name} must be an ISO timestamp with a UTC offset.")
    offset = "+00:00" if match["offset"] == "Z" else match["offset"]
    try:
        second = datetime.fromisoformat(match["seconds"] + offset).astimezone(timezone.utc)
    except ValueError as exc:
        raise GraphValidationError(f"{name} is not a valid timestamp.") from exc
    fraction = (match["fraction"] or "")[:6].ljust(6, "0")
    try:
        return datetime.fromisoformat(
            second.strftime("%Y-%m-%dT%H:%M:%S") + "." + fraction + "+00:00"
        )
    except ValueError as exc:
        raise GraphValidationError(f"{name} is not a valid timestamp.") from exc


def _safe_dt(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return parse_utc_timestamp(value)
    except GraphValidationError:
        return None


def _range_overlaps(
    first: str | None,
    last: str | None,
    start: datetime | None,
    end: datetime | None,
) -> bool:
    if start is None and end is None:
        return True
    parsed_first = _safe_dt(first) or _safe_dt(last)
    parsed_last = _safe_dt(last) or _safe_dt(first)
    if parsed_first is None or parsed_last is None:
        return False
    if parsed_first > parsed_last:
        parsed_first, parsed_last = parsed_last, parsed_first
    if start is not None and parsed_last < start:
        return False
    if end is not None and parsed_first > end:
        return False
    return True


def _validate_scope(scope: str | None) -> str:
    if scope is None:
        return "all"
    if not isinstance(scope, str):
        raise GraphValidationError("scope must be a string.")
    value = scope.strip().lower() or "all"
    if value not in {"all", "observed", "reference"}:
        raise GraphValidationError("scope must be observed, reference, or all.")
    return value


def _validate_limit(value: int, maximum: int, name: str = "limit") -> int:
    if type(value) is not int or value < 1 or value > maximum:
        raise GraphValidationError(f"{name} must be between 1 and {maximum}.")
    return value


def _validate_offset(value: int) -> int:
    if type(value) is not int or value < 0:
        raise GraphValidationError("offset must be a non-negative integer.")
    return value


def _validate_types(values: Sequence[str] | None, name: str, maximum: int = 24) -> set[str]:
    if values is None:
        return set()
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, Sequence) or len(values) > maximum:
        raise GraphValidationError(f"{name} must contain at most {maximum} values.")
    result: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 128:
            raise GraphValidationError(f"{name} entries must be non-empty strings.")
        result.add(value.strip().casefold())
    return result


def _validate_properties(properties: Mapping[str, Any] | None) -> dict[str, str]:
    if properties is None:
        return {}
    if not isinstance(properties, Mapping):
        raise GraphValidationError("property filters must be an object.")
    if len(properties) > MAX_PROPERTY_FILTERS:
        raise GraphValidationError(f"at most {MAX_PROPERTY_FILTERS} property filters are allowed.")
    result: dict[str, str] = {}
    for key, value in properties.items():
        if not isinstance(key, str) or not _PROPERTY_KEY_PATTERN.fullmatch(key):
            raise GraphValidationError(f"invalid property filter key: {key!r}")
        if value is None or isinstance(value, (dict, list, tuple)):
            raise GraphValidationError("property filter values must be scalar.")
        result[key] = str(value)
    return result


def _value_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def _property_match(properties: Mapping[str, Any], expected: Mapping[str, str]) -> bool:
    if not expected:
        return True
    for key, wanted in expected.items():
        if key not in properties:
            return False
        value = properties[key]
        candidates = value if isinstance(value, list) else [value]
        if not any(_value_text(item).casefold() == wanted.casefold() for item in candidates):
            return False
    return True


def _node_properties_text(node: GraphNode) -> str:
    values = [node.id, node.key, node.name, node.entity_type]
    for value in node.properties.values():
        if isinstance(value, list):
            values.extend(_value_text(item) for item in value)
        else:
            values.append(_value_text(value))
    return " ".join(values).casefold()


def _edge_time(edge: GraphRelationship) -> tuple[str | None, str | None]:
    first = edge.first_seen or edge.observed_at
    last = edge.last_seen or edge.observed_at
    return first, last


class KnowledgeGraphExplorer:
    """Stable graph query service independent of investigation workflows."""

    def __init__(
        self,
        repository: SnapshotRepository,
        *,
        snapshot_nodes: int = DEFAULT_SNAPSHOT_NODES,
        snapshot_relationships: int = DEFAULT_SNAPSHOT_RELATIONSHIPS,
    ) -> None:
        if type(snapshot_nodes) is not int or snapshot_nodes <= 0:
            raise ValueError("snapshot_nodes must be a positive integer")
        if type(snapshot_relationships) is not int or snapshot_relationships <= 0:
            raise ValueError("snapshot_relationships must be a positive integer")
        self.repository = repository
        self.snapshot_nodes = snapshot_nodes
        self.snapshot_relationships = snapshot_relationships

    def snapshot(
        self,
        *,
        scope: str | None = None,
        max_nodes: int | None = None,
        max_edges: int | None = None,
    ) -> GraphSnapshot:
        selected_scope = _validate_scope(scope)
        node_limit = max_nodes if max_nodes is not None else self.snapshot_nodes
        edge_limit = max_edges if max_edges is not None else self.snapshot_relationships
        if type(node_limit) is not int or node_limit <= 0 or type(edge_limit) is not int or edge_limit <= 0:
            raise GraphValidationError("snapshot limits must be positive integers.")
        try:
            snapshot = self.repository.snapshot(
                max_nodes=node_limit,
                max_edges=edge_limit,
                scope=selected_scope,
            )
        except GraphValidationError:
            raise
        except Exception as exc:  # pragma: no cover - defensive boundary
            raise GraphUnavailableError(
                "The knowledge graph is unavailable. Check the Neo4j connection and try again."
            ) from exc
        if not isinstance(snapshot, GraphSnapshot):
            raise GraphUnavailableError("The knowledge graph returned an invalid snapshot.")
        return snapshot

    @staticmethod
    def _node_dto(
        node: GraphNode,
        degree: Mapping[str, tuple[int, int]] | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "id": node.id,
            "scope": node.scope,
            "type": node.entity_type,
            "key": node.key,
            "name": node.name,
            "case_ids": list(node.case_ids),
            "evidence_ids": list(node.evidence_ids),
            "source_refs": list(node.source_refs),
            "first_seen": node.first_seen,
            "last_seen": node.last_seen,
            "properties": node.properties,
        }
        if degree is not None and node.id in degree:
            incoming, outgoing = degree[node.id]
            result["degree"] = {"in": incoming, "out": outgoing, "total": incoming + outgoing}
        return result

    @staticmethod
    def _edge_dto(edge: GraphRelationship, nodes: Mapping[str, GraphNode]) -> dict[str, Any]:
        source = nodes.get(edge.source_id)
        target = nodes.get(edge.target_id)
        return {
            "id": edge.id,
            "scope": edge.scope,
            "type": edge.type,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "source": {
                "id": edge.source_id,
                "name": source.name if source else edge.source_id,
                "type": source.entity_type if source else "Entity",
            },
            "target": {
                "id": edge.target_id,
                "name": target.name if target else edge.target_id,
                "type": target.entity_type if target else "Entity",
            },
            "case_id": edge.case_id,
            "evidence_ids": list(edge.evidence_ids),
            "source_refs": list(edge.source_refs),
            "observed_at": edge.observed_at,
            "first_seen": edge.first_seen,
            "last_seen": edge.last_seen,
            "properties": edge.properties,
        }

    @staticmethod
    def _degrees(edges: Iterable[GraphRelationship]) -> dict[str, tuple[int, int]]:
        incoming: dict[str, int] = {}
        outgoing: dict[str, int] = {}
        for edge in edges:
            outgoing[edge.source_id] = outgoing.get(edge.source_id, 0) + 1
            incoming[edge.target_id] = incoming.get(edge.target_id, 0) + 1
        keys = set(incoming) | set(outgoing)
        return {key: (incoming.get(key, 0), outgoing.get(key, 0)) for key in keys}

    def catalog(self, *, scope: str | None = None) -> dict[str, Any]:
        snapshot = self.snapshot(scope=scope)
        entity_counts: dict[tuple[str, str], int] = {}
        relationship_counts: dict[tuple[str, str], int] = {}
        for node in snapshot.nodes:
            key = (node.scope, node.entity_type)
            entity_counts[key] = entity_counts.get(key, 0) + 1
        for edge in snapshot.relationships:
            key = (edge.scope, edge.type)
            relationship_counts[key] = relationship_counts.get(key, 0) + 1
        return {
            "scope": snapshot.scope,
            "entity_types": [
                {"scope": scope_name, "type": type_name, "count": count}
                for (scope_name, type_name), count in sorted(entity_counts.items())
            ],
            "relationship_types": [
                {"scope": scope_name, "type": type_name, "count": count}
                for (scope_name, type_name), count in sorted(relationship_counts.items())
            ],
            "totals": {
                "nodes": len(snapshot.nodes),
                "relationships": len(snapshot.relationships),
                "truncated": snapshot.truncated,
            },
        }

    def search_entities(
        self,
        q: str = "",
        *,
        types: Sequence[str] | None = None,
        scope: str | None = None,
        case_id: str | None = None,
        properties: Mapping[str, Any] | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if not isinstance(q, str) or len(q) > 200:
            raise GraphValidationError("q must be a string of at most 200 characters.")
        _validate_limit(limit, MAX_SEARCH_LIMIT)
        _validate_offset(offset)
        type_filter = _validate_types(types, "type")
        property_filter = _validate_properties(properties)
        normalized_case = None
        if case_id is not None:
            if not isinstance(case_id, str) or not case_id.strip() or len(case_id) > 128:
                raise GraphValidationError("case_id must be a non-empty string.")
            normalized_case = case_id.strip()
        start = parse_utc_timestamp(time_from, "from") if time_from else None
        end = parse_utc_timestamp(time_to, "to") if time_to else None
        if start and end and start > end:
            raise GraphValidationError("from must not be after to.")
        snapshot = self.snapshot(scope=scope)
        degrees = self._degrees(snapshot.relationships)
        needle = q.strip().casefold()
        matches: list[tuple[int, GraphNode]] = []
        for node in snapshot.nodes:
            if type_filter and node.entity_type.casefold() not in type_filter:
                continue
            if normalized_case is not None and normalized_case not in node.case_ids:
                continue
            if not _property_match(node.properties, property_filter):
                continue
            if not _range_overlaps(node.first_seen, node.last_seen, start, end):
                continue
            if needle:
                haystack = _node_properties_text(node)
                if needle not in haystack:
                    continue
                lower_name = node.name.casefold()
                lower_key = node.key.casefold()
                if needle == lower_name or needle == lower_key or needle == node.id.casefold():
                    rank = 0
                elif lower_name.startswith(needle) or lower_key.startswith(needle):
                    rank = 1
                else:
                    rank = 2
            else:
                rank = 0
            matches.append((rank, node))
        matches.sort(key=lambda pair: (
            pair[0],
            -sum(degrees.get(pair[1].id, (0, 0))),
            pair[1].scope,
            pair[1].entity_type,
            pair[1].name.casefold(),
            pair[1].id,
        ))
        total = len(matches)
        page = matches[offset:offset + limit]
        return {
            "items": [self._node_dto(node, degrees) | {"search_rank": rank} for rank, node in page],
            "total": total,
            "limit": limit,
            "offset": offset,
            "scope": snapshot.scope,
            "truncated": snapshot.truncated,
        }

    def _require_snapshot_entity(
        self,
        snapshot: GraphSnapshot,
        entity_id: str,
    ) -> tuple[GraphNode, dict[str, GraphNode]]:
        if not isinstance(entity_id, str) or not entity_id or len(entity_id) > 256:
            raise GraphValidationError("entity_id must be a non-empty string.")
        nodes = snapshot.node_map()
        node = nodes.get(entity_id)
        if node is None:
            raise GraphNotFoundError("Knowledge graph entity not found.")
        return node, nodes

    def get_entity(
        self,
        entity_id: str,
        *,
        scope: str | None = None,
        relationship_limit: int = 200,
    ) -> dict[str, Any]:
        _validate_limit(relationship_limit, MAX_RELATIONSHIPS_LIMIT, "relationship_limit")
        snapshot = self.snapshot(scope=scope)
        node, nodes = self._require_snapshot_entity(snapshot, entity_id)
        edges = [
            edge for edge in snapshot.relationships
            if edge.source_id == entity_id or edge.target_id == entity_id
        ]
        edges.sort(key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id))
        degrees = self._degrees(snapshot.relationships)
        return {
            "entity": self._node_dto(node, degrees),
            "relationships": [
                self._edge_dto(edge, nodes) for edge in edges[:relationship_limit]
            ],
            "relationship_total": len(edges),
            "truncated": snapshot.truncated or len(edges) > relationship_limit,
        }

    def list_relationships(
        self,
        entity_id: str,
        *,
        direction: str = "both",
        types: Sequence[str] | None = None,
        scope: str | None = None,
        properties: Mapping[str, Any] | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        if direction not in {"in", "out", "both"}:
            raise GraphValidationError("direction must be in, out, or both.")
        _validate_limit(limit, MAX_RELATIONSHIPS_LIMIT)
        _validate_offset(offset)
        type_filter = _validate_types(types, "type")
        property_filter = _validate_properties(properties)
        start = parse_utc_timestamp(time_from, "from") if time_from else None
        end = parse_utc_timestamp(time_to, "to") if time_to else None
        if start and end and start > end:
            raise GraphValidationError("from must not be after to.")
        snapshot = self.snapshot(scope=scope)
        node, nodes = self._require_snapshot_entity(snapshot, entity_id)
        matches: list[GraphRelationship] = []
        for edge in snapshot.relationships:
            if direction == "out" and edge.source_id != entity_id:
                continue
            if direction == "in" and edge.target_id != entity_id:
                continue
            if direction == "both" and entity_id not in {edge.source_id, edge.target_id}:
                continue
            if type_filter and edge.type.casefold() not in type_filter:
                continue
            if not _property_match(edge.properties, property_filter):
                continue
            first, last = _edge_time(edge)
            if not _range_overlaps(first, last, start, end):
                continue
            matches.append(edge)
        matches.sort(key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id))
        return {
            "entity": self._node_dto(node),
            "items": [
                self._edge_dto(edge, nodes) for edge in matches[offset:offset + limit]
            ],
            "total": len(matches),
            "limit": limit,
            "offset": offset,
            "truncated": snapshot.truncated,
        }

    def get_relationship(
        self,
        relationship_id: str,
        *,
        scope: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(relationship_id, str) or not relationship_id or len(relationship_id) > 256:
            raise GraphValidationError("relationship_id must be a non-empty string.")
        snapshot = self.snapshot(scope=scope)
        edge = snapshot.relationship_map().get(relationship_id)
        if edge is None:
            raise GraphNotFoundError("Knowledge graph relationship not found.")
        return self._edge_dto(edge, snapshot.node_map())

    def expand(
        self,
        entity_ids: Sequence[str],
        *,
        depth: int = 1,
        direction: str = "both",
        scope: str | None = None,
        relationship_types: Sequence[str] | None = None,
        entity_types: Sequence[str] | None = None,
        properties: Mapping[str, Any] | None = None,
        entity_properties: Mapping[str, Any] | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        max_nodes: int = 100,
        max_edges: int = 200,
    ) -> dict[str, Any]:
        if not isinstance(entity_ids, Sequence) or isinstance(entity_ids, (str, bytes)):
            raise GraphValidationError("entity_ids must be a list of stable entity IDs.")
        roots = []
        seen_roots: set[str] = set()
        for entity_id in entity_ids:
            if not isinstance(entity_id, str) or not entity_id or len(entity_id) > 256:
                raise GraphValidationError("entity_ids entries must be non-empty strings.")
            if entity_id not in seen_roots:
                roots.append(entity_id)
                seen_roots.add(entity_id)
        if not roots or len(roots) > MAX_EXPAND_ROOTS:
            raise GraphValidationError(f"entity_ids must contain 1 to {MAX_EXPAND_ROOTS} IDs.")
        if type(depth) is not int or depth < 1 or depth > MAX_EXPAND_DEPTH:
            raise GraphValidationError(f"depth must be between 1 and {MAX_EXPAND_DEPTH}.")
        if direction not in {"in", "out", "both"}:
            raise GraphValidationError("direction must be in, out, or both.")
        _validate_limit(max_nodes, MAX_EXPAND_NODES, "max_nodes")
        _validate_limit(max_edges, MAX_EXPAND_EDGES, "max_edges")
        rel_filter = _validate_types(relationship_types, "relationship_types")
        entity_filter = _validate_types(entity_types, "entity_types")
        rel_properties = _validate_properties(properties)
        node_properties = _validate_properties(entity_properties)
        start = parse_utc_timestamp(time_from, "from") if time_from else None
        end = parse_utc_timestamp(time_to, "to") if time_to else None
        if start and end and start > end:
            raise GraphValidationError("from must not be after to.")
        snapshot = self.snapshot(scope=scope)
        node_map = snapshot.node_map()
        missing = [root for root in roots if root not in node_map]
        if missing:
            raise GraphNotFoundError(f"Knowledge graph entity not found: {missing[0]}")
        included: dict[str, GraphNode] = {}
        included_edges: dict[str, GraphRelationship] = {}
        for root in roots:
            included[root] = node_map[root]
        frontier = set(roots)
        truncated = snapshot.truncated
        for _ in range(depth):
            if not frontier:
                break
            next_frontier: set[str] = set()
            for edge in snapshot.relationships:
                if rel_filter and edge.type.casefold() not in rel_filter:
                    continue
                if not _property_match(edge.properties, rel_properties):
                    continue
                first, last = _edge_time(edge)
                if not _range_overlaps(first, last, start, end):
                    continue
                source_in = edge.source_id in frontier
                target_in = edge.target_id in frontier
                if direction == "out" and not source_in:
                    continue
                if direction == "in" and not target_in:
                    continue
                if direction == "both" and not (source_in or target_in):
                    continue
                candidates = []
                if direction in {"out", "both"} and source_in:
                    candidates.append(edge.target_id)
                if direction in {"in", "both"} and target_in:
                    candidates.append(edge.source_id)
                for candidate_id in candidates:
                    if candidate_id in included:
                        continue
                    candidate = node_map.get(candidate_id)
                    if candidate is None:
                        continue
                    if entity_filter and candidate.entity_type.casefold() not in entity_filter:
                        continue
                    if not _property_match(candidate.properties, node_properties):
                        continue
                    if len(included) >= max_nodes:
                        truncated = True
                        continue
                    included[candidate_id] = candidate
                    next_frontier.add(candidate_id)
                if (
                    edge.source_id in included
                    and edge.target_id in included
                    and (source_in or target_in or edge.source_id in next_frontier or edge.target_id in next_frontier)
                ):
                    if edge.id not in included_edges:
                        if len(included_edges) >= max_edges:
                            truncated = True
                        else:
                            included_edges[edge.id] = edge
            frontier = next_frontier
        nodes = sorted(
            included.values(),
            key=lambda node: (node.scope, node.entity_type, node.name.casefold(), node.id),
        )
        edges = sorted(
            included_edges.values(),
            key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id),
        )
        return {
            "roots": roots,
            "depth": depth,
            "direction": direction,
            "scope": snapshot.scope,
            "nodes": [self._node_dto(node) for node in nodes],
            "relationships": [self._edge_dto(edge, included) for edge in edges],
            "counts": {"nodes": len(nodes), "relationships": len(edges)},
            "truncated": truncated,
        }

    def connected_entities(
        self,
        *,
        types: Sequence[str] | None = None,
        relationship_types: Sequence[str] | None = None,
        scope: str | None = None,
        case_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        min_degree: int = 1,
        limit: int = 25,
    ) -> dict[str, Any]:
        _validate_limit(limit, 100)
        if type(min_degree) is not int or min_degree < 0 or min_degree > 10000:
            raise GraphValidationError("min_degree must be a non-negative integer.")
        type_filter = _validate_types(types, "type")
        rel_filter = _validate_types(relationship_types, "relationship_type")
        normalized_case = case_id.strip() if isinstance(case_id, str) and case_id.strip() else None
        start = parse_utc_timestamp(time_from, "from") if time_from else None
        end = parse_utc_timestamp(time_to, "to") if time_to else None
        if start and end and start > end:
            raise GraphValidationError("from must not be after to.")
        snapshot = self.snapshot(scope=scope)
        all_node_ids = set(snapshot.node_map())
        nodes = [
            node for node in snapshot.nodes
            if (not type_filter or node.entity_type.casefold() in type_filter)
            and (normalized_case is None or normalized_case in node.case_ids)
            and _range_overlaps(node.first_seen, node.last_seen, start, end)
        ]
        edges = []
        for edge in snapshot.relationships:
            if edge.source_id not in all_node_ids or edge.target_id not in all_node_ids:
                continue
            if rel_filter and edge.type.casefold() not in rel_filter:
                continue
            if normalized_case is not None and edge.case_id is not None and edge.case_id != normalized_case:
                continue
            first, last = _edge_time(edge)
            if not _range_overlaps(first, last, start, end):
                continue
            edges.append(edge)
        degrees = self._degrees(edges)
        scored = []
        for node in nodes:
            incoming, outgoing = degrees.get(node.id, (0, 0))
            total = incoming + outgoing
            if total >= min_degree:
                scored.append((node, incoming, outgoing, total))
        scored.sort(key=lambda row: (-row[3], -row[2], -row[1], row[0].id))
        return {
            "items": [
                {
                    **self._node_dto(node, degrees),
                    "degree": {"in": incoming, "out": outgoing, "total": total},
                }
                for node, incoming, outgoing, total in scored[:limit]
            ],
            "total": len(scored),
            "limit": limit,
            "scope": snapshot.scope,
            "truncated": snapshot.truncated,
        }


__all__ = [
    "GraphExplorerError",
    "GraphNotFoundError",
    "GraphUnavailableError",
    "GraphValidationError",
    "KnowledgeGraphExplorer",
    "MAX_EXPAND_DEPTH",
    "MAX_EXPAND_EDGES",
    "MAX_EXPAND_NODES",
    "MAX_EXPAND_ROOTS",
    "SnapshotRepository",
    "parse_utc_timestamp",
]
