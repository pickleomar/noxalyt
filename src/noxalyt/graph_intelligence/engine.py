"""Deterministic structural and security rules over the observed graph.

Each rule is explicit, versioned, and bounded by the snapshot read limit. Rules
return ``matched``, ``no_match``, or ``insufficient_data`` and every match
includes the relationships, evidence IDs, counts, parameters, and reasoning that
produced it. No LLM is called to generate detections and no action is taken.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from typing import Any, Callable, Iterable, Mapping

from noxalyt.knowledge.explorer import GraphValidationError, parse_utc_timestamp
from noxalyt.knowledge.graph import (
    DEFAULT_SNAPSHOT_NODES,
    DEFAULT_SNAPSHOT_RELATIONSHIPS,
    GraphNode,
    GraphRelationship,
    GraphSnapshot,
)

ACCOUNT_TYPES = frozenset({"Account", "User"})
IP_TYPES = frozenset({"IP"})
HOST_TYPES = frozenset({"Host"})
DOMAIN_TYPES = frozenset({"Domain"})
ROLE_TYPES = frozenset({"Role"})
PRIVILEGE_TYPES = frozenset({"Privilege"})
CROSS_BOUNDARY_TYPES = frozenset({"Account", "User", "IP", "Process"})
SECURITY_SCOPES = frozenset({"observed", "reference", "all"})
RULE_CATEGORIES = frozenset({"structural", "security"})
MAX_FINDING_LIMIT = 500
MAX_WINDOW_HOURS_DEFAULT = 24


class GraphIntelligenceError(RuntimeError):
    """Base error for the graph intelligence boundary."""


class GraphIntelligenceUnavailableError(GraphIntelligenceError):
    """The graph snapshot could not be read."""


class GraphIntelligenceValidationError(GraphIntelligenceError):
    """The caller supplied invalid or unbounded parameters."""


class GraphIntelligenceNotFoundError(GraphIntelligenceError):
    """A finding with the requested ID is not present."""


@dataclass(frozen=True)
class RuleSpec:
    id: str
    title: str
    category: str
    version: str
    description: str
    parameters: dict[str, Any]
    data_requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "version": self.version,
            "description": self.description,
            "parameters": dict(self.parameters),
            "data_requirements": list(self.data_requirements),
        }


RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        id="struct.rare_edges",
        title="Rare relationship types",
        category="structural",
        version="1.0.0",
        description=(
            "Finds relationship types whose observed frequency is at or below the "
            "configured rare-edge threshold in the evaluated scope and window."
        ),
        parameters={"max_frequency": 2},
        data_requirements=("At least one relationship in the evaluated scope and window.",),
    ),
    RuleSpec(
        id="struct.degree_outliers",
        title="Degree outliers",
        category="structural",
        version="1.0.0",
        description=(
            "Finds entities whose incident relationship count is an outlier relative "
            "to peers of the same entity type, using median and median absolute deviation."
        ),
        parameters={"min_peer_group": 3, "min_degree": 3, "mad_multiplier": 3.0},
        data_requirements=(
            "At least one peer group of 3 or more active entities of the same type.",
        ),
    ),
    RuleSpec(
        id="struct.bridge_entities",
        title="Bridge entities",
        category="structural",
        version="1.0.0",
        description=(
            "Finds articulation points whose removal splits a connected component into "
            "two or more components."
        ),
        parameters={"min_component_size": 3},
        data_requirements=("At least one connected component with 3 or more entities.",),
    ),
    RuleSpec(
        id="struct.temporal_bursts",
        title="Temporal activity bursts",
        category="structural",
        version="1.0.0",
        description=(
            "Finds entity activity concentrated in a short fixed UTC bucket above a "
            "deterministic mean-rate baseline in the evaluation window."
        ),
        parameters={
            "bucket_minutes": 15,
            "min_edges": 3,
            "baseline_ratio": 2.0,
            "default_window_hours": 24,
        },
        data_requirements=("Dated relationships in the evaluated scope.",),
    ),
    RuleSpec(
        id="sec.credential_reuse",
        title="Credential reuse / identity spread",
        category="security",
        version="1.0.0",
        description=(
            "Detects observable successful-authentication spread: one source IP "
            "authenticating as multiple accounts, or one account authenticating from "
            "multiple source IPs. It never accesses or compares passwords or hashes."
        ),
        parameters={"min_accounts_per_source": 2, "min_sources_per_account": 2},
        data_requirements=(
            "Observed evidence-backed AUTHENTICATED_AS relationships from an IP address "
            "to an Account/User.",
        ),
    ),
    RuleSpec(
        id="sec.lateral_movement",
        title="Lateral movement (ordered multi-host authentication)",
        category="security",
        version="1.0.0",
        description=(
            "Detects an account with evidence-backed successful authentications on two "
            "or more distinct hosts, ordered by relationship timestamps."
        ),
        parameters={"min_distinct_hosts": 2},
        data_requirements=(
            "Observed evidence-backed, timestamped AUTHENTICATED_ON relationships from "
            "an Account/User to a Host.",
        ),
    ),
    RuleSpec(
        id="sec.privilege_escalation",
        title="Privilege escalation (role assignment)",
        category="security",
        version="1.0.0",
        description=(
            "Detects an evidence-backed ASSIGNED_ROLE relationship from an Account/User "
            "to a Role marked privileged or linked to a Privilege by an observed "
            "GRANTS relationship."
        ),
        parameters={"require_privileged_role": True},
        data_requirements=(
            "Observed evidence-backed ASSIGNED_ROLE relationships from an Account/User "
            "to a Role, plus privileged role metadata or observed GRANTS relationships.",
        ),
    ),
    RuleSpec(
        id="sec.cross_domain_dns",
        title="Cross-domain DNS infrastructure",
        category="security",
        version="1.0.0",
        description=(
            "Detects a target IP or host resolved to by evidence-backed RESOLVED_TO "
            "relationships from two or more distinct Domain entities."
        ),
        parameters={"min_domains_per_target": 2},
        data_requirements=(
            "Observed evidence-backed RESOLVED_TO relationships from Domain to IP/Host.",
        ),
    ),
    RuleSpec(
        id="sec.cross_boundary_entity",
        title="Cross-boundary entity",
        category="security",
        version="1.0.0",
        description=(
            "Detects an account, IP address, or process linked by evidence-backed "
            "observed relationships across two or more distinct case/evidence-set "
            "boundaries."
        ),
        parameters={"min_case_boundaries": 2, "eligible_entity_types": ["Account", "User", "IP", "Process"]},
        data_requirements=(
            "Observed evidence-backed relationships with case_id provenance for an "
            "Account/User/IP/Process entity.",
        ),
    ),
)

_RULE_BY_ID = {rule.id: rule for rule in RULES}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: Any, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        return parse_utc_timestamp(value, name)
    except GraphValidationError as exc:
        raise GraphIntelligenceValidationError(str(exc)) from exc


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


def _edge_range(edge: GraphRelationship) -> tuple[str | None, str | None]:
    first = edge.first_seen or edge.observed_at or edge.last_seen
    last = edge.last_seen or edge.observed_at or edge.first_seen
    return first, last


def _edge_anchor(edge: GraphRelationship) -> datetime | None:
    for value in (edge.observed_at, edge.first_seen, edge.last_seen):
        parsed = _safe_dt(value)
        if parsed is not None:
            return parsed
    return None


def _evidence_count(edges: Iterable[GraphRelationship]) -> int:
    return len({evidence_id for edge in edges for evidence_id in edge.evidence_ids})


@dataclass
class _Outcome:
    findings: list[dict[str, Any]] = field(default_factory=list)
    data_gaps: list[str] = field(default_factory=list)
    evaluated: bool = True
    reason: str | None = None


@dataclass(frozen=True)
class _Context:
    snapshot: GraphSnapshot
    requested_scope: str
    window_from: datetime | None
    window_to: datetime | None

    @property
    def nodes(self) -> dict[str, GraphNode]:
        return self.snapshot.node_map()

    def request_window(self) -> dict[str, str | None] | None:
        if self.window_from is None and self.window_to is None:
            return None
        return {"from": _iso(self.window_from), "to": _iso(self.window_to)}

    def scope_edges(self) -> list[GraphRelationship]:
        return sorted(
            self.snapshot.relationships,
            key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id),
        )

    def structural_edges(self) -> list[GraphRelationship]:
        edges = []
        for edge in self.scope_edges():
            first, last = _edge_range(edge)
            if _range_overlaps(first, last, self.window_from, self.window_to):
                edges.append(edge)
        return edges

    def observed_edges(self) -> list[GraphRelationship]:
        nodes = self.nodes
        edges = []
        for edge in self.scope_edges():
            if edge.scope != "observed" or not edge.evidence_ids:
                continue
            source = nodes.get(edge.source_id)
            target = nodes.get(edge.target_id)
            if source is None or target is None:
                continue
            if source.scope != "observed" or target.scope != "observed":
                continue
            first, last = _edge_range(edge)
            if not _range_overlaps(first, last, self.window_from, self.window_to):
                continue
            edges.append(edge)
        return edges


def _node_summary(node: GraphNode) -> dict[str, Any]:
    return {
        "id": node.id,
        "scope": node.scope,
        "type": node.entity_type,
        "name": node.name,
        "key": node.key,
        "first_seen": node.first_seen,
        "last_seen": node.last_seen,
        "properties": node.properties,
    }


def _edge_summary(edge: GraphRelationship, nodes: Mapping[str, GraphNode]) -> dict[str, Any]:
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


def _build_finding(
    ctx: _Context,
    spec: RuleSpec,
    *,
    variant: str,
    entities: Iterable[GraphNode],
    relationships: Iterable[GraphRelationship],
    counts: dict[str, Any],
    reasoning: str,
    extra: Mapping[str, Any] | None = None,
    window: dict[str, str | None] | None = None,
    scope: str | None = None,
    data_gaps: Iterable[str] = (),
) -> dict[str, Any]:
    nodes_map = ctx.nodes
    entity_map: dict[str, GraphNode] = {}
    for node in entities:
        if node is not None:
            entity_map[node.id] = node
    edge_map: dict[str, GraphRelationship] = {}
    for edge in relationships:
        if edge is not None:
            edge_map[edge.id] = edge
    ordered_entities = sorted(
        entity_map.values(), key=lambda node: (node.scope, node.entity_type, node.name.casefold(), node.id)
    )
    ordered_edges = sorted(
        edge_map.values(), key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id)
    )
    evidence_ids = sorted({
        evidence_id for edge in ordered_edges for evidence_id in edge.evidence_ids
    })
    source_refs = sorted({
        source_ref for edge in ordered_edges for source_ref in edge.source_refs
    })
    case_ids = sorted({
        case_id
        for case_id in (
            [edge.case_id for edge in ordered_edges]
            + [case_id for node in ordered_entities for case_id in node.case_ids]
        )
        if case_id
    })
    finding_scope = scope or ctx.requested_scope
    finding_window = window if window is not None else ctx.request_window()
    id_payload = {
        "rule_id": spec.id,
        "rule_version": spec.version,
        "scope": finding_scope,
        "variant": variant,
        "window": finding_window,
        "entity_ids": [node.id for node in ordered_entities],
        "relationship_ids": [edge.id for edge in ordered_edges],
        "extra": dict(extra or {}),
    }
    digest = hashlib.sha256(
        json.dumps(id_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]
    return {
        "id": f"gif_{digest}",
        "rule_id": spec.id,
        "rule_version": spec.version,
        "rule_title": spec.title,
        "category": spec.category,
        "status": "matched",
        "scope": finding_scope,
        "variant": variant,
        "window": finding_window,
        "parameters": dict(spec.parameters),
        "counts": counts,
        "reasoning": reasoning,
        "data_gaps": list(data_gaps),
        "entity_ids": [node.id for node in ordered_entities],
        "entities": [_node_summary(node) for node in ordered_entities],
        "relationship_ids": [edge.id for edge in ordered_edges],
        "relationships": [_edge_summary(edge, nodes_map) for edge in ordered_edges],
        "evidence_ids": evidence_ids,
        "source_refs": source_refs,
        "case_ids": case_ids,
    }


# ---------------------------------------------------------------------------
# Structural rules
# ---------------------------------------------------------------------------


def _rule_rare_edges(ctx: _Context, spec: RuleSpec) -> _Outcome:
    edges = ctx.structural_edges()
    if not edges:
        return _Outcome(
            data_gaps=["No relationships overlap the selected scope and time window."],
            evaluated=False,
            reason="No relationships overlap the selected scope and time window.",
        )
    nodes = ctx.nodes
    max_frequency = int(spec.parameters["max_frequency"])
    groups: dict[str, list[GraphRelationship]] = {}
    for edge in edges:
        groups.setdefault(edge.type, []).append(edge)
    findings: list[dict[str, Any]] = []
    for rel_type in sorted(groups):
        group = groups[rel_type]
        if len(group) > max_frequency:
            continue
        group_nodes = [
            nodes[node_id] for node_id in sorted({edge.source_id for edge in group} | {edge.target_id for edge in group})
            if node_id in nodes
        ]
        evidence_count = _evidence_count(group)
        reasoning = (
            f"Relationship type {rel_type} appears {len(group)} time(s) in scope "
            f"{ctx.requested_scope}, at or below the rare-edge threshold of {max_frequency}. "
            f"The supporting relationships carry {evidence_count} distinct evidence ID(s)."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="rare_relationship_type",
            entities=group_nodes,
            relationships=group,
            counts={
                "relationships": len(group),
                "evidence": evidence_count,
                "max_frequency": max_frequency,
            },
            reasoning=reasoning,
            extra={"relationship_type": rel_type},
        ))
    return _Outcome(findings=findings, evaluated=True)


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def _rule_degree_outliers(ctx: _Context, spec: RuleSpec) -> _Outcome:
    edges = ctx.structural_edges()
    if not edges:
        return _Outcome(
            data_gaps=["No relationships overlap the selected scope and time window."],
            evaluated=False,
            reason="No relationships overlap the selected scope and time window.",
        )
    nodes = ctx.nodes
    active_ids = sorted({edge.source_id for edge in edges} | {edge.target_id for edge in edges})
    active_nodes = [nodes[node_id] for node_id in active_ids if node_id in nodes]
    degree: dict[str, int] = {node_id: 0 for node_id in active_ids}
    incident: dict[str, list[GraphRelationship]] = {node_id: [] for node_id in active_ids}
    for edge in edges:
        degree[edge.source_id] = degree.get(edge.source_id, 0) + 1
        degree[edge.target_id] = degree.get(edge.target_id, 0) + 1
        incident.setdefault(edge.source_id, []).append(edge)
        incident.setdefault(edge.target_id, []).append(edge)
    groups: dict[tuple[str, str], list[GraphNode]] = {}
    for node in active_nodes:
        groups.setdefault((node.scope, node.entity_type), []).append(node)
    min_peer_group = int(spec.parameters["min_peer_group"])
    min_degree = int(spec.parameters["min_degree"])
    multiplier = float(spec.parameters["mad_multiplier"])
    findings: list[dict[str, Any]] = []
    evaluated_groups = 0
    for (scope_name, entity_type), group_nodes in sorted(groups.items()):
        if len(group_nodes) < min_peer_group:
            continue
        evaluated_groups += 1
        degrees = [float(degree.get(node.id, 0)) for node in group_nodes]
        center = _median(degrees)
        deviations = [abs(value - center) for value in degrees]
        mad = _median(deviations)
        threshold = center + multiplier * max(mad, 1.0)
        for node in sorted(group_nodes, key=lambda item: item.id):
            node_degree = degree.get(node.id, 0)
            if node_degree < min_degree or node_degree < threshold:
                continue
            node_edges = sorted(
                {edge.id: edge for edge in incident.get(node.id, [])}.values(),
                key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id),
            )
            reasoning = (
                f"Entity {node.id} ({node.entity_type}) has degree {node_degree} "
                f"(incoming + outgoing relationships), compared with {len(group_nodes)} "
                f"active {entity_type} peers whose median degree is {center:g}, "
                f"MAD is {mad:g}, and outlier threshold is {threshold:g} "
                f"(median + {multiplier:g} × max(MAD, 1)). Minimum degree is {min_degree}."
            )
            findings.append(_build_finding(
                ctx, spec,
                variant="entity_type_degree_outlier",
                entities=[node] + [
                    nodes[endpoint]
                    for endpoint in sorted({e.source_id for e in node_edges} | {e.target_id for e in node_edges})
                    if endpoint in nodes and endpoint != node.id
                ],
                relationships=node_edges,
                counts={
                    "degree": node_degree,
                    "peer_group_size": len(group_nodes),
                    "median_degree": round(center, 3),
                    "mad_degree": round(mad, 3),
                    "threshold": round(threshold, 3),
                    "relationships": len(node_edges),
                    "evidence": _evidence_count(node_edges),
                },
                reasoning=reasoning,
                extra={"anchor_entity_id": node.id, "entity_type": entity_type, "entity_scope": scope_name},
            ))
    if not findings:
        if evaluated_groups == 0:
            reason = (
                f"No active entity-type peer group had at least {min_peer_group} entities, "
                "so degree outliers cannot be evaluated reliably."
            )
            return _Outcome(data_gaps=[reason], evaluated=False, reason=reason)
        return _Outcome(
            evaluated=True,
            reason=(
                f"{evaluated_groups} peer group(s) were evaluated and no entity met the "
                "degree-outlier conditions."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


def _articulation_points(adjacency: Mapping[str, set[str]]) -> set[str]:
    """Iterative Tarjan articulation-point discovery on an undirected graph."""
    indices: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    children: dict[str, int] = {node: 0 for node in adjacency}
    articulation: set[str] = set()
    next_index = 0
    for root in sorted(adjacency):
        if root in indices:
            continue
        indices[root] = next_index
        low[root] = next_index
        next_index += 1
        parent[root] = None
        stack: list[tuple[str, Any]] = [(root, iter(sorted(adjacency[root])))]
        while stack:
            node, iterator = stack[-1]
            try:
                neighbor = next(iterator)
            except StopIteration:
                stack.pop()
                parent_node = parent.get(node)
                if parent_node is not None:
                    low[parent_node] = min(low[parent_node], low[node])
                    if parent[parent_node] is not None and low[node] >= indices[parent_node]:
                        articulation.add(parent_node)
                continue
            if neighbor not in indices:
                parent[neighbor] = node
                children[node] = children.get(node, 0) + 1
                indices[neighbor] = next_index
                low[neighbor] = next_index
                next_index += 1
                stack.append((neighbor, iter(sorted(adjacency[neighbor]))))
            elif neighbor != parent.get(node):
                low[node] = min(low[node], indices[neighbor])
        if children.get(root, 0) > 1:
            articulation.add(root)
    return articulation


def _components_after_removal(
    component: set[str],
    adjacency: Mapping[str, set[str]],
    removed: str,
) -> int:
    remaining = set(component) - {removed}
    visited: set[str] = set()
    components = 0
    for start in sorted(remaining):
        if start in visited:
            continue
        components += 1
        stack = [start]
        visited.add(start)
        while stack:
            node = stack.pop()
            for neighbor in adjacency.get(node, ()):
                if neighbor == removed or neighbor not in remaining or neighbor in visited:
                    continue
                visited.add(neighbor)
                stack.append(neighbor)
    return components


def _rule_bridge_entities(ctx: _Context, spec: RuleSpec) -> _Outcome:
    edges = ctx.structural_edges()
    nodes = ctx.nodes
    adjacency: dict[str, set[str]] = {}
    for edge in edges:
        if edge.source_id == edge.target_id:
            continue
        if edge.source_id not in nodes or edge.target_id not in nodes:
            continue
        adjacency.setdefault(edge.source_id, set()).add(edge.target_id)
        adjacency.setdefault(edge.target_id, set()).add(edge.source_id)
    if not adjacency:
        return _Outcome(
            data_gaps=["No non-self relationships connect entities in the selected scope and window."],
            evaluated=False,
            reason="No non-self relationships connect entities in the selected scope and window.",
        )
    visited: set[str] = set()
    components: list[set[str]] = []
    for start in sorted(adjacency):
        if start in visited:
            continue
        component: set[str] = set()
        stack = [start]
        visited.add(start)
        while stack:
            node = stack.pop()
            component.add(node)
            for neighbor in sorted(adjacency.get(node, ())):
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)
        components.append(component)
    min_component_size = int(spec.parameters["min_component_size"])
    eligible_components = [comp for comp in components if len(comp) >= min_component_size]
    if not eligible_components:
        reason = (
            f"No connected component had at least {min_component_size} entities, so "
            "bridge entities cannot be evaluated reliably."
        )
        return _Outcome(data_gaps=[reason], evaluated=False, reason=reason)
    findings: list[dict[str, Any]] = []
    for component in sorted(eligible_components, key=lambda comp: (len(comp), sorted(comp))):
        sub_adjacency = {node: adjacency.get(node, set()) & component for node in component}
        candidates = _articulation_points(sub_adjacency)
        for removed in sorted(candidates):
            components_after = _components_after_removal(component, adjacency, removed)
            if components_after <= 1:
                continue
            node = nodes.get(removed)
            if node is None:
                continue
            incident_edges = [
                edge for edge in edges
                if edge.source_id == removed or edge.target_id == removed
            ]
            reasoning = (
                f"Removing entity {node.id} ({node.entity_type}) from its component of "
                f"{len(component)} entities splits the component into {components_after} "
                f"components. It has {len(incident_edges)} incident relationship(s) in the "
                "evaluation window."
            )
            findings.append(_build_finding(
                ctx, spec,
                variant="articulation_entity",
                entities=[node] + [
                    nodes[neighbor] for neighbor in sorted(sub_adjacency.get(removed, set()))
                    if neighbor in nodes
                ],
                relationships=incident_edges,
                counts={
                    "component_size": len(component),
                    "components_after_removal": components_after,
                    "incident_relationships": len(incident_edges),
                    "evidence": _evidence_count(incident_edges),
                },
                reasoning=reasoning,
                extra={"anchor_entity_id": removed},
            ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                f"{len(eligible_components)} eligible component(s) were evaluated and no "
                "bridge entity (articulation point) was found."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


def _rule_temporal_bursts(ctx: _Context, spec: RuleSpec) -> _Outcome:
    dated_edges: list[tuple[GraphRelationship, datetime]] = []
    for edge in ctx.scope_edges():
        anchor = _edge_anchor(edge)
        if anchor is not None:
            dated_edges.append((edge, anchor))
    if not dated_edges:
        return _Outcome(
            data_gaps=["No dated relationships are available in the selected scope."],
            evaluated=False,
            reason="No dated relationships are available in the selected scope.",
        )
    latest = max(anchor for _, anchor in dated_edges)
    default_window_hours = int(spec.parameters["default_window_hours"])
    if ctx.window_from is not None and ctx.window_to is not None:
        start, end = ctx.window_from, ctx.window_to
    elif ctx.window_from is not None:
        start = ctx.window_from
        end = latest if latest >= start else start
    elif ctx.window_to is not None:
        end = ctx.window_to
        start = end - timedelta(hours=default_window_hours)
    else:
        end = latest
        start = end - timedelta(hours=default_window_hours)
    if start > end:
        start = end
    bucket_minutes = int(spec.parameters["bucket_minutes"])
    bucket_seconds = bucket_minutes * 60
    window_seconds = max((end - start).total_seconds(), 1.0)
    bucket_count = max(1, math.ceil(window_seconds / bucket_seconds))
    window_edges: list[tuple[GraphRelationship, datetime, int]] = []
    for edge, anchor in dated_edges:
        if anchor < start or anchor > end:
            continue
        bucket_index = int(anchor.timestamp() // bucket_seconds)
        window_edges.append((edge, anchor, bucket_index))
    if not window_edges:
        return _Outcome(
            data_gaps=["No dated relationships fall inside the evaluation window."],
            evaluated=False,
            reason="No dated relationships fall inside the evaluation window.",
        )
    nodes = ctx.nodes
    by_entity: dict[str, list[tuple[GraphRelationship, datetime, int]]] = {}
    for row in window_edges:
        edge, _, _ = row
        for endpoint in {edge.source_id, edge.target_id}:
            if endpoint in nodes:
                by_entity.setdefault(endpoint, []).append(row)
    min_edges = int(spec.parameters["min_edges"])
    ratio = float(spec.parameters["baseline_ratio"])
    findings: list[dict[str, Any]] = []
    for entity_id in sorted(by_entity):
        rows = by_entity[entity_id]
        buckets: dict[int, list[tuple[GraphRelationship, datetime]]] = {}
        for edge, anchor, bucket_index in rows:
            buckets.setdefault(bucket_index, []).append((edge, anchor))
        baseline_expected = max(len(rows) / bucket_count, 1.0)
        for bucket_index in sorted(buckets):
            bucket_items = buckets[bucket_index]
            count = len(bucket_items)
            if count < min_edges or count < ratio * baseline_expected:
                continue
            node = nodes.get(entity_id)
            if node is None:
                continue
            bucket_edges = [edge for edge, _ in bucket_items]
            bucket_start = datetime.fromtimestamp(bucket_index * bucket_seconds, timezone.utc)
            bucket_end = bucket_start + timedelta(seconds=bucket_seconds)
            actual_ratio = count / baseline_expected
            reasoning = (
                f"Entity {node.id} ({node.entity_type}) has {count} incident dated "
                f"relationship(s) in the {bucket_minutes}-minute UTC bucket "
                f"{_iso(bucket_start)} to {_iso(bucket_end)}. Across {bucket_count} "
                f"bucket(s) in the evaluation window it has {len(rows)} incidents; "
                f"baseline expected per bucket is {baseline_expected:.3f} and the burst "
                f"ratio is {actual_ratio:.2f} (threshold ≥ {ratio:g} and count ≥ {min_edges})."
            )
            findings.append(_build_finding(
                ctx, spec,
                variant="entity_activity_burst",
                entities=[node] + [
                    nodes[endpoint]
                    for endpoint in sorted({e.source_id for e in bucket_edges} | {e.target_id for e in bucket_edges})
                    if endpoint in nodes and endpoint != entity_id
                ],
                relationships=bucket_edges,
                counts={
                    "bucket_edges": count,
                    "entity_window_edges": len(rows),
                    "bucket_count": bucket_count,
                    "baseline_expected": round(baseline_expected, 3),
                    "burst_ratio": round(actual_ratio, 3),
                    "window_edges": len(window_edges),
                    "evidence": _evidence_count(bucket_edges),
                },
                reasoning=reasoning,
                extra={"anchor_entity_id": entity_id, "bucket_start": _iso(bucket_start)},
                window={"from": _iso(start), "to": _iso(end)},
            ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                f"Dated relationships were evaluated in the window {_iso(start)} to "
                f"{_iso(end)} and no entity met the temporal-burst conditions."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


# ---------------------------------------------------------------------------
# Security rules
# ---------------------------------------------------------------------------


def _observed_edges_between(
    ctx: _Context,
    relationship_type: str,
    source_types: frozenset[str],
    target_types: frozenset[str],
) -> list[tuple[GraphRelationship, GraphNode, GraphNode]]:
    nodes = ctx.nodes
    result: list[tuple[GraphRelationship, GraphNode, GraphNode]] = []
    for edge in ctx.observed_edges():
        if edge.type != relationship_type:
            continue
        source = nodes.get(edge.source_id)
        target = nodes.get(edge.target_id)
        if source is None or target is None:
            continue
        if source.scope != "observed" or target.scope != "observed":
            continue
        if source.entity_type not in source_types or target.entity_type not in target_types:
            continue
        result.append((edge, source, target))
    return result


def _rule_credential_reuse(ctx: _Context, spec: RuleSpec) -> _Outcome:
    rows = _observed_edges_between(ctx, "AUTHENTICATED_AS", IP_TYPES, ACCOUNT_TYPES)
    if not rows:
        gap = (
            "No observed evidence-backed AUTHENTICATED_AS relationships from an IP "
            "address to an Account/User are available."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    min_accounts = int(spec.parameters["min_accounts_per_source"])
    min_sources = int(spec.parameters["min_sources_per_account"])
    findings: list[dict[str, Any]] = []
    by_source: dict[str, list[tuple[GraphRelationship, GraphNode, GraphNode]]] = {}
    by_account: dict[str, list[tuple[GraphRelationship, GraphNode, GraphNode]]] = {}
    for row in rows:
        edge, source, target = row
        by_source.setdefault(source.id, []).append(row)
        by_account.setdefault(target.id, []).append(row)
    for source_id in sorted(by_source):
        group = by_source[source_id]
        accounts = sorted({target.id for _, _, target in group})
        if len(accounts) < min_accounts:
            continue
        edges = [edge for edge, _, _ in group]
        source_node = group[0][1]
        reasoning = (
            f"Source {source_node.id} ({source_node.entity_type}) has evidence-backed "
            f"AUTHENTICATED_AS relationships to {len(accounts)} distinct account(s): "
            f"{', '.join(accounts)}. This observable identity-spread pattern is consistent "
            "with credential reuse or credential stuffing; no password, hash, token, or "
            "credential material is read or compared."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="shared_source",
            entities=[source_node] + [target for _, _, target in group],
            relationships=edges,
            counts={
                "distinct_accounts": len(accounts),
                "relationships": len(edges),
                "evidence": _evidence_count(edges),
                "min_accounts_per_source": min_accounts,
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": source_id},
            scope="observed",
        ))
    for account_id in sorted(by_account):
        group = by_account[account_id]
        sources = sorted({source.id for _, source, _ in group})
        if len(sources) < min_sources:
            continue
        edges = [edge for edge, _, _ in group]
        account_node = group[0][2]
        reasoning = (
            f"Account {account_node.id} ({account_node.entity_type}) has evidence-backed "
            f"AUTHENTICATED_AS relationships from {len(sources)} distinct source IP(s): "
            f"{', '.join(sources)}. This observable account-spread pattern is consistent "
            "with credential reuse or concurrent account use; no password, hash, token, or "
            "credential material is read or compared."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="account_source_spread",
            entities=[account_node] + [source for _, source, _ in group],
            relationships=edges,
            counts={
                "distinct_sources": len(sources),
                "relationships": len(edges),
                "evidence": _evidence_count(edges),
                "min_sources_per_account": min_sources,
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": account_id},
            scope="observed",
        ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                "Evidence-backed AUTHENTICATED_AS relationships were evaluated and no "
                "source/account pair met the credential-reuse thresholds."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


def _rule_lateral_movement(ctx: _Context, spec: RuleSpec) -> _Outcome:
    rows = _observed_edges_between(ctx, "AUTHENTICATED_ON", ACCOUNT_TYPES, HOST_TYPES)
    if not rows:
        gap = (
            "No observed evidence-backed AUTHENTICATED_ON relationships from an "
            "Account/User to a Host are available."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    dated: list[tuple[GraphRelationship, GraphNode, GraphNode, datetime]] = []
    undated_count = 0
    for edge, source, target in rows:
        anchor = _edge_anchor(edge)
        if anchor is None:
            undated_count += 1
            continue
        dated.append((edge, source, target, anchor))
    if not dated:
        gap = (
            "Observed AUTHENTICATED_ON relationships exist but have no timestamps, so "
            "ordered multi-host authentication cannot be evaluated."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    min_hosts = int(spec.parameters["min_distinct_hosts"])
    by_account: dict[str, list[tuple[GraphRelationship, GraphNode, GraphNode, datetime]]] = {}
    for row in dated:
        edge, source, _, _ = row
        by_account.setdefault(source.id, []).append(row)
    findings: list[dict[str, Any]] = []
    for account_id in sorted(by_account):
        group = sorted(by_account[account_id], key=lambda row: (row[3], row[0].id))
        hosts = {target.id for _, _, target, _ in group}
        if len(hosts) < min_hosts:
            continue
        ordered_hosts: list[str] = []
        host_first: dict[str, datetime] = {}
        for edge, _, target, anchor in group:
            if target.id not in host_first:
                host_first[target.id] = anchor
                ordered_hosts.append(target.id)
        account_node = group[0][1]
        edges = [edge for edge, _, _, _ in group]
        chain_text = " -> ".join(
            f"{host_id} ({_iso(host_first[host_id])})" for host_id in ordered_hosts
        )
        reasoning = (
            f"Account {account_node.id} has evidence-backed successful AUTHENTICATED_ON "
            f"relationships on {len(hosts)} distinct host(s), ordered by timestamp: "
            f"{chain_text}. This indicates observable authentication movement across "
            "hosts; it does not by itself prove unauthorized lateral movement. "
            f"{undated_count} undated AUTHENTICATED_ON relationship(s) were excluded."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="ordered_multi_host_authentication",
            entities=[account_node] + [target for _, _, target, _ in group],
            relationships=edges,
            counts={
                "distinct_hosts": len(hosts),
                "relationships": len(edges),
                "evidence": _evidence_count(edges),
                "undated_relationships_excluded": undated_count,
                "min_distinct_hosts": min_hosts,
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": account_id, "ordered_hosts": ordered_hosts},
            scope="observed",
        ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                "Dated evidence-backed AUTHENTICATED_ON relationships were evaluated "
                f"(excluding {undated_count} undated relationship(s)) and no account "
                f"authenticated on at least {min_hosts} distinct hosts."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


def _rule_privilege_escalation(ctx: _Context, spec: RuleSpec) -> _Outcome:
    rows = _observed_edges_between(ctx, "ASSIGNED_ROLE", ACCOUNT_TYPES, ROLE_TYPES)
    if not rows:
        gap = (
            "No observed evidence-backed ASSIGNED_ROLE relationships from an "
            "Account/User to a Role are available."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    nodes = ctx.nodes
    privileged_roles: dict[str, tuple[str, list[GraphRelationship]]] = {}
    for node_id, node in nodes.items():
        if node.scope != "observed" or node.entity_type not in ROLE_TYPES:
            continue
        value = node.properties.get("privileged")
        if value is True or (isinstance(value, str) and value.strip().casefold() == "true"):
            privileged_roles[node_id] = ("role node property privileged=true", [])
    grant_rows = _observed_edges_between(ctx, "GRANTS", ROLE_TYPES, PRIVILEGE_TYPES)
    for edge, source, _target in grant_rows:
        _reason, supporting = privileged_roles.get(source.id, ("", []))
        merged_grants = {item.id: item for item in [*supporting, edge]}
        privileged_roles[source.id] = (
            "observed evidence-backed GRANTS relationship to a Privilege entity",
            sorted(merged_grants.values(), key=lambda item: (item.type, item.source_id, item.target_id, item.id)),
        )
    if not privileged_roles:
        gap = (
            "ASSIGNED_ROLE relationships exist, but no observed Role is marked "
            "privileged=true and no observed evidence-backed GRANTS relationship "
            "identifies a Privilege; privilege escalation cannot be evaluated."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    matches: list[tuple[GraphRelationship, GraphNode, GraphNode, str, list[GraphRelationship]]] = []
    for edge, source, target in rows:
        info = privileged_roles.get(target.id)
        if info is None:
            continue
        matches.append((edge, source, target, info[0], info[1]))
    if not matches:
        return _Outcome(
            evaluated=True,
            reason=(
                "Observed ASSIGNED_ROLE relationships were evaluated and none assigned "
                "a privileged Role in the evaluation window."
            ),
        )
    grouped: dict[tuple[str, str], list[tuple[GraphRelationship, GraphNode, GraphNode, str, list[GraphRelationship]]]] = {}
    for row in matches:
        grouped.setdefault((row[1].id, row[2].id), []).append(row)
    findings: list[dict[str, Any]] = []
    for (account_id, role_id) in sorted(grouped):
        group = grouped[(account_id, role_id)]
        account_node = group[0][1]
        role_node = group[0][2]
        role_reason = group[0][3]
        supporting_grants: list[GraphRelationship] = []
        seen_grant_ids: set[str] = set()
        for row in group:
            for grant in row[4]:
                if grant.id not in seen_grant_ids:
                    supporting_grants.append(grant)
                    seen_grant_ids.add(grant.id)
        assignment_edges = [row[0] for row in group]
        all_edges = assignment_edges + supporting_grants
        reasoning = (
            f"Account {account_node.id} has {len(assignment_edges)} observed "
            f"evidence-backed ASSIGNED_ROLE relationship(s) to privileged role "
            f"{role_node.id}; privilege basis: {role_reason}. "
            f"{len(supporting_grants)} supporting GRANTS relationship(s) are included."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="privileged_role_assignment",
            entities=[account_node, role_node] + [
                nodes[grant.target_id] for grant in supporting_grants
                if grant.target_id in nodes
            ],
            relationships=all_edges,
            counts={
                "assignments": len(assignment_edges),
                "supporting_grants": len(supporting_grants),
                "evidence": _evidence_count(all_edges),
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": account_id, "role_id": role_id},
            scope="observed",
        ))
    return _Outcome(findings=findings, evaluated=True)


def _rule_cross_domain_dns(ctx: _Context, spec: RuleSpec) -> _Outcome:
    nodes = ctx.nodes
    target_types = frozenset({"IP", "Host", "Service"})
    rows = _observed_edges_between(ctx, "RESOLVED_TO", DOMAIN_TYPES, target_types)
    if not rows:
        gap = (
            "No observed evidence-backed RESOLVED_TO relationships from a Domain to "
            "an IP/Host/Service are available."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    min_domains = int(spec.parameters["min_domains_per_target"])
    by_target: dict[str, list[tuple[GraphRelationship, GraphNode, GraphNode]]] = {}
    for row in rows:
        edge, _source, target = row
        by_target.setdefault(target.id, []).append(row)
    findings: list[dict[str, Any]] = []
    for target_id in sorted(by_target):
        group = by_target[target_id]
        domains = sorted({source.id for _, source, _ in group})
        if len(domains) < min_domains:
            continue
        edges = [edge for edge, _, _ in group]
        target_node = nodes.get(target_id) or group[0][2]
        reasoning = (
            f"Target {target_id} ({target_node.entity_type}) is resolved to by "
            f"{len(domains)} distinct Domain entities via evidence-backed RESOLVED_TO "
            f"relationships: {', '.join(domains)}. Shared resolution infrastructure can "
            "indicate a cross-domain link; this finding requires analyst validation."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="shared_infrastructure",
            entities=[target_node] + [source for _, source, _ in group],
            relationships=edges,
            counts={
                "distinct_domains": len(domains),
                "relationships": len(edges),
                "evidence": _evidence_count(edges),
                "min_domains_per_target": min_domains,
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": target_id},
            scope="observed",
        ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                "Evidence-backed RESOLVED_TO relationships were evaluated and no target "
                f"was resolved to by at least {min_domains} distinct domains."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


def _rule_cross_boundary_entity(ctx: _Context, spec: RuleSpec) -> _Outcome:
    nodes = ctx.nodes
    edges = [edge for edge in ctx.observed_edges() if edge.case_id]
    if not edges:
        gap = (
            "No observed evidence-backed relationships with case_id provenance are "
            "available for cross-boundary evaluation."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    min_boundaries = int(spec.parameters["min_case_boundaries"])
    by_entity: dict[str, list[GraphRelationship]] = {}
    for edge in edges:
        for endpoint in {edge.source_id, edge.target_id}:
            node = nodes.get(endpoint)
            if node is None or node.scope != "observed":
                continue
            if node.entity_type not in CROSS_BOUNDARY_TYPES:
                continue
            by_entity.setdefault(endpoint, []).append(edge)
    if not by_entity:
        gap = (
            "No observed relationships with case_id provenance involve an "
            "Account/User/IP/Process entity."
        )
        return _Outcome(data_gaps=[gap], evaluated=False, reason=gap)
    findings: list[dict[str, Any]] = []
    for entity_id in sorted(by_entity):
        group = sorted(
            {edge.id: edge for edge in by_entity[entity_id]}.values(),
            key=lambda edge: (edge.type, edge.source_id, edge.target_id, edge.id),
        )
        cases = sorted({edge.case_id for edge in group if edge.case_id})
        if len(cases) < min_boundaries:
            continue
        node = nodes.get(entity_id)
        if node is None:
            continue
        reasoning = (
            f"Entity {entity_id} ({node.entity_type}) is linked by evidence-backed "
            f"observed relationships across {len(cases)} distinct case/evidence-set "
            f"boundaries: {', '.join(cases)}. This cross-boundary link is structural "
            "and requires analyst interpretation."
        )
        findings.append(_build_finding(
            ctx, spec,
            variant="case_scope_spread",
            entities=[node] + [
                nodes[endpoint]
                for endpoint in sorted({e.source_id for e in group} | {e.target_id for e in group})
                if endpoint in nodes and endpoint != entity_id
            ],
            relationships=group,
            counts={
                "distinct_case_boundaries": len(cases),
                "relationships": len(group),
                "evidence": _evidence_count(group),
                "min_case_boundaries": min_boundaries,
            },
            reasoning=reasoning,
            extra={"anchor_entity_id": entity_id},
            scope="observed",
        ))
    if not findings:
        return _Outcome(
            evaluated=True,
            reason=(
                "Evidence-backed observed entities were evaluated and none appeared "
                f"across at least {min_boundaries} distinct case/evidence-set boundaries."
            ),
        )
    return _Outcome(findings=findings, evaluated=True)


_EVALUATORS: dict[str, Callable[[_Context, RuleSpec], _Outcome]] = {
    "struct.rare_edges": _rule_rare_edges,
    "struct.degree_outliers": _rule_degree_outliers,
    "struct.bridge_entities": _rule_bridge_entities,
    "struct.temporal_bursts": _rule_temporal_bursts,
    "sec.credential_reuse": _rule_credential_reuse,
    "sec.lateral_movement": _rule_lateral_movement,
    "sec.privilege_escalation": _rule_privilege_escalation,
    "sec.cross_domain_dns": _rule_cross_domain_dns,
    "sec.cross_boundary_entity": _rule_cross_boundary_entity,
}


class GraphIntelligenceService:
    """Evaluates versioned deterministic rules over a bounded graph snapshot."""

    def __init__(
        self,
        repository: Any,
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

    def rule_catalog(self) -> dict[str, Any]:
        return {
            "default_scope": "observed",
            "parameter_policy": "fixed versioned rule parameters; no arbitrary Cypher or LLM-generated detections",
            "items": [rule.to_dict() for rule in RULES],
            "total": len(RULES),
        }

    def _validate_scope(self, scope: Any) -> str:
        if scope is None:
            return "observed"
        if not isinstance(scope, str):
            raise GraphIntelligenceValidationError("scope must be a string.")
        value = scope.strip().lower() or "observed"
        if value not in SECURITY_SCOPES:
            raise GraphIntelligenceValidationError("scope must be observed, reference, or all.")
        return value

    def _evaluate(
        self,
        *,
        scope: str = "observed",
        time_from: str | None = None,
        time_to: str | None = None,
        rule_id: str | None = None,
        category: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        selected_scope = self._validate_scope(scope)
        start = _parse_time(time_from, "from")
        end = _parse_time(time_to, "to")
        if start is not None and end is not None and start > end:
            raise GraphIntelligenceValidationError("from must not be after to.")
        if rule_id is not None:
            if not isinstance(rule_id, str) or rule_id.strip() not in _RULE_BY_ID:
                raise GraphIntelligenceValidationError(f"Unknown rule_id: {rule_id!r}")
            rule_id = rule_id.strip()
        if category is not None:
            if not isinstance(category, str) or category.strip().lower() not in RULE_CATEGORIES:
                raise GraphIntelligenceValidationError("category must be structural or security.")
            category = category.strip().lower()
        selected_rules = [
            rule for rule in RULES
            if (rule_id is None or rule.id == rule_id)
            and (category is None or rule.category == category)
        ]
        try:
            snapshot = self.repository.snapshot(
                max_nodes=self.snapshot_nodes,
                max_edges=self.snapshot_relationships,
                scope=selected_scope,
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            raise GraphIntelligenceUnavailableError(
                "The knowledge graph is unavailable for Graph Intelligence evaluation. "
                "Check the Neo4j connection and try again."
            ) from exc
        if not isinstance(snapshot, GraphSnapshot):
            raise GraphIntelligenceUnavailableError(
                "The knowledge graph returned an invalid snapshot."
            )
        ctx = _Context(
            snapshot=snapshot,
            requested_scope=selected_scope,
            window_from=start,
            window_to=end,
        )
        rule_results: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        warnings: list[str] = []
        if snapshot.truncated:
            warnings.append(
                "The graph snapshot reached the read limit and was truncated; findings "
                "reflect only the bounded snapshot and may be incomplete."
            )
        for spec in selected_rules:
            outcome = _EVALUATORS[spec.id](ctx, spec)
            for finding in outcome.findings:
                if snapshot.truncated:
                    finding["data_gaps"] = sorted({
                        *finding.get("data_gaps", []),
                        "Graph snapshot was truncated at the read limit; finding evidence may be incomplete.",
                    })
            if outcome.findings:
                status = "matched"
                reason = f"{len(outcome.findings)} finding(s) matched."
            elif not outcome.evaluated:
                status = "insufficient_data"
                reason = outcome.reason or "; ".join(outcome.data_gaps) or "Required data is unavailable."
            else:
                status = "no_match"
                reason = outcome.reason or "Required data was evaluated and no rule conditions matched."
            rule_results.append({
                **spec.to_dict(),
                "status": status,
                "finding_count": len(outcome.findings),
                "reason": reason,
                "data_gaps": list(outcome.data_gaps),
            })
            findings.extend(outcome.findings)
        rule_order = {rule.id: index for index, rule in enumerate(RULES)}
        findings.sort(key=lambda item: (
            rule_order.get(item["rule_id"], 999),
            item["variant"],
            item["id"],
        ))
        metadata = {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "scope": selected_scope,
            "window": {"from": _iso(start), "to": _iso(end)},
            "snapshot": {
                "nodes": len(snapshot.nodes),
                "relationships": len(snapshot.relationships),
                "truncated": snapshot.truncated,
                "scope": snapshot.scope,
            },
            "limits": {
                "max_nodes": self.snapshot_nodes,
                "max_relationships": self.snapshot_relationships,
            },
            "warnings": warnings,
        }
        return metadata, rule_results, findings

    def evaluate(
        self,
        *,
        scope: str = "observed",
        time_from: str | None = None,
        time_to: str | None = None,
        rule_id: str | None = None,
        category: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        if type(limit) is not int or limit < 1 or limit > MAX_FINDING_LIMIT:
            raise GraphIntelligenceValidationError(f"limit must be between 1 and {MAX_FINDING_LIMIT}.")
        if type(offset) is not int or offset < 0:
            raise GraphIntelligenceValidationError("offset must be a non-negative integer.")
        metadata, rules, findings = self._evaluate(
            scope=scope,
            time_from=time_from,
            time_to=time_to,
            rule_id=rule_id,
            category=category,
        )
        return {
            **metadata,
            "rules": rules,
            "items": findings[offset:offset + limit],
            "total": len(findings),
            "limit": limit,
            "offset": offset,
        }

    def get_finding(
        self,
        finding_id: str,
        *,
        scope: str = "observed",
        time_from: str | None = None,
        time_to: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(finding_id, str) or not finding_id or len(finding_id) > 128:
            raise GraphIntelligenceValidationError("finding_id must be a non-empty string.")
        metadata, rules, findings = self._evaluate(
            scope=scope,
            time_from=time_from,
            time_to=time_to,
        )
        for finding in findings:
            if finding["id"] == finding_id:
                rule = next((item for item in rules if item["id"] == finding["rule_id"]), None)
                return {"finding": finding, "rule": rule, "generated_at": metadata["generated_at"]}
        raise GraphIntelligenceNotFoundError(
            "Finding not found for the current scope/window evaluation; findings are computed deterministically and are not stored."
        )


__all__ = [
    "GraphIntelligenceError",
    "GraphIntelligenceNotFoundError",
    "GraphIntelligenceService",
    "GraphIntelligenceUnavailableError",
    "GraphIntelligenceValidationError",
    "RULES",
    "RuleSpec",
]
