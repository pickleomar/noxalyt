"""Approved knowledge graph and allow-listed observed-entity ingestion.

The graph store is a separate logical store from operational evidence, case
state, the vector index, and audit records. Reference knowledge comes only from
an approved ``KnowledgeCorpus``; observed entities are tightly allow-listed
normalized records carrying evidence IDs. Model-generated hypotheses are never
accepted by this module.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any, Iterable, Sequence

from noxalyt.contracts import GraphFact
from noxalyt.knowledge.models import KnowledgeCorpus, KnowledgeValidationError
from noxalyt.knowledge.redaction import redact_text

MAX_GRAPH_LIMIT = 20
DEFAULT_GRAPH_LIMIT = 5
DEFAULT_SNAPSHOT_NODES = 5000
DEFAULT_SNAPSHOT_RELATIONSHIPS = 10000

REFERENCE_LABELS = {
    "runbook": "Runbook",
    "mitre_attack": "Technique",
    "cwe": "Weakness",
    "cve": "Vulnerability",
    "threat_intel": "ThreatIntel",
    "owasp": "Guidance",
}

OBSERVED_LABELS = {
    "account": "Account",
    "user": "User",
    "host": "Host",
    "process": "Process",
    "ip": "IP",
    "ip_address": "IP",
    "domain": "Domain",
    "file": "File",
    "service": "Service",
    "alert": "Alert",
    "evidence": "Evidence",
    "role": "Role",
    "privilege": "Privilege",
}

OBSERVED_RELATIONSHIPS = {
    "connected_to": "CONNECTED_TO",
    "authenticated_as": "AUTHENTICATED_AS",
    "authenticated_on": "AUTHENTICATED_ON",
    "failed_authentication": "FAILED_AUTHENTICATION",
    "accessed": "ACCESSED",
    "used": "USED",
    "executed": "EXECUTED",
    "spawned": "SPAWNED",
    "resolved_to": "RESOLVED_TO",
    "hosted_on": "HOSTED_ON",
    "has_role": "HAS_ROLE",
    "assigned_role": "ASSIGNED_ROLE",
    "grants": "GRANTS",
    "communicated_with": "COMMUNICATED_WITH",
    "triggered": "TRIGGERED",
    "observed_on": "OBSERVED_ON",
    "related_to": "RELATED_TO",
    "has_evidence": "HAS_EVIDENCE",
}

_ENTITY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_EVIDENCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PROPERTY_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")
_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<seconds>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<offset>Z|[+-]\d{2}:\d{2})$"
)
MAX_PROPERTIES = 16
MAX_PROPERTY_STRING = 512
MAX_PROPERTY_ITEMS = 16
MAX_OBSERVED_SOURCE_REFS = 2048
_CODE_PATTERNS = (
    ("Technique", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
    ("Weakness", re.compile(r"\bCWE-\d+\b", re.IGNORECASE)),
    ("Vulnerability", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)),
)
_TERM_PATTERN = re.compile(r"[a-z0-9][a-z0-9._:-]*")
_STOP_TERMS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has",
    "have", "in", "into", "is", "it", "not", "of", "on", "or", "that", "the",
    "this", "to", "was", "were", "with", "about", "after", "before", "case",
    "observed", "event", "events", "alert", "alerts",
})


class KnowledgeGraphError(RuntimeError):
    """Raised when graph configuration, validation, or querying fails."""


def _safe_text(value: str, name: str, *, max_length: int = 200) -> str:
    if not isinstance(value, str) or not value.strip():
        raise KnowledgeGraphError(f"{name} must be a non-empty string")
    text = value.strip()
    if len(text) > max_length:
        raise KnowledgeGraphError(f"{name} exceeds {max_length} characters")
    if redact_text(text).text != text:
        raise KnowledgeGraphError(f"{name} contains secret-like content")
    return text


def _safe_text_tuple(
    values: Iterable[str],
    name: str,
    *,
    allow_empty: bool = True,
    max_items: int = 64,
) -> tuple[str, ...]:
    if isinstance(values, str):
        raise KnowledgeGraphError(f"{name} must be a sequence of strings")
    items = tuple(values)
    if not items and not allow_empty:
        raise KnowledgeGraphError(f"{name} must not be empty")
    if len(items) > max_items:
        raise KnowledgeGraphError(f"{name} exceeds {max_items} items")
    return tuple(_safe_text(item, name, max_length=500) for item in items)


def _safe_evidence_ids(values: Iterable[str], name: str = "evidence_ids") -> tuple[str, ...]:
    if isinstance(values, str):
        raise KnowledgeGraphError(f"{name} must be a sequence of strings")
    items = tuple(values)
    if not items:
        raise KnowledgeGraphError(f"{name} must include at least one evidence ID")
    for item in items:
        if not isinstance(item, str) or not _EVIDENCE_ID_PATTERN.fullmatch(item):
            raise KnowledgeGraphError(f"invalid {name} entry")
    return items


def _validate_case_id(case_id: str) -> str:
    if not isinstance(case_id, str) or not _ENTITY_KEY_PATTERN.fullmatch(case_id):
        raise KnowledgeGraphError("case_id must be a stable identifier")
    return _safe_text(case_id, "case_id")


def _validate_entity_key(value: str, name: str) -> str:
    if not isinstance(value, str) or not _ENTITY_KEY_PATTERN.fullmatch(value):
        raise KnowledgeGraphError(f"{name} must be a stable identifier")
    return _safe_text(value, name)


def _safe_timestamp(value: str | None, name: str) -> tuple[str | None, datetime | None]:
    if value is None:
        return None, None
    if not isinstance(value, str):
        raise KnowledgeGraphError(f"{name} must be an ISO timestamp or null")
    match = _TIMESTAMP_PATTERN.fullmatch(value.strip())
    if match is None:
        raise KnowledgeGraphError(f"{name} must be an ISO timestamp with a UTC offset")
    offset = "+00:00" if match["offset"] == "Z" else match["offset"]
    try:
        second = datetime.fromisoformat(match["seconds"] + offset)
    except ValueError as exc:
        raise KnowledgeGraphError(f"{name} is not a valid timestamp") from exc
    second = second.astimezone(timezone.utc)
    fraction = (match["fraction"] or "")[:6].ljust(6, "0")
    micro = datetime.fromisoformat(second.strftime("%Y-%m-%dT%H:%M:%S") + "." + fraction + "+00:00")
    normalized = second.strftime("%Y-%m-%dT%H:%M:%S")
    if match["fraction"]:
        normalized += "." + match["fraction"]
    normalized += "Z"
    return normalized, micro


def _safe_property_value(value: Any, name: str) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, str):
        if len(value) > MAX_PROPERTY_STRING:
            raise KnowledgeGraphError(f"{name} exceeds {MAX_PROPERTY_STRING} characters")
        if redact_text(value).text != value:
            raise KnowledgeGraphError(f"{name} contains secret-like content")
        return value
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_PROPERTY_ITEMS:
            raise KnowledgeGraphError(f"{name} exceeds {MAX_PROPERTY_ITEMS} items")
        items = []
        for item in value:
            if isinstance(item, (list, tuple, dict)):
                raise KnowledgeGraphError(f"{name} only accepts flat property lists")
            checked = _safe_property_value(item, name)
            if isinstance(checked, str) and len(checked) > 256:
                raise KnowledgeGraphError(f"{name} list item is too long")
            items.append(checked)
        return items
    raise KnowledgeGraphError(f"{name} contains an unsupported property value")


def _safe_properties(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise KnowledgeGraphError("properties must be an object or null")
    if len(value) > MAX_PROPERTIES:
        raise KnowledgeGraphError(f"properties exceeds {MAX_PROPERTIES} keys")
    result: dict[str, Any] = {}
    for key in sorted(value):
        if not isinstance(key, str) or not _PROPERTY_KEY_PATTERN.fullmatch(key):
            raise KnowledgeGraphError(f"invalid property key: {key!r}")
        if redact_text(key).text != key:
            raise KnowledgeGraphError("property keys must not contain secret-like content")
        result[key] = _safe_property_value(value[key], f"property {key}")
    return result


def _properties_json(properties: dict[str, Any] | None) -> str:
    return json.dumps(properties or {}, ensure_ascii=True, sort_keys=True)


def _load_properties_json(value: Any) -> dict[str, Any]:
    if not isinstance(value, str) or not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _stable_relationship_id(
    scope: str,
    case_id: str | None,
    source: str,
    relationship_type: str,
    target: str,
) -> str:
    payload = "|".join((scope, case_id or "", source, relationship_type, target))
    return "rel_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _earlier(first: str | None, second: str | None) -> str | None:
    if first is None:
        return second
    if second is None:
        return first
    return min(first, second)


def _later(first: str | None, second: str | None) -> str | None:
    if first is None:
        return second
    if second is None:
        return first
    return max(first, second)


def _node_public_id(scope: str, key: str) -> str:
    return f"{scope}:{key}"


@dataclass(frozen=True)
class ObservedEntity:
    """An allow-listed normalized entity with evidence provenance."""

    kind: str
    key: str
    name: str | None = None
    evidence_ids: tuple[str, ...] = ()
    first_seen: str | None = None
    last_seen: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)
    source_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservedRelationship:
    """An allow-listed normalized relationship with evidence provenance."""

    source_key: str
    relationship_type: str
    target_key: str
    evidence_ids: tuple[str, ...] = ()
    source_refs: tuple[str, ...] = ()
    observed_at: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphNode:
    """Stable, explorer-facing graph entity projection."""

    id: str
    scope: str
    entity_type: str
    name: str
    key: str
    case_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    source_refs: tuple[str, ...] = ()
    first_seen: str | None = None
    last_seen: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphRelationship:
    """Stable, explorer-facing relationship projection."""

    id: str
    scope: str
    type: str
    source_id: str
    target_id: str
    case_id: str | None = None
    evidence_ids: tuple[str, ...] = ()
    source_refs: tuple[str, ...] = ()
    observed_at: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphSnapshot:
    """Bounded, read-only graph projection used by explorer and intelligence."""

    nodes: tuple[GraphNode, ...]
    relationships: tuple[GraphRelationship, ...]
    truncated: bool = False
    scope: str = "all"

    def node_map(self) -> dict[str, GraphNode]:
        return {node.id: node for node in self.nodes}

    def relationship_map(self) -> dict[str, GraphRelationship]:
        return {relationship.id: relationship for relationship in self.relationships}


def _extract_codes(text: str) -> list[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for label, pattern in _CODE_PATTERNS:
        for match in pattern.findall(text):
            found.add((label, match.upper()))
    return sorted(found)


def _term_list(query: str) -> list[str]:
    terms: list[str] = []
    for token in _TERM_PATTERN.findall(query.lower()):
        token = token.strip("._:-")
        if len(token) >= 2 and token not in _STOP_TERMS and token not in terms:
            terms.append(token)
        if len(terms) >= 16:
            break
    return terms


def _query_score(
    terms: Sequence[str],
    *,
    title: str = "",
    identifier: str = "",
    text: str = "",
    objects: str = "",
) -> tuple[int, int]:
    """Return (matched-term count, relevance score) with deterministic weights."""
    title_l = title.lower()
    identifier_l = identifier.lower()
    text_l = text.lower()
    objects_l = objects.lower()
    matched = 0
    score = 0
    for term in terms:
        title_hit = term in title_l
        identifier_hit = term in identifier_l
        text_hit = term in text_l
        object_hit = term in objects_l
        if title_hit or identifier_hit or text_hit or object_hit:
            matched += 1
        score += (
            (6 if title_hit else 0)
            + (4 if identifier_hit else 0)
            + (1 if text_hit else 0)
            + (2 if object_hit else 0)
        )
    return matched, score


def _validate_corpus_safety(corpus: KnowledgeCorpus) -> None:
    if not isinstance(corpus, KnowledgeCorpus):
        raise KnowledgeGraphError("corpus must be a KnowledgeCorpus")
    for document in corpus.documents:
        if redact_text(document.title).text != document.title:
            raise KnowledgeValidationError(f"refusing secret-like title in {document.document_id}")
        if redact_text(document.content).text != document.content:
            raise KnowledgeValidationError(f"refusing secret-like content in {document.document_id}")


def _prepare_reference(corpus: KnowledgeCorpus) -> tuple[list[dict], list[dict], list[dict]]:
    """Prepare deterministic document, chunk, and edge payloads."""
    _validate_corpus_safety(corpus)
    code_titles: dict[tuple[str, str], str] = {}
    primary: dict[str, tuple[str, str]] = {}
    for document in corpus.documents:
        label = REFERENCE_LABELS.get(document.source_type)
        if label is None:
            raise KnowledgeGraphError(f"unsupported source_type: {document.source_type}")
        title_codes = _extract_codes(document.title)
        content_codes = _extract_codes(document.content)
        codes = title_codes + [item for item in content_codes if item not in title_codes]
        if document.source_type == "mitre_attack":
            matching = [code for code_label, code in codes if code_label == "Technique"]
            entity_id = matching[0] if matching else document.document_id
        elif document.source_type == "cwe":
            matching = [code for code_label, code in codes if code_label == "Weakness"]
            entity_id = matching[0] if matching else document.document_id
        elif document.source_type == "cve":
            matching = [code for code_label, code in codes if code_label == "Vulnerability"]
            entity_id = matching[0] if matching else document.document_id
        else:
            entity_id = document.document_id
        primary[document.document_id] = (label, entity_id)
        if entity_id != document.document_id:
            code_titles[(label, entity_id)] = document.title

    documents: list[dict] = []
    chunks: list[dict] = []
    edges: list[dict] = []
    for document in sorted(corpus.documents, key=lambda item: item.document_id):
        label, entity_id = primary[document.document_id]
        search_text = f"{document.title}\n{document.content}"
        documents.append({
            "document_id": document.document_id,
            "title": document.title,
            "source_type": document.source_type,
            "source_id": document.source_id,
            "source_version": document.source_version,
            "retrieved_at": document.retrieved_at,
            "allowed_scopes": list(document.allowed_scopes),
            "source_refs": list(document.source_refs),
            "evidence_ids": list(document.evidence_ids),
            "content_sha256": document.content_sha256,
            "license": document.license,
            "attribution": document.attribution,
            "search_text": search_text,
            "entity_label": label,
            "entity_id": entity_id,
            "entity_name": code_titles.get((label, entity_id), document.title),
        })
        edge_provenance = {
            "document_id": document.document_id,
            "source_id": document.source_id,
            "source_version": document.source_version,
            "source_refs": list(document.source_refs),
            "evidence_ids": list(document.evidence_ids),
        }
        describes = {
            "subject": document.document_id,
            "predicate": "DESCRIBES",
            "object": entity_id,
            "object_label": label,
            "object_name": code_titles.get((label, entity_id), document.title),
            **edge_provenance,
        }
        describes["relationship_id"] = _stable_relationship_id(
            "reference", None, describes["subject"], describes["predicate"], describes["object"]
        )
        edges.append(describes)
        all_codes = _extract_codes(search_text)
        for code_label, code in all_codes:
            if code_label == label and code == entity_id:
                continue
            reference_edge = {
                "subject": document.document_id,
                "predicate": "REFERENCES",
                "object": code,
                "object_label": code_label,
                "object_name": code_titles.get((code_label, code), code),
                **edge_provenance,
            }
            reference_edge["relationship_id"] = _stable_relationship_id(
                "reference",
                None,
                reference_edge["subject"],
                reference_edge["predicate"],
                reference_edge["object"],
            )
            edges.append(reference_edge)

    for document in sorted(corpus.chunks, key=lambda item: item.chunk_id):
        chunks.append({
            "chunk_id": document.chunk_id,
            "document_id": document.document_id,
            "chunk_index": document.chunk_index,
            "title": document.title,
            "text": document.text,
            "content_sha256": document.content_sha256,
            "source_type": document.source_type,
            "source_id": document.source_id,
            "source_version": document.source_version,
            "retrieved_at": document.retrieved_at,
            "allowed_scopes": list(document.allowed_scopes),
            "source_refs": list(document.source_refs),
            "evidence_ids": list(document.evidence_ids),
            "chunking_version": document.chunking_version,
            "license": document.license,
            "attribution": document.attribution,
        })
    edges.sort(key=lambda item: (item["subject"], item["predicate"], item["object"]))
    return documents, chunks, edges


def _normalize_observed(
    case_id: str,
    entities: Sequence[ObservedEntity],
    relationships: Sequence[ObservedRelationship],
) -> tuple[list[dict], list[dict]]:
    case_id = _validate_case_id(case_id)
    entity_list = list(entities)
    relationship_list = list(relationships)
    if not entity_list:
        raise KnowledgeGraphError("at least one observed entity is required")
    normalized_entities: list[dict] = []
    keys: set[str] = set()
    for entity in entity_list:
        if not isinstance(entity, ObservedEntity):
            raise KnowledgeGraphError("observed entities must be ObservedEntity instances")
        kind = entity.kind.strip().lower() if isinstance(entity.kind, str) else ""
        if kind not in OBSERVED_LABELS:
            raise KnowledgeGraphError(f"unsupported observed entity kind: {entity.kind}")
        key = _validate_entity_key(entity.key, "entity key")
        if key in keys:
            raise KnowledgeGraphError(f"duplicate observed entity key: {key}")
        keys.add(key)
        name = None
        if entity.name is not None:
            name = _safe_text(entity.name, "entity name")
        evidence_ids = _safe_evidence_ids(entity.evidence_ids)
        first_seen, first_dt = _safe_timestamp(entity.first_seen, "entity first_seen")
        last_seen, last_dt = _safe_timestamp(entity.last_seen, "entity last_seen")
        if first_seen is not None and last_seen is None:
            last_seen, last_dt = first_seen, first_dt
        if first_seen is None and last_seen is not None:
            first_seen, first_dt = last_seen, last_dt
        if first_dt is not None and last_dt is not None and first_dt > last_dt:
            raise KnowledgeGraphError("entity first_seen must not be after last_seen")
        properties = _safe_properties(entity.properties)
        source_refs = _safe_text_tuple(
            entity.source_refs, "source_refs", max_items=MAX_OBSERVED_SOURCE_REFS
        )
        normalized_entities.append({
            "entity_key": key,
            "entity_type": kind,
            "label": OBSERVED_LABELS[kind],
            "name": name,
            "case_id": case_id,
            "case_ids": [case_id],
            "evidence_ids": list(evidence_ids),
            "source_refs": list(source_refs),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "properties_json": _properties_json(properties),
        })
    normalized_relationships: list[dict] = []
    for relationship in relationship_list:
        if not isinstance(relationship, ObservedRelationship):
            raise KnowledgeGraphError(
                "observed relationships must be ObservedRelationship instances"
            )
        raw_type = relationship.relationship_type
        rel_key = raw_type.strip().lower().replace(" ", "_") if isinstance(raw_type, str) else ""
        if rel_key not in OBSERVED_RELATIONSHIPS:
            raise KnowledgeGraphError(
                f"unsupported observed relationship type: {relationship.relationship_type}"
            )
        source_key = _validate_entity_key(relationship.source_key, "source_key")
        target_key = _validate_entity_key(relationship.target_key, "target_key")
        if source_key not in keys or target_key not in keys:
            raise KnowledgeGraphError("observed relationship endpoints must be in the entity batch")
        evidence_ids = _safe_evidence_ids(relationship.evidence_ids)
        source_refs = _safe_text_tuple(
            relationship.source_refs, "source_refs", max_items=MAX_OBSERVED_SOURCE_REFS
        )
        observed_at, observed_dt = _safe_timestamp(relationship.observed_at, "relationship observed_at")
        first_seen, first_dt = _safe_timestamp(relationship.first_seen, "relationship first_seen")
        last_seen, last_dt = _safe_timestamp(relationship.last_seen, "relationship last_seen")
        if observed_at is not None:
            first_seen = first_seen or observed_at
            last_seen = last_seen or observed_at
            first_dt = first_dt or observed_dt
            last_dt = last_dt or observed_dt
        if first_seen is not None and last_seen is None:
            last_seen, last_dt = first_seen, first_dt
        if first_seen is None and last_seen is not None:
            first_seen, first_dt = last_seen, last_dt
        if observed_at is None:
            observed_at = first_seen
        if first_dt is not None and last_dt is not None and first_dt > last_dt:
            raise KnowledgeGraphError("relationship first_seen must not be after last_seen")
        rel_type = OBSERVED_RELATIONSHIPS[rel_key]
        properties = _safe_properties(relationship.properties)
        normalized_relationships.append({
            "relationship_id": _stable_relationship_id(
                "observed", case_id, source_key, rel_type, target_key
            ),
            "source_key": source_key,
            "target_key": target_key,
            "relationship_type": rel_type,
            "case_id": case_id,
            "evidence_ids": list(evidence_ids),
            "source_refs": list(source_refs),
            "observed_at": observed_at,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "properties_json": _properties_json(properties),
        })
    return normalized_entities, normalized_relationships


@dataclass(frozen=True)
class _MemoryReference:
    document_id: str
    title: str
    search_text: str
    allowed_scopes: tuple[str, ...]
    edges: tuple[dict, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


class InMemoryKnowledgeGraph:
    """Deterministic in-memory graph adapter for unit and retrieval tests."""

    backend_name = "in-memory-knowledge-graph"

    def __init__(self, *, max_limit: int = MAX_GRAPH_LIMIT) -> None:
        if type(max_limit) is not int or max_limit <= 0:
            raise ValueError("max_limit must be a positive integer")
        self.max_limit = max_limit
        self._reference: dict[str, _MemoryReference] = {}
        self._observed_entities: dict[str, dict] = {}
        self._observed_relationships: dict[tuple[str, str, str, str], dict] = {}

    def ensure_schema(self) -> None:
        return None

    def verify_connectivity(self) -> None:
        return None

    def close(self) -> None:
        return None

    def clear_reference_knowledge(self) -> None:
        self._reference.clear()

    def ingest_corpus(
        self,
        corpus: KnowledgeCorpus,
        *,
        replace: bool = False,
    ) -> dict[str, int]:
        documents, chunks, edges = _prepare_reference(corpus)
        if replace:
            self._reference.clear()
        for document in documents:
            document_edges = tuple(
                edge for edge in edges if edge["subject"] == document["document_id"]
            )
            metadata = {
                key: document[key]
                for key in (
                    "source_type", "source_id", "source_version", "retrieved_at",
                    "allowed_scopes", "source_refs", "evidence_ids", "content_sha256",
                    "license", "attribution",
                )
            }
            self._reference[document["document_id"]] = _MemoryReference(
                document_id=document["document_id"],
                title=document["title"],
                search_text=document["search_text"],
                allowed_scopes=tuple(document["allowed_scopes"]),
                edges=document_edges,
                metadata=metadata,
            )
        return {
            "documents": len(documents),
            "chunks": len(chunks),
            "edges": len(edges),
        }

    def ingest_observed(
        self,
        case_id: str,
        entities: Sequence[ObservedEntity],
        relationships: Sequence[ObservedRelationship] = (),
    ) -> dict[str, int]:
        normalized_entities, normalized_relationships = _normalize_observed(
            case_id, entities, relationships
        )
        for entity in normalized_entities:
            existing = self._observed_entities.get(entity["entity_key"])
            if existing is not None and existing["entity_type"] != entity["entity_type"]:
                raise KnowledgeGraphError(
                    f"observed entity key already has a different kind: {entity['entity_key']}"
                )
            if existing is not None:
                existing_properties = _load_properties_json(existing.get("properties_json"))
                new_properties = _load_properties_json(entity.get("properties_json"))
                merged_properties = {**existing_properties, **new_properties} if new_properties else existing_properties
                entity = {
                    **existing,
                    **entity,
                    "name": entity["name"] if entity["name"] is not None else existing.get("name"),
                    "case_ids": sorted(set(existing.get("case_ids") or []) | set(entity["case_ids"])),
                    "evidence_ids": sorted(set(existing.get("evidence_ids") or []) | set(entity["evidence_ids"])),
                    "source_refs": sorted(set(existing.get("source_refs") or []) | set(entity["source_refs"])),
                    "first_seen": _earlier(existing.get("first_seen"), entity.get("first_seen")),
                    "last_seen": _later(existing.get("last_seen"), entity.get("last_seen")),
                    "properties_json": _properties_json(merged_properties),
                }
            self._observed_entities[entity["entity_key"]] = entity
        for relationship in normalized_relationships:
            key = (
                relationship["case_id"],
                relationship["source_key"],
                relationship["relationship_type"],
                relationship["target_key"],
            )
            self._observed_relationships[key] = relationship
        return {
            "entities": len(normalized_entities),
            "relationships": len(normalized_relationships),
        }

    def snapshot(
        self,
        *,
        max_nodes: int = DEFAULT_SNAPSHOT_NODES,
        max_edges: int = DEFAULT_SNAPSHOT_RELATIONSHIPS,
        scope: str | None = None,
    ) -> GraphSnapshot:
        if type(max_nodes) is not int or max_nodes <= 0:
            raise ValueError("max_nodes must be a positive integer")
        if type(max_edges) is not int or max_edges <= 0:
            raise ValueError("max_edges must be a positive integer")
        if scope not in {None, "all", "observed", "reference"}:
            raise ValueError("scope must be observed, reference, all, or null")
        selected_scope = scope or "all"
        nodes: list[GraphNode] = []
        relationships: list[GraphRelationship] = []
        if selected_scope in {"all", "reference"}:
            reference_nodes: dict[str, GraphNode] = {}
            for reference in sorted(self._reference.values(), key=lambda item: item.document_id):
                document_id = f"document:{reference.document_id}"
                metadata = reference.metadata or {}
                reference_nodes[document_id] = GraphNode(
                    id=document_id,
                    scope="reference",
                    entity_type="Document",
                    name=reference.title,
                    key=reference.document_id,
                    evidence_ids=tuple(metadata.get("evidence_ids") or ()),
                    source_refs=tuple(metadata.get("source_refs") or ()),
                    properties={
                        key: metadata[key]
                        for key in (
                            "source_type", "source_id", "source_version",
                            "allowed_scopes", "content_sha256",
                        )
                        if metadata.get(key) is not None
                    },
                )
                for edge in reference.edges:
                    node_id = f"reference:{edge['object']}"
                    reference_nodes.setdefault(node_id, GraphNode(
                        id=node_id,
                        scope="reference",
                        entity_type=edge["object_label"],
                        name=edge["object_name"],
                        key=edge["object"],
                        evidence_ids=tuple(edge.get("evidence_ids") or ()),
                        source_refs=tuple(edge.get("source_refs") or ()),
                        properties={},
                    ))
                    relationships.append(GraphRelationship(
                        id=edge.get("relationship_id") or _stable_relationship_id(
                            "reference", None, edge["subject"], edge["predicate"], edge["object"]
                        ),
                        scope="reference",
                        type=edge["predicate"],
                        source_id=document_id,
                        target_id=node_id,
                        evidence_ids=tuple(edge.get("evidence_ids") or ()),
                        source_refs=tuple(edge.get("source_refs") or ()),
                        properties={
                            key: edge[key]
                            for key in ("document_id", "source_id", "source_version")
                            if edge.get(key) is not None
                        },
                    ))
            nodes.extend(reference_nodes.values())
        if selected_scope in {"all", "observed"}:
            for key, entity in sorted(self._observed_entities.items()):
                nodes.append(GraphNode(
                    id=f"observed:{key}",
                    scope="observed",
                    entity_type=entity["label"],
                    name=entity.get("name") or key,
                    key=key,
                    case_ids=tuple(entity.get("case_ids") or ([entity["case_id"]] if entity.get("case_id") else [])),
                    evidence_ids=tuple(entity.get("evidence_ids") or ()),
                    source_refs=tuple(entity.get("source_refs") or ()),
                    first_seen=entity.get("first_seen"),
                    last_seen=entity.get("last_seen"),
                    properties=_load_properties_json(entity.get("properties_json")),
                ))
            for relationship in sorted(
                self._observed_relationships.values(),
                key=lambda item: (
                    item["case_id"], item["source_key"], item["relationship_type"], item["target_key"]
                ),
            ):
                relationships.append(GraphRelationship(
                    id=relationship["relationship_id"],
                    scope="observed",
                    type=relationship["relationship_type"],
                    source_id=f"observed:{relationship['source_key']}",
                    target_id=f"observed:{relationship['target_key']}",
                    case_id=relationship["case_id"],
                    evidence_ids=tuple(relationship.get("evidence_ids") or ()),
                    source_refs=tuple(relationship.get("source_refs") or ()),
                    observed_at=relationship.get("observed_at"),
                    first_seen=relationship.get("first_seen"),
                    last_seen=relationship.get("last_seen"),
                    properties=_load_properties_json(relationship.get("properties_json")),
                ))
        nodes.sort(key=lambda node: (node.scope, node.entity_type, node.name.casefold(), node.id))
        relationships.sort(key=lambda edge: (edge.scope, edge.type, edge.source_id, edge.target_id, edge.id))
        node_overflow = len(nodes) > max_nodes
        if node_overflow:
            nodes = nodes[:max_nodes]
        node_ids = {node.id for node in nodes}
        relationships = [
            edge for edge in relationships
            if edge.source_id in node_ids and edge.target_id in node_ids
        ]
        edge_overflow = len(relationships) > max_edges
        if edge_overflow:
            relationships = relationships[:max_edges]
        return GraphSnapshot(
            nodes=tuple(nodes),
            relationships=tuple(relationships),
            truncated=node_overflow or edge_overflow,
            scope=selected_scope,
        )

    def query_facts(
        self,
        query: str,
        *,
        scopes: Sequence[str] | None = None,
        case_id: str | None = None,
        limit: int = DEFAULT_GRAPH_LIMIT,
    ) -> list[GraphFact]:
        if not isinstance(query, str):
            raise KnowledgeGraphError("query must be a string")
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        if scopes is not None and (
            isinstance(scopes, str) or not all(isinstance(item, str) for item in scopes)
        ):
            raise ValueError("scopes must be a sequence of strings or null")
        effective_limit = min(limit, self.max_limit)
        terms = _term_list(query)
        scope_set = set(scopes or ())
        candidates: list[tuple[int, int, str, str, str, GraphFact]] = []
        seen: set[tuple[str, str, str]] = set()

        def add_candidate(matched: int, score: int, fact: GraphFact) -> None:
            identity = (fact.subject, fact.predicate, fact.object)
            if identity in seen:
                return
            seen.add(identity)
            candidates.append((
                matched, score, fact.subject, fact.predicate, fact.object, fact
            ))

        for reference in sorted(self._reference.values(), key=lambda item: item.document_id):
            if scope_set and not scope_set.intersection(reference.allowed_scopes):
                continue
            matched, score = _query_score(
                terms,
                title=reference.title,
                identifier=reference.document_id,
                text=reference.search_text,
                objects=" ".join(edge["object"] for edge in reference.edges),
            )
            if terms and matched == 0:
                continue
            for edge in reference.edges:
                add_candidate(matched, score, GraphFact(
                    subject=edge["subject"],
                    predicate=edge["predicate"],
                    object=edge["object"],
                    source_refs=list(edge["source_refs"]),
                    evidence_ids=list(edge["evidence_ids"]),
                ))

        if case_id is not None:
            if not isinstance(case_id, str):
                raise KnowledgeGraphError("case_id must be a string or null")
            for relationship in sorted(self._observed_relationships.values(), key=lambda item: (
                item["case_id"], item["source_key"], item["relationship_type"], item["target_key"]
            )):
                if relationship["case_id"] != case_id:
                    continue
                source = self._observed_entities.get(relationship["source_key"], {})
                target = self._observed_entities.get(relationship["target_key"], {})
                matched, score = _query_score(
                    terms,
                    title=" ".join([
                        source.get("name") or "", target.get("name") or "",
                    ]),
                    identifier=" ".join([
                        relationship["source_key"], relationship["target_key"],
                    ]),
                )
                if terms and matched == 0:
                    continue
                add_candidate(matched, score, GraphFact(
                    subject=relationship["source_key"],
                    predicate=relationship["relationship_type"],
                    object=relationship["target_key"],
                    source_refs=list(relationship["source_refs"]),
                    evidence_ids=list(relationship["evidence_ids"]),
                ))

        candidates.sort(key=lambda item: (-item[0], -item[1], item[2], item[3], item[4]))
        return [item[5] for item in candidates[:effective_limit]]


class Neo4jKnowledgeGraph:
    """Read-only Neo4j query boundary plus explicit ingestion helpers."""

    backend_name = "neo4j-knowledge-graph"

    def __init__(
        self,
        uri: str,
        user: str,
        password: str,
        *,
        database: str = "neo4j",
        max_limit: int = MAX_GRAPH_LIMIT,
        driver=None,
    ) -> None:
        if type(max_limit) is not int or max_limit <= 0:
            raise ValueError("max_limit must be a positive integer")
        if driver is None:
            try:
                from neo4j import GraphDatabase
            except ImportError as exc:  # pragma: no cover - optional dependency
                raise KnowledgeGraphError(
                    "neo4j is required for Neo4j graphs; install requirements-retrieval.txt"
                ) from exc
            driver = GraphDatabase.driver(uri, auth=(user, password))
        self._driver = driver
        self.database = database or "neo4j"
        self.max_limit = max_limit
        self.uri = uri

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> "Neo4jKnowledgeGraph":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def verify_connectivity(self) -> None:
        self._driver.verify_connectivity()

    def ensure_schema(self) -> None:
        statements = [
            "CREATE CONSTRAINT document_id_unique IF NOT EXISTS "
            "FOR (d:Document) REQUIRE d.document_id IS UNIQUE",
            "CREATE CONSTRAINT chunk_id_unique IF NOT EXISTS "
            "FOR (c:Chunk) REQUIRE c.chunk_id IS UNIQUE",
            "CREATE CONSTRAINT observed_entity_key_unique IF NOT EXISTS "
            "FOR (e:ObservedEntity) REQUIRE e.entity_key IS UNIQUE",
            "CREATE INDEX observed_entity_case IF NOT EXISTS "
            "FOR (e:ObservedEntity) ON (e.case_id)",
            "CREATE INDEX observed_entity_type IF NOT EXISTS "
            "FOR (e:ObservedEntity) ON (e.entity_type)",
            "CREATE INDEX observed_entity_name IF NOT EXISTS "
            "FOR (e:ObservedEntity) ON (e.name)",
        ]
        for label in sorted(set(REFERENCE_LABELS.values())):
            statements.append(
                f"CREATE CONSTRAINT {label.lower()}_entity_id_unique IF NOT EXISTS "
                f"FOR (e:{label}) REQUIRE e.entity_id IS UNIQUE"
            )
        with self._driver.session(database=self.database) as session:
            for statement in statements:
                session.run(statement).consume()

    def clear_reference_knowledge(self) -> None:
        labels = ["Document", "Chunk", *sorted(set(REFERENCE_LABELS.values()))]
        predicate = " OR ".join(f"n:{label}" for label in labels)
        with self._driver.session(database=self.database) as session:
            session.run(
                f"MATCH (n) WHERE {predicate} DETACH DELETE n"
            ).consume()

    def ingest_corpus(
        self,
        corpus: KnowledgeCorpus,
        *,
        replace: bool = False,
    ) -> dict[str, int]:
        documents, chunks, edges = _prepare_reference(corpus)
        self.ensure_schema()
        with self._driver.session(database=self.database) as session:
            with session.begin_transaction() as tx:
                if replace:
                    labels = ["Document", "Chunk", *sorted(set(REFERENCE_LABELS.values()))]
                    predicate = " OR ".join(f"n:{label}" for label in labels)
                    tx.run(f"MATCH (n) WHERE {predicate} DETACH DELETE n").consume()
                for document in documents:
                    tx.run(
                        """
                        MERGE (d:Document {document_id: $document_id})
                        SET d.title = $title,
                            d.source_type = $source_type,
                            d.source_id = $source_id,
                            d.source_version = $source_version,
                            d.retrieved_at = $retrieved_at,
                            d.review_status = 'approved',
                            d.allowed_scopes = $allowed_scopes,
                            d.source_refs = $source_refs,
                            d.evidence_ids = $evidence_ids,
                            d.content_sha256 = $content_sha256,
                            d.license = $license,
                            d.attribution = $attribution,
                            d.search_text = $search_text
                        """,
                        **{
                            key: document[key]
                            for key in (
                                "document_id", "title", "source_type", "source_id",
                                "source_version", "retrieved_at", "allowed_scopes",
                                "source_refs", "evidence_ids", "content_sha256",
                                "license", "attribution", "search_text",
                            )
                        },
                    ).consume()
                for edge in edges:
                    label = edge["object_label"]
                    if label not in set(REFERENCE_LABELS.values()):
                        raise KnowledgeGraphError(f"unsupported reference label: {label}")
                    # Labels are selected from the fixed allow-list above.
                    tx.run(
                        f"""
                        MERGE (d:Document {{document_id: $subject}})
                        MERGE (e:{label} {{entity_id: $object}})
                        ON CREATE SET e.name = $object_name
                        SET e.name = coalesce(e.name, $object_name)
                        MERGE (d)-[r:{edge['predicate']} {{document_id: $subject, object_id: $object}}]->(e)
                        SET r.relationship_id = $relationship_id,
                            r.source_id = $source_id,
                            r.source_version = $source_version,
                            r.source_refs = $source_refs,
                            r.evidence_ids = $evidence_ids
                        """,
                        subject=edge["subject"],
                        object=edge["object"],
                        object_name=edge["object_name"],
                        relationship_id=edge["relationship_id"],
                        source_id=edge["source_id"],
                        source_version=edge["source_version"],
                        source_refs=edge["source_refs"],
                        evidence_ids=edge["evidence_ids"],
                    ).consume()
                for chunk in chunks:
                    tx.run(
                        """
                        MATCH (d:Document {document_id: $document_id})
                        MERGE (c:Chunk {chunk_id: $chunk_id})
                        SET c.document_id = $document_id,
                            c.chunk_index = $chunk_index,
                            c.title = $title,
                            c.text = $text,
                            c.content_sha256 = $content_sha256,
                            c.source_type = $source_type,
                            c.source_id = $source_id,
                            c.source_version = $source_version,
                            c.retrieved_at = $retrieved_at,
                            c.allowed_scopes = $allowed_scopes,
                            c.source_refs = $source_refs,
                            c.evidence_ids = $evidence_ids,
                            c.chunking_version = $chunking_version,
                            c.license = $license,
                            c.attribution = $attribution
                        MERGE (d)-[r:HAS_CHUNK {chunk_id: $chunk_id}]->(c)
                        SET r.document_id = $document_id,
                            r.source_id = $source_id,
                            r.source_version = $source_version,
                            r.source_refs = $source_refs,
                            r.evidence_ids = $evidence_ids
                        """,
                        **chunk,
                    ).consume()
                tx.commit()
        return {
            "documents": len(documents),
            "chunks": len(chunks),
            "edges": len(edges),
        }

    def ingest_observed(
        self,
        case_id: str,
        entities: Sequence[ObservedEntity],
        relationships: Sequence[ObservedRelationship] = (),
    ) -> dict[str, int]:
        normalized_entities, normalized_relationships = _normalize_observed(
            case_id, entities, relationships
        )
        self.ensure_schema()
        with self._driver.session(database=self.database) as session:
            with session.begin_transaction() as tx:
                for entity in normalized_entities:
                    label = entity["label"]
                    tx.run(
                        f"""
                        MERGE (e:ObservedEntity {{entity_key: $entity_key}})
                        SET e:{label},
                            e.entity_type = $entity_type,
                            e.name = coalesce($name, e.name),
                            e.case_id = coalesce(e.case_id, $case_id),
                            e.case_ids = CASE
                                WHEN $case_id IN coalesce(e.case_ids, []) THEN coalesce(e.case_ids, [])
                                ELSE coalesce(e.case_ids, []) + [$case_id]
                            END,
                            e.evidence_ids = $evidence_ids,
                            e.source_refs = $source_refs,
                            e.first_seen = CASE
                                WHEN $first_seen IS NULL THEN e.first_seen
                                WHEN e.first_seen IS NULL OR $first_seen < e.first_seen THEN $first_seen
                                ELSE e.first_seen
                            END,
                            e.last_seen = CASE
                                WHEN $last_seen IS NULL THEN e.last_seen
                                WHEN e.last_seen IS NULL OR $last_seen > e.last_seen THEN $last_seen
                                ELSE e.last_seen
                            END,
                            e.properties_json = CASE
                                WHEN $properties_json = '{{}}' AND e.properties_json IS NOT NULL
                                    THEN e.properties_json
                                ELSE $properties_json
                            END
                        """,
                        entity_key=entity["entity_key"],
                        entity_type=entity["entity_type"],
                        name=entity["name"],
                        case_id=entity["case_id"],
                        evidence_ids=entity["evidence_ids"],
                        source_refs=entity["source_refs"],
                        first_seen=entity["first_seen"],
                        last_seen=entity["last_seen"],
                        properties_json=entity["properties_json"],
                    ).consume()
                for relationship in normalized_relationships:
                    rel_type = relationship["relationship_type"]
                    if rel_type not in set(OBSERVED_RELATIONSHIPS.values()):
                        raise KnowledgeGraphError(
                            f"unsupported observed relationship type: {rel_type}"
                        )
                    tx.run(
                        f"""
                        MATCH (a:ObservedEntity {{entity_key: $source_key}})
                        MATCH (b:ObservedEntity {{entity_key: $target_key}})
                        MERGE (a)-[r:{rel_type} {{
                            case_id: $case_id,
                            source_key: $source_key,
                            target_key: $target_key
                        }}]->(b)
                        SET r.relationship_id = $relationship_id,
                            r.evidence_ids = $evidence_ids,
                            r.source_refs = $source_refs,
                            r.observed_at = $observed_at,
                            r.first_seen = $first_seen,
                            r.last_seen = $last_seen,
                            r.properties_json = $properties_json
                        """,
                        relationship_id=relationship["relationship_id"],
                        source_key=relationship["source_key"],
                        target_key=relationship["target_key"],
                        relationship_type=relationship["relationship_type"],
                        case_id=relationship["case_id"],
                        evidence_ids=relationship["evidence_ids"],
                        source_refs=relationship["source_refs"],
                        observed_at=relationship["observed_at"],
                        first_seen=relationship["first_seen"],
                        last_seen=relationship["last_seen"],
                        properties_json=relationship["properties_json"],
                    ).consume()
                tx.commit()
        return {
            "entities": len(normalized_entities),
            "relationships": len(normalized_relationships),
        }

    def snapshot(
        self,
        *,
        max_nodes: int = DEFAULT_SNAPSHOT_NODES,
        max_edges: int = DEFAULT_SNAPSHOT_RELATIONSHIPS,
        scope: str | None = None,
    ) -> GraphSnapshot:
        if type(max_nodes) is not int or max_nodes <= 0:
            raise ValueError("max_nodes must be a positive integer")
        if type(max_edges) is not int or max_edges <= 0:
            raise ValueError("max_edges must be a positive integer")
        if scope not in {None, "all", "observed", "reference"}:
            raise ValueError("scope must be observed, reference, all, or null")
        selected_scope = scope or "all"
        reference_labels = sorted(set(REFERENCE_LABELS.values()))
        observed_label_values = set(OBSERVED_LABELS.values())

        def node_filter(alias: str) -> str:
            if selected_scope == "observed":
                return f"{alias}:ObservedEntity"
            if selected_scope == "reference":
                return (
                    f"({alias}:Document OR any(label IN labels({alias}) "
                    "WHERE label IN $reference_labels))"
                )
            return (
                f"({alias}:ObservedEntity OR {alias}:Document OR any(label IN labels({alias}) "
                "WHERE label IN $reference_labels))"
            )

        def as_strings(value: Any) -> tuple[str, ...]:
            if not isinstance(value, (list, tuple)):
                return ()
            return tuple(str(item) for item in value if isinstance(item, str))

        def map_node(props: dict[str, Any], labels: list[str]) -> GraphNode | None:
            if "ObservedEntity" in labels and "entity_key" in props:
                key = str(props.get("entity_key") or "")
                if not key:
                    return None
                type_labels = sorted(label for label in labels if label in observed_label_values)
                kind = str(props.get("entity_type") or "")
                entity_type = type_labels[0] if type_labels else OBSERVED_LABELS.get(kind, kind.title())
                case_ids = props.get("case_ids")
                if isinstance(case_ids, (list, tuple)):
                    cases = tuple(sorted({str(item) for item in case_ids if isinstance(item, str)}))
                elif isinstance(props.get("case_id"), str):
                    cases = (props["case_id"],)
                else:
                    cases = ()
                return GraphNode(
                    id=_node_public_id("observed", key),
                    scope="observed",
                    entity_type=entity_type,
                    name=str(props.get("name") or key),
                    key=key,
                    case_ids=cases,
                    evidence_ids=as_strings(props.get("evidence_ids")),
                    source_refs=as_strings(props.get("source_refs")),
                    first_seen=props.get("first_seen") if isinstance(props.get("first_seen"), str) else None,
                    last_seen=props.get("last_seen") if isinstance(props.get("last_seen"), str) else None,
                    properties=_load_properties_json(props.get("properties_json")),
                )
            if "Document" in labels and isinstance(props.get("document_id"), str):
                key = props["document_id"]
                properties = {
                    field_name: props[field_name]
                    for field_name in (
                        "source_type", "source_id", "source_version",
                        "allowed_scopes", "content_sha256",
                    )
                    if props.get(field_name) is not None
                }
                return GraphNode(
                    id=_node_public_id("document", key),
                    scope="reference",
                    entity_type="Document",
                    name=str(props.get("title") or key),
                    key=key,
                    evidence_ids=as_strings(props.get("evidence_ids")),
                    source_refs=as_strings(props.get("source_refs")),
                    properties=properties,
                )
            type_labels = sorted(label for label in labels if label in reference_labels)
            if type_labels and isinstance(props.get("entity_id"), str):
                key = props["entity_id"]
                return GraphNode(
                    id=_node_public_id("reference", key),
                    scope="reference",
                    entity_type=type_labels[0],
                    name=str(props.get("name") or key),
                    key=key,
                    evidence_ids=as_strings(props.get("evidence_ids")),
                    source_refs=as_strings(props.get("source_refs")),
                )
            return None

        with self._driver.session(database=self.database) as session:
            node_rows = list(session.run(
                f"""
                MATCH (n)
                WHERE {node_filter('n')}
                RETURN labels(n) AS labels, properties(n) AS props
                ORDER BY coalesce(n.entity_key, n.document_id, n.entity_id, '')
                LIMIT $limit
                """,
                reference_labels=reference_labels,
                limit=max_nodes + 1,
            ))
            nodes: dict[str, GraphNode] = {}
            for row in node_rows[:max_nodes]:
                mapped = map_node(row["props"] or {}, list(row["labels"] or []))
                if mapped is not None:
                    nodes[mapped.id] = mapped
            node_overflow = len(node_rows) > max_nodes
            edge_rows = list(session.run(
                f"""
                MATCH (a)-[r]->(b)
                WHERE {node_filter('a')}
                  AND {node_filter('b')}
                  AND type(r) <> 'HAS_CHUNK'
                RETURN type(r) AS type,
                       properties(r) AS r_props,
                       labels(a) AS a_labels, properties(a) AS a_props,
                       labels(b) AS b_labels, properties(b) AS b_props
                ORDER BY type(r),
                         coalesce(a.entity_key, a.document_id, a.entity_id, ''),
                         coalesce(b.entity_key, b.document_id, b.entity_id, '')
                LIMIT $limit
                """,
                reference_labels=reference_labels,
                limit=max_edges + 1,
            ))
            edge_overflow = len(edge_rows) > max_edges
            relationships: list[GraphRelationship] = []
            for row in edge_rows[:max_edges]:
                a = map_node(row["a_props"] or {}, list(row["a_labels"] or []))
                b = map_node(row["b_props"] or {}, list(row["b_labels"] or []))
                if a is None or b is None or a.id not in nodes or b.id not in nodes:
                    continue
                props = row["r_props"] or {}
                rel_type = str(row["type"] or "")
                scope_name = "observed" if (
                    "ObservedEntity" in (row["a_labels"] or [])
                    and "ObservedEntity" in (row["b_labels"] or [])
                ) else "reference"
                case_id = props.get("case_id") if isinstance(props.get("case_id"), str) else None
                relationship_id = props.get("relationship_id")
                if not isinstance(relationship_id, str) or not relationship_id:
                    relationship_id = _stable_relationship_id(
                        scope_name, case_id, a.id, rel_type, b.id
                    )
                properties = _load_properties_json(props.get("properties_json"))
                if scope_name == "reference":
                    for field_name in ("document_id", "source_id", "source_version", "object_id"):
                        if props.get(field_name) is not None:
                            properties.setdefault(field_name, props[field_name])
                relationships.append(GraphRelationship(
                    id=relationship_id,
                    scope=scope_name,
                    type=rel_type,
                    source_id=a.id,
                    target_id=b.id,
                    case_id=case_id,
                    evidence_ids=as_strings(props.get("evidence_ids")),
                    source_refs=as_strings(props.get("source_refs")),
                    observed_at=props.get("observed_at") if isinstance(props.get("observed_at"), str) else None,
                    first_seen=props.get("first_seen") if isinstance(props.get("first_seen"), str) else None,
                    last_seen=props.get("last_seen") if isinstance(props.get("last_seen"), str) else None,
                    properties=properties,
                ))
        ordered_nodes = sorted(
            nodes.values(), key=lambda node: (node.scope, node.entity_type, node.name.casefold(), node.id)
        )
        ordered_edges = sorted(
            relationships,
            key=lambda edge: (edge.scope, edge.type, edge.source_id, edge.target_id, edge.id),
        )
        return GraphSnapshot(
            nodes=tuple(ordered_nodes),
            relationships=tuple(ordered_edges),
            truncated=node_overflow or edge_overflow,
            scope=selected_scope,
        )

    def query_facts(
        self,
        query: str,
        *,
        scopes: Sequence[str] | None = None,
        case_id: str | None = None,
        limit: int = DEFAULT_GRAPH_LIMIT,
    ) -> list[GraphFact]:
        if not isinstance(query, str):
            raise KnowledgeGraphError("query must be a string")
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        if scopes is not None and (
            isinstance(scopes, str) or not all(isinstance(item, str) for item in scopes)
        ):
            raise ValueError("scopes must be a sequence of strings or null")
        effective_limit = min(limit, self.max_limit)
        terms = _term_list(query)
        scope_list = list(scopes or ())
        candidates: list[tuple[int, int, str, str, str, GraphFact]] = []
        seen: set[tuple[str, str, str]] = set()

        def add_rows(rows: list[dict]) -> None:
            for row in rows:
                subject = str(row.get("subject") or "")
                predicate = str(row.get("predicate") or "")
                object_value = str(row.get("object") or "")
                if not subject or not predicate or not object_value:
                    continue
                identity = (subject, predicate, object_value)
                if identity in seen:
                    continue
                seen.add(identity)
                try:
                    matched = int(row.get("matched") or 0)
                    score = int(row.get("score") or 0)
                except (TypeError, ValueError):
                    matched, score = 0, 0
                candidates.append((
                    matched, score, subject, predicate, object_value,
                    GraphFact(
                        subject=subject,
                        predicate=predicate,
                        object=object_value,
                        source_refs=[str(item) for item in (row.get("source_refs") or [])],
                        evidence_ids=[str(item) for item in (row.get("evidence_ids") or [])],
                    ),
                ))

        with self._driver.session(database=self.database) as session:
            reference_rows = [
                record.data() for record in session.run(
                    """
                    MATCH (d:Document)-[r]->(e)
                    WHERE type(r) IN ['DESCRIBES', 'REFERENCES']
                      AND NOT e:Chunk
                      AND (size($scopes) = 0 OR any(scope IN $scopes WHERE scope IN d.allowed_scopes))
                      AND (size($terms) = 0 OR any(
                            term IN $terms WHERE
                            toLower(coalesce(d.title, '')) CONTAINS term
                            OR toLower(coalesce(d.document_id, '')) CONTAINS term
                            OR toLower(coalesce(d.search_text, '')) CONTAINS term
                            OR toLower(coalesce(e.name, '')) CONTAINS term
                            OR toLower(coalesce(e.entity_id, '')) CONTAINS term
                      ))
                    WITH d, r, e,
                         size([term IN $terms WHERE toLower(coalesce(d.title, '')) CONTAINS term]) AS title_hits,
                         size([term IN $terms WHERE toLower(coalesce(d.document_id, '')) CONTAINS term]) AS id_hits,
                         size([term IN $terms WHERE toLower(coalesce(d.search_text, '')) CONTAINS term]) AS text_hits,
                         size([term IN $terms WHERE
                              toLower(coalesce(e.name, '')) CONTAINS term
                              OR toLower(coalesce(e.entity_id, '')) CONTAINS term]) AS object_hits
                    WITH d, r, e,
                         size([term IN $terms WHERE
                              toLower(coalesce(d.title, '')) CONTAINS term
                              OR toLower(coalesce(d.document_id, '')) CONTAINS term
                              OR toLower(coalesce(d.search_text, '')) CONTAINS term
                              OR toLower(coalesce(e.name, '')) CONTAINS term
                              OR toLower(coalesce(e.entity_id, '')) CONTAINS term]) AS matched,
                         title_hits * 6 + id_hits * 4 + text_hits + object_hits * 2 AS score
                    RETURN d.document_id AS subject,
                           type(r) AS predicate,
                           coalesce(e.entity_id, '') AS object,
                           coalesce(r.source_refs, d.source_refs, []) AS source_refs,
                           coalesce(r.evidence_ids, d.evidence_ids, []) AS evidence_ids,
                           matched, score
                    ORDER BY matched DESC, score DESC, subject, predicate, object
                    LIMIT $limit
                    """,
                    scopes=scope_list,
                    terms=terms,
                    limit=effective_limit,
                )
            ]
            add_rows(reference_rows)
            if case_id is not None:
                if not isinstance(case_id, str):
                    raise KnowledgeGraphError("case_id must be a string or null")
                observed_rows = [
                    record.data() for record in session.run(
                        """
                        MATCH (a:ObservedEntity)-[r]->(b:ObservedEntity)
                        WHERE r.case_id = $case_id
                          AND (size($terms) = 0 OR any(
                                term IN $terms WHERE
                                toLower(coalesce(a.entity_key, '')) CONTAINS term
                                OR toLower(coalesce(a.name, '')) CONTAINS term
                                OR toLower(coalesce(b.entity_key, '')) CONTAINS term
                                OR toLower(coalesce(b.name, '')) CONTAINS term
                          ))
                        WITH a, r, b,
                             size([term IN $terms WHERE
                                  toLower(coalesce(a.name, '')) CONTAINS term
                                  OR toLower(coalesce(b.name, '')) CONTAINS term]) AS title_hits,
                             size([term IN $terms WHERE
                                  toLower(coalesce(a.entity_key, '')) CONTAINS term
                                  OR toLower(coalesce(b.entity_key, '')) CONTAINS term]) AS id_hits
                        WITH a, r, b,
                             size([term IN $terms WHERE
                                  toLower(coalesce(a.entity_key, '')) CONTAINS term
                                  OR toLower(coalesce(a.name, '')) CONTAINS term
                                  OR toLower(coalesce(b.entity_key, '')) CONTAINS term
                                  OR toLower(coalesce(b.name, '')) CONTAINS term]) AS matched,
                             title_hits * 6 + id_hits * 4 AS score
                        RETURN a.entity_key AS subject,
                               type(r) AS predicate,
                               b.entity_key AS object,
                               coalesce(r.source_refs, []) AS source_refs,
                               coalesce(r.evidence_ids, []) AS evidence_ids,
                               matched, score
                        ORDER BY matched DESC, score DESC, subject, predicate, object
                        LIMIT $limit
                        """,
                        case_id=case_id,
                        terms=terms,
                        limit=effective_limit,
                    )
                ]
                add_rows(observed_rows)
        candidates.sort(key=lambda item: (-item[0], -item[1], item[2], item[3], item[4]))
        return [item[5] for item in candidates[:effective_limit]]


__all__ = [
    "DEFAULT_GRAPH_LIMIT",
    "DEFAULT_SNAPSHOT_NODES",
    "DEFAULT_SNAPSHOT_RELATIONSHIPS",
    "GraphNode",
    "GraphRelationship",
    "GraphSnapshot",
    "InMemoryKnowledgeGraph",
    "KnowledgeGraphError",
    "MAX_GRAPH_LIMIT",
    "Neo4jKnowledgeGraph",
    "OBSERVED_LABELS",
    "OBSERVED_RELATIONSHIPS",
    "ObservedEntity",
    "ObservedRelationship",
    "REFERENCE_LABELS",
]
