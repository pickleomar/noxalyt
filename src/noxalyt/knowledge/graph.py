"""Approved knowledge graph and allow-listed observed-entity ingestion.

The graph store is a separate logical store from operational evidence, case
state, the vector index, and audit records. Reference knowledge comes only from
an approved ``KnowledgeCorpus``; observed entities are tightly allow-listed
normalized records carrying evidence IDs. Model-generated hypotheses are never
accepted by this module.
"""

from dataclasses import dataclass
import re
from typing import Iterable, Sequence

from noxalyt.contracts import GraphFact
from noxalyt.knowledge.models import KnowledgeCorpus, KnowledgeValidationError
from noxalyt.knowledge.redaction import redact_text

MAX_GRAPH_LIMIT = 20
DEFAULT_GRAPH_LIMIT = 5

REFERENCE_LABELS = {
    "runbook": "Runbook",
    "mitre_attack": "Technique",
    "cwe": "Weakness",
    "cve": "Vulnerability",
    "threat_intel": "ThreatIntel",
}

OBSERVED_LABELS = {
    "host": "Host",
    "user": "User",
    "ip": "IP",
    "alert": "Alert",
    "evidence": "Evidence",
}

OBSERVED_RELATIONSHIPS = {
    "connected_to": "CONNECTED_TO",
    "authenticated_as": "AUTHENTICATED_AS",
    "triggered": "TRIGGERED",
    "observed_on": "OBSERVED_ON",
    "related_to": "RELATED_TO",
    "has_evidence": "HAS_EVIDENCE",
}

_ENTITY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_EVIDENCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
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


@dataclass(frozen=True)
class ObservedEntity:
    """An allow-listed normalized entity with evidence provenance."""

    kind: str
    key: str
    name: str | None = None
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservedRelationship:
    """An allow-listed normalized relationship with evidence provenance."""

    source_key: str
    relationship_type: str
    target_key: str
    evidence_ids: tuple[str, ...] = ()
    source_refs: tuple[str, ...] = ()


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
        edges.append({
            "subject": document.document_id,
            "predicate": "DESCRIBES",
            "object": entity_id,
            "object_label": label,
            "object_name": code_titles.get((label, entity_id), document.title),
            **edge_provenance,
        })
        all_codes = _extract_codes(search_text)
        for code_label, code in all_codes:
            if code_label == label and code == entity_id:
                continue
            edges.append({
                "subject": document.document_id,
                "predicate": "REFERENCES",
                "object": code,
                "object_label": code_label,
                "object_name": code_titles.get((code_label, code), code),
                **edge_provenance,
            })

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
        normalized_entities.append({
            "entity_key": key,
            "entity_type": kind,
            "label": OBSERVED_LABELS[kind],
            "name": name,
            "case_id": case_id,
            "evidence_ids": list(evidence_ids),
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
        source_refs = _safe_text_tuple(relationship.source_refs, "source_refs")
        normalized_relationships.append({
            "source_key": source_key,
            "target_key": target_key,
            "relationship_type": OBSERVED_RELATIONSHIPS[rel_key],
            "case_id": case_id,
            "evidence_ids": list(evidence_ids),
            "source_refs": list(source_refs),
        })
    return normalized_entities, normalized_relationships


@dataclass(frozen=True)
class _MemoryReference:
    document_id: str
    title: str
    search_text: str
    allowed_scopes: tuple[str, ...]
    edges: tuple[dict, ...]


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
            self._reference[document["document_id"]] = _MemoryReference(
                document_id=document["document_id"],
                title=document["title"],
                search_text=document["search_text"],
                allowed_scopes=tuple(document["allowed_scopes"]),
                edges=document_edges,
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
        matches: list[GraphFact] = []
        seen: set[tuple[str, str, str]] = set()

        def add_fact(fact: GraphFact) -> None:
            identity = (fact.subject, fact.predicate, fact.object)
            if identity not in seen:
                seen.add(identity)
                matches.append(fact)

        for reference in sorted(self._reference.values(), key=lambda item: item.document_id):
            if scope_set and not scope_set.intersection(reference.allowed_scopes):
                continue
            haystack = " ".join([
                reference.title,
                reference.search_text,
                *(edge["object"] for edge in reference.edges),
            ]).lower()
            if terms and not any(term in haystack for term in terms):
                continue
            for edge in reference.edges:
                add_fact(GraphFact(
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
                haystack = " ".join([
                    relationship["source_key"], relationship["target_key"],
                    source.get("name") or "", target.get("name") or "",
                ]).lower()
                if terms and not any(term in haystack for term in terms):
                    continue
                add_fact(GraphFact(
                    subject=relationship["source_key"],
                    predicate=relationship["relationship_type"],
                    object=relationship["target_key"],
                    source_refs=list(relationship["source_refs"]),
                    evidence_ids=list(relationship["evidence_ids"]),
                ))

        matches.sort(key=lambda fact: (fact.subject, fact.predicate, fact.object))
        return matches[:effective_limit]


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
                        SET r.source_id = $source_id,
                            r.source_version = $source_version,
                            r.source_refs = $source_refs,
                            r.evidence_ids = $evidence_ids
                        """,
                        subject=edge["subject"],
                        object=edge["object"],
                        object_name=edge["object_name"],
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
                            e.case_id = $case_id,
                            e.evidence_ids = $evidence_ids
                        """,
                        entity_key=entity["entity_key"],
                        entity_type=entity["entity_type"],
                        name=entity["name"],
                        case_id=entity["case_id"],
                        evidence_ids=entity["evidence_ids"],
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
                        SET r.evidence_ids = $evidence_ids,
                            r.source_refs = $source_refs
                        """,
                        **relationship,
                    ).consume()
                tx.commit()
        return {
            "entities": len(normalized_entities),
            "relationships": len(normalized_relationships),
        }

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
        facts: list[GraphFact] = []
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
                facts.append(GraphFact(
                    subject=subject,
                    predicate=predicate,
                    object=object_value,
                    source_refs=[str(item) for item in (row.get("source_refs") or [])],
                    evidence_ids=[str(item) for item in (row.get("evidence_ids") or [])],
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
                            toLower(coalesce(d.search_text, '')) CONTAINS term
                            OR toLower(coalesce(e.name, '')) CONTAINS term
                            OR toLower(coalesce(e.entity_id, '')) CONTAINS term
                      ))
                    RETURN d.document_id AS subject,
                           type(r) AS predicate,
                           coalesce(e.entity_id, '') AS object,
                           coalesce(r.source_refs, d.source_refs, []) AS source_refs,
                           coalesce(r.evidence_ids, d.evidence_ids, []) AS evidence_ids
                    ORDER BY subject, predicate, object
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
                        RETURN a.entity_key AS subject,
                               type(r) AS predicate,
                               b.entity_key AS object,
                               coalesce(r.source_refs, []) AS source_refs,
                               coalesce(r.evidence_ids, []) AS evidence_ids
                        ORDER BY subject, predicate, object
                        LIMIT $limit
                        """,
                        case_id=case_id,
                        terms=terms,
                        limit=effective_limit,
                    )
                ]
                add_rows(observed_rows)
        facts.sort(key=lambda fact: (fact.subject, fact.predicate, fact.object))
        return facts[:effective_limit]


__all__ = [
    "DEFAULT_GRAPH_LIMIT",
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
