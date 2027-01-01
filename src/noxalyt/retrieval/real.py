"""Real four-mode retrieval service backed by local vector and graph adapters."""

from typing import Sequence

from noxalyt.contracts import GraphFact, Passage, RetrievalRequest, RetrievalResult
from noxalyt.knowledge.embedding import EmbeddingProvider
from noxalyt.knowledge.graph import InMemoryKnowledgeGraph, Neo4jKnowledgeGraph
from noxalyt.knowledge.models import sha256_text
from noxalyt.knowledge.vector_index import VectorIndex

VALID_RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}
DEFAULT_RETRIEVAL_MAX_LIMIT = 20


class LocalRetrievalService:
    """Serve ``none``, ``vector``, ``graph``, and ``hybrid`` retrieval modes.

    Incident evidence is never fetched here; the workflow passes it explicitly.
    ``none`` therefore returns no reference knowledge and records an explicit
    provenance entry. Backend failures are reported as provenance status,
    never as fabricated passages/facts.
    """

    backend_name = "local-knowledge-retrieval"

    def __init__(
        self,
        vector_index: VectorIndex | None = None,
        graph: Neo4jKnowledgeGraph | InMemoryKnowledgeGraph | None = None,
        embedder: EmbeddingProvider | None = None,
        *,
        max_limit: int = DEFAULT_RETRIEVAL_MAX_LIMIT,
        min_score: float | None = None,
    ) -> None:
        if type(max_limit) is not int or max_limit <= 0:
            raise ValueError("max_limit must be a positive integer")
        if min_score is not None and not isinstance(min_score, (int, float)):
            raise ValueError("min_score must be numeric or null")
        self.vector_index = vector_index
        self.graph = graph
        self.embedder = embedder
        self.max_limit = max_limit
        self.min_score = min_score

    def close(self) -> None:
        if self.vector_index is not None:
            self.vector_index.close()
        if self.graph is not None and hasattr(self.graph, "close"):
            self.graph.close()

    @staticmethod
    def _validate_scopes(scopes: Sequence[str] | None) -> list[str] | None:
        if scopes is None:
            return None
        if isinstance(scopes, str) or not all(isinstance(item, str) for item in scopes):
            raise ValueError("scopes must be a sequence of strings or null")
        return list(scopes)

    def retrieve(
        self,
        request: RetrievalRequest,
        *,
        scopes: Sequence[str] | None = None,
    ) -> RetrievalResult:
        if not isinstance(request, RetrievalRequest):
            raise ValueError("request must be a RetrievalRequest")
        if request.mode not in VALID_RETRIEVAL_MODES:
            raise ValueError(f"unsupported retrieval mode: {request.mode}")
        if type(request.limit) is not int or request.limit < 0:
            raise ValueError("retrieval limit must be a non-negative integer")
        if not isinstance(request.query, str):
            raise ValueError("retrieval query must be a string")
        scope_list = self._validate_scopes(
            scopes if scopes is not None else request.scopes
        )
        effective_limit = min(request.limit, self.max_limit)
        query_hash = sha256_text(request.query)
        base = {
            "mode": request.mode,
            "query_sha256": query_hash,
            "limit_requested": request.limit,
            "limit_applied": effective_limit,
        }
        if scope_list is not None:
            base["scopes"] = scope_list
        provenance: list[dict] = []
        passages: list[Passage] = []
        graph_facts: list[GraphFact] = []

        if request.mode == "none":
            provenance.append({
                **base,
                "backend": "none",
                "status": "ok",
                "passage_count": 0,
                "graph_fact_count": 0,
            })
            return RetrievalResult(
                mode=request.mode,
                passages=[],
                graph_facts=[],
                provenance=provenance,
            )

        if effective_limit == 0 or not request.query.strip():
            provenance.append({
                **base,
                "backend": "none",
                "status": "empty_request",
                "reason": "limit_zero" if effective_limit == 0 else "empty_query",
                "passage_count": 0,
                "graph_fact_count": 0,
            })
            return RetrievalResult(
                mode=request.mode,
                passages=[],
                graph_facts=[],
                provenance=provenance,
            )

        if request.mode in {"vector", "hybrid"}:
            vector_passages, vector_provenance = self._retrieve_vector(
                request, base, scope_list, effective_limit
            )
            passages.extend(vector_passages)
            provenance.extend(vector_provenance)

        if request.mode in {"graph", "hybrid"}:
            facts, graph_provenance = self._retrieve_graph(
                request, base, scope_list, effective_limit
            )
            graph_facts.extend(facts)
            provenance.extend(graph_provenance)

        # Deterministic deduplication and ordering even if an adapter repeats items.
        deduped_passages: list[Passage] = []
        seen_passages: set[str] = set()
        for passage in passages:
            if passage.passage_id in seen_passages:
                continue
            seen_passages.add(passage.passage_id)
            deduped_passages.append(passage)
        deduped_passages.sort(
            key=lambda passage: (
                -(passage.score if passage.score is not None else -1.0),
                passage.passage_id,
            )
        )
        deduped_facts: list[GraphFact] = []
        seen_facts: set[tuple[str, str, str]] = set()
        for fact in graph_facts:
            identity = (fact.subject, fact.predicate, fact.object)
            if identity in seen_facts:
                continue
            seen_facts.add(identity)
            deduped_facts.append(fact)
        deduped_facts.sort(key=lambda fact: (fact.subject, fact.predicate, fact.object))

        return RetrievalResult(
            mode=request.mode,
            passages=deduped_passages[:effective_limit],
            graph_facts=deduped_facts[:effective_limit],
            provenance=provenance,
        )

    def _retrieve_vector(
        self,
        request: RetrievalRequest,
        base: dict,
        scopes: list[str] | None,
        limit: int,
    ) -> tuple[list[Passage], list[dict]]:
        if self.vector_index is None or self.embedder is None:
            return [], [{
                **base,
                "backend": "vector-index",
                "status": "unavailable",
                "reason": "vector backend not configured",
                "passage_count": 0,
            }]
        try:
            if not self.vector_index.has_index():
                metadata: dict = {}
                hits = []
            else:
                metadata = self.vector_index.metadata()
                hits = self.vector_index.search_text(
                    request.query,
                    self.embedder,
                    limit=limit,
                    scopes=scopes,
                    min_score=self.min_score,
                )
        except Exception as exc:  # noqa: BLE001 - report sanitized backend failure
            return [], [{
                **base,
                "backend": "vector-index",
                "status": "error",
                "error_type": type(exc).__name__,
                "passage_count": 0,
            }]

        provenance: list[dict] = [{
            **base,
            "backend": "vector-index",
            "status": "ok",
            "embedding_model": metadata.get("embedding_model"),
            "embedding_dimension": metadata.get("embedding_dimension"),
            "embedding_version": metadata.get("embedding_version"),
            "index_version": metadata.get("index_version"),
            "hit_count": len(hits),
        }]
        passages: list[Passage] = []
        for rank, hit in enumerate(hits, 1):
            passages.append(Passage(
                passage_id=hit.chunk_id,
                text=hit.text,
                source_id=hit.source_id,
                source_version=hit.source_version,
                score=hit.score,
                evidence_ids=list(hit.evidence_ids),
            ))
            provenance.append({
                "backend": "vector-index",
                "kind": "passage",
                "rank": rank,
                "passage_id": hit.chunk_id,
                "document_id": hit.document_id,
                "chunk_index": hit.chunk_index,
                "title": hit.title,
                "source_type": hit.source_type,
                "source_id": hit.source_id,
                "source_version": hit.source_version,
                "retrieved_at": hit.retrieved_at,
                "allowed_scopes": list(hit.allowed_scopes),
                "source_refs": list(hit.source_refs),
                "evidence_ids": list(hit.evidence_ids),
                "content_sha256": hit.content_sha256,
                "chunking_version": hit.chunking_version,
                "license": hit.license,
                "attribution": hit.attribution,
                "score": hit.score,
                "query_sha256": base["query_sha256"],
            })
        return passages, provenance

    def _retrieve_graph(
        self,
        request: RetrievalRequest,
        base: dict,
        scopes: list[str] | None,
        limit: int,
    ) -> tuple[list[GraphFact], list[dict]]:
        if self.graph is None:
            return [], [{
                **base,
                "backend": "knowledge-graph",
                "status": "unavailable",
                "reason": "graph backend not configured",
                "graph_fact_count": 0,
            }]
        backend_name = getattr(self.graph, "backend_name", "knowledge-graph")
        try:
            facts = self.graph.query_facts(
                request.query,
                scopes=scopes,
                case_id=request.case_id,
                limit=limit,
            )
        except Exception as exc:  # noqa: BLE001 - report sanitized backend failure
            return [], [{
                **base,
                "backend": backend_name,
                "status": "error",
                "error_type": type(exc).__name__,
                "graph_fact_count": 0,
            }]

        provenance: list[dict] = [{
            **base,
            "backend": backend_name,
            "status": "ok",
            "fact_count": len(facts),
        }]
        for rank, fact in enumerate(facts, 1):
            provenance.append({
                "backend": backend_name,
                "kind": "graph_fact",
                "rank": rank,
                "subject": fact.subject,
                "predicate": fact.predicate,
                "object": fact.object,
                "source_refs": list(fact.source_refs),
                "evidence_ids": list(fact.evidence_ids),
                "query_sha256": base["query_sha256"],
            })
        return list(facts), provenance


__all__ = [
    "DEFAULT_RETRIEVAL_MAX_LIMIT",
    "LocalRetrievalService",
    "VALID_RETRIEVAL_MODES",
]
