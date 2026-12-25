"""Environment-driven construction of the Phase 2 retrieval adapter."""

import os
from pathlib import Path

from noxalyt.knowledge.embedding import (
    DEFAULT_EMBEDDING_MODEL,
    FastEmbedEmbeddingProvider,
)
from noxalyt.knowledge.graph import Neo4jKnowledgeGraph
from noxalyt.knowledge.vector_index import DEFAULT_INDEX_PATH, VectorIndex
from noxalyt.retrieval.real import LocalRetrievalService


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def create_retrieval_service_from_env() -> LocalRetrievalService:
    """Create the local retrieval service from explicit environment settings.

    Required for vector modes:
      NOXALYT_KNOWLEDGE_INDEX (default: data/local/knowledge/index.sqlite3)

    Optional:
      NOXALYT_EMBEDDING_MODEL (default: BAAI/bge-small-en-v1.5)
      NOXALYT_EMBEDDING_CACHE
      NOXALYT_EMBEDDING_LOCAL_FILES_ONLY
      NOXALYT_NEO4J_URI / NOXALYT_NEO4J_USER / NOXALYT_NEO4J_PASSWORD
      NOXALYT_RETRIEVAL_MAX_LIMIT / NOXALYT_RETRIEVAL_MIN_SCORE
    """
    index_path = Path(os.environ.get("NOXALYT_KNOWLEDGE_INDEX", str(DEFAULT_INDEX_PATH)))
    if not index_path.is_file():
        raise RuntimeError(
            "knowledge vector index not found; build it before enabling the local retrieval backend: "
            f"{index_path}"
        )
    max_limit_raw = os.environ.get("NOXALYT_RETRIEVAL_MAX_LIMIT")
    max_limit = int(max_limit_raw) if max_limit_raw else 20
    min_score_raw = os.environ.get("NOXALYT_RETRIEVAL_MIN_SCORE")
    min_score = float(min_score_raw) if min_score_raw else None
    embedder = FastEmbedEmbeddingProvider(
        model_name=os.environ.get("NOXALYT_EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL),
        cache_dir=os.environ.get("NOXALYT_EMBEDDING_CACHE") or None,
        local_files_only=_truthy(os.environ.get("NOXALYT_EMBEDDING_LOCAL_FILES_ONLY")),
    )
    vector_index = VectorIndex(index_path, max_limit=max_limit)
    graph = None
    neo4j_uri = os.environ.get("NOXALYT_NEO4J_URI")
    if neo4j_uri:
        graph = Neo4jKnowledgeGraph(
            neo4j_uri,
            os.environ.get("NOXALYT_NEO4J_USER", "neo4j"),
            os.environ.get("NOXALYT_NEO4J_PASSWORD", "noxalyt-local-dev"),
            database=os.environ.get("NOXALYT_NEO4J_DATABASE", "neo4j"),
            max_limit=max_limit,
        )
    return LocalRetrievalService(
        vector_index=vector_index,
        graph=graph,
        embedder=embedder,
        max_limit=max_limit,
        min_score=min_score,
    )


__all__ = ["create_retrieval_service_from_env"]
