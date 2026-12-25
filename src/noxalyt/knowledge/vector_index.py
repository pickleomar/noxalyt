"""Local SQLite + NumPy vector index for approved knowledge chunks.

The index deliberately lives in its own logical store under
``data/local/knowledge/`` rather than in the case database. Embeddings are
stored as compact float32 BLOBs and scored with cosine similarity in NumPy;
the adapter boundary can be replaced later if the corpus grows.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, Sequence

import numpy as np

from noxalyt.knowledge.embedding import EmbeddingProvider
from noxalyt.knowledge.models import KnowledgeCorpus, KnowledgeValidationError
from noxalyt.knowledge.redaction import redact_text
from noxalyt.paths import LOCAL_DATA

SCHEMA_VERSION = "1"
DEFAULT_INDEX_VERSION = "knowledge-index-v1"
DEFAULT_MAX_SEARCH_LIMIT = 20
DEFAULT_INDEX_PATH = LOCAL_DATA / "knowledge" / "index.sqlite3"

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS index_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS documents (
        document_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_id TEXT NOT NULL,
        source_version TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        allowed_scopes TEXT NOT NULL,
        source_refs TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        license TEXT,
        attribution TEXT,
        evidence_ids TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chunks (
        chunk_id TEXT PRIMARY KEY,
        document_id TEXT NOT NULL REFERENCES documents(document_id) ON DELETE CASCADE,
        chunk_index INTEGER NOT NULL,
        title TEXT NOT NULL,
        text TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_id TEXT NOT NULL,
        source_version TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        allowed_scopes TEXT NOT NULL,
        source_refs TEXT NOT NULL,
        evidence_ids TEXT NOT NULL,
        chunking_version TEXT NOT NULL,
        license TEXT,
        attribution TEXT,
        embedding BLOB NOT NULL,
        embedding_dimension INTEGER NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS chunks_document ON chunks(document_id, chunk_index)",
)


class VectorIndexError(RuntimeError):
    """Raised when the vector index cannot be built, opened, or queried."""


def _json_list(values: Sequence[str]) -> str:
    return json.dumps(list(values), ensure_ascii=True, separators=(",", ":"))


def _load_json_list(value: str) -> tuple[str, ...]:
    parsed = json.loads(value)
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise VectorIndexError("corrupt list metadata in vector index")
    return tuple(parsed)


def _validate_embedding(vector: Sequence[float], dimension: int, *, label: str) -> np.ndarray:
    array = np.asarray(vector, dtype=np.float32)
    if array.ndim != 1:
        raise VectorIndexError(f"{label} embedding must be one-dimensional")
    if array.shape[0] != dimension:
        raise VectorIndexError(
            f"{label} embedding dimension mismatch: expected {dimension}, got {array.shape[0]}"
        )
    if not np.all(np.isfinite(array)):
        raise VectorIndexError(f"{label} embedding contains non-finite values")
    return array


def _normalise_rows(matrix: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    safe = np.where(norms == 0.0, 1.0, norms)
    return matrix / safe


@dataclass(frozen=True)
class VectorSearchHit:
    """One scored passage with full source and integrity provenance."""

    chunk_id: str
    document_id: str
    chunk_index: int
    title: str
    text: str
    score: float
    source_type: str
    source_id: str
    source_version: str
    retrieved_at: str
    allowed_scopes: tuple[str, ...]
    source_refs: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    chunking_version: str
    content_sha256: str
    license: str | None = None
    attribution: str | None = None


class VectorIndex:
    """Persistent local vector index behind the Phase 2 retrieval boundary."""

    def __init__(
        self,
        path: str | Path = DEFAULT_INDEX_PATH,
        *,
        max_limit: int = DEFAULT_MAX_SEARCH_LIMIT,
    ) -> None:
        if type(max_limit) is not int or max_limit <= 0:
            raise ValueError("max_limit must be a positive integer")
        self.path = str(path)
        self.max_limit = max_limit
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        with self._conn:
            for statement in _SCHEMA:
                self._conn.execute(statement)
            current = self._meta("schema_version")
            if current is None:
                self._set_meta("schema_version", SCHEMA_VERSION)
            elif current != SCHEMA_VERSION:
                raise VectorIndexError(
                    f"unsupported vector index schema version: {current}"
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "VectorIndex":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _meta(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM index_meta WHERE key = ?", (key,)
        ).fetchone()
        return None if row is None else row["value"]

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO index_meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def metadata(self) -> dict[str, Any]:
        """Return typed index metadata plus document/chunk counts."""
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM index_meta").fetchall()
        raw = {row["key"]: row["value"] for row in rows}
        result: dict[str, Any] = dict(raw)
        for key in (
            "embedding_dimension",
            "document_count",
            "chunk_count",
        ):
            if key in result and result[key] != "":
                try:
                    result[key] = int(result[key])
                except ValueError as exc:
                    raise VectorIndexError(f"invalid integer metadata {key}") from exc
        return result

    def _validate_indexable_corpus(self, corpus: KnowledgeCorpus) -> None:
        if not isinstance(corpus, KnowledgeCorpus):
            raise KnowledgeValidationError("corpus must be a KnowledgeCorpus")
        if not corpus.chunks:
            raise KnowledgeValidationError("cannot index a corpus with no chunks")
        seen: set[str] = set()
        for chunk in corpus.chunks:
            if chunk.chunk_id in seen:
                raise KnowledgeValidationError(f"duplicate chunk_id: {chunk.chunk_id}")
            seen.add(chunk.chunk_id)
            if redact_text(chunk.title).text != chunk.title:
                raise KnowledgeValidationError(
                    f"refusing to index secret-like title in {chunk.chunk_id}"
                )
            if redact_text(chunk.text).text != chunk.text:
                raise KnowledgeValidationError(
                    f"refusing to index secret-like content in {chunk.chunk_id}"
                )

    def build(
        self,
        corpus: KnowledgeCorpus,
        embedder: EmbeddingProvider,
        *,
        index_version: str = DEFAULT_INDEX_VERSION,
        built_at: str | None = None,
    ) -> dict[str, Any]:
        """Embed and replace index contents deterministically for one corpus."""
        self._validate_indexable_corpus(corpus)
        if not isinstance(index_version, str) or not index_version.strip():
            raise ValueError("index_version must be a non-empty string")
        if not hasattr(embedder, "embed"):
            raise TypeError("embedder must implement embed(texts)")

        model_name = getattr(embedder, "model_name", None)
        embedding_version = getattr(embedder, "version", None)
        declared_dimension = getattr(embedder, "dimension", None)
        if not isinstance(model_name, str) or not model_name.strip():
            raise ValueError("embedder must expose a non-empty model_name")
        if not isinstance(embedding_version, str) or not embedding_version.strip():
            raise ValueError("embedder must expose a non-empty version")
        if type(declared_dimension) is not int or declared_dimension <= 0:
            raise ValueError("embedder must expose a positive integer dimension")

        ordered_chunks = tuple(sorted(corpus.chunks, key=lambda chunk: chunk.chunk_id))
        vectors = embedder.embed([chunk.text for chunk in ordered_chunks])
        if len(vectors) != len(ordered_chunks):
            raise VectorIndexError(
                f"embedding returned {len(vectors)} vectors for {len(ordered_chunks)} chunks"
            )
        arrays = [
            _validate_embedding(vector, declared_dimension, label=f"chunk {chunk.chunk_id}")
            for chunk, vector in zip(ordered_chunks, vectors)
        ]
        total = sum(len(array.tobytes()) for array in arrays)
        digest = hashlib.sha256()
        digest.update(index_version.encode("utf-8"))
        digest.update(corpus.manifest.source_snapshot_sha256.encode("utf-8"))
        digest.update(corpus.manifest.chunking_version.encode("utf-8"))
        digest.update(model_name.encode("utf-8"))
        digest.update(embedding_version.encode("utf-8"))
        for chunk, array in zip(ordered_chunks, arrays):
            digest.update(chunk.chunk_id.encode("utf-8"))
            digest.update(chunk.content_sha256.encode("utf-8"))
            digest.update(array.tobytes())
        index_checksum = digest.hexdigest()
        timestamp = built_at or datetime.now(timezone.utc).isoformat()

        meta = {
            "schema_version": SCHEMA_VERSION,
            "index_version": index_version.strip(),
            "ingestion_run_id": corpus.manifest.ingestion_run_id,
            "source_snapshot_sha256": corpus.manifest.source_snapshot_sha256,
            "chunking_version": corpus.manifest.chunking_version,
            "embedding_model": model_name.strip(),
            "embedding_dimension": str(declared_dimension),
            "embedding_version": embedding_version.strip(),
            "document_count": str(len(corpus.documents)),
            "chunk_count": str(len(ordered_chunks)),
            "built_at": timestamp,
            "index_checksum": index_checksum,
            "embedding_bytes": str(total),
        }

        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM chunks")
                self._conn.execute("DELETE FROM documents")
                self._conn.execute("DELETE FROM index_meta")
                for document in corpus.documents:
                    self._conn.execute(
                        """
                        INSERT INTO documents(
                            document_id, title, source_type, source_id, source_version,
                            retrieved_at, allowed_scopes, source_refs, content_sha256,
                            license, attribution, evidence_ids
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            document.document_id,
                            document.title,
                            document.source_type,
                            document.source_id,
                            document.source_version,
                            document.retrieved_at,
                            _json_list(document.allowed_scopes),
                            _json_list(document.source_refs),
                            document.content_sha256,
                            document.license,
                            document.attribution,
                            _json_list(document.evidence_ids),
                        ),
                    )
                for chunk, array in zip(ordered_chunks, arrays):
                    self._conn.execute(
                        """
                        INSERT INTO chunks(
                            chunk_id, document_id, chunk_index, title, text,
                            content_sha256, source_type, source_id, source_version,
                            retrieved_at, allowed_scopes, source_refs, evidence_ids,
                            chunking_version, license, attribution, embedding,
                            embedding_dimension
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            chunk.chunk_id,
                            chunk.document_id,
                            chunk.chunk_index,
                            chunk.title,
                            chunk.text,
                            chunk.content_sha256,
                            chunk.source_type,
                            chunk.source_id,
                            chunk.source_version,
                            chunk.retrieved_at,
                            _json_list(chunk.allowed_scopes),
                            _json_list(chunk.source_refs),
                            _json_list(chunk.evidence_ids),
                            chunk.chunking_version,
                            chunk.license,
                            chunk.attribution,
                            array.tobytes(order="C"),
                            declared_dimension,
                        ),
                    )
                for key, value in meta.items():
                    self._set_meta(key, value)
        return self.metadata()

    def has_index(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT count(*) AS count FROM chunks").fetchone()
        return bool(row["count"])

    def search(
        self,
        query_embedding: Sequence[float],
        *,
        limit: int = 5,
        scopes: Sequence[str] | None = None,
        min_score: float | None = None,
    ) -> list[VectorSearchHit]:
        """Return top-k scoped passages ordered by cosine score then chunk ID."""
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        if min_score is not None and not isinstance(min_score, (int, float)):
            raise ValueError("min_score must be numeric or null")
        if scopes is not None and (
            isinstance(scopes, str)
            or not all(isinstance(scope, str) for scope in scopes)
        ):
            raise ValueError("scopes must be a sequence of strings or null")
        effective_limit = min(limit, self.max_limit)

        with self._lock:
            meta = self.metadata()
            if not self.has_index():
                return []
            rows = self._conn.execute(
                """
                SELECT chunk_id, document_id, chunk_index, title, text, content_sha256,
                       source_type, source_id, source_version, retrieved_at,
                       allowed_scopes, source_refs, evidence_ids, chunking_version,
                       license, attribution, embedding, embedding_dimension
                FROM chunks
                ORDER BY chunk_id
                """
            ).fetchall()
        dimension = meta.get("embedding_dimension")
        if type(dimension) is not int or dimension <= 0:
            raise VectorIndexError("index metadata is missing embedding_dimension")
        query = _validate_embedding(query_embedding, dimension, label="query")
        if np.linalg.norm(query) == 0.0:
            return []

        scope_set = set(scopes or ())
        candidates: list[sqlite3.Row] = []
        vectors: list[np.ndarray] = []
        for row in rows:
            allowed_scopes = _load_json_list(row["allowed_scopes"])
            if scope_set and not scope_set.intersection(allowed_scopes):
                continue
            if row["embedding_dimension"] != dimension:
                raise VectorIndexError(
                    f"chunk {row['chunk_id']} embedding dimension does not match index metadata"
                )
            vector = np.frombuffer(row["embedding"], dtype=np.float32)
            if vector.shape[0] != dimension:
                raise VectorIndexError(f"corrupt embedding for chunk {row['chunk_id']}")
            candidates.append(row)
            vectors.append(vector)
        if not candidates:
            return []

        matrix = np.vstack(vectors).astype(np.float32, copy=False)
        norm_matrix = _normalise_rows(matrix)
        query_unit = query / float(np.linalg.norm(query))
        scores = np.matmul(norm_matrix, query_unit.astype(np.float32))
        ranked = sorted(
            zip(candidates, scores),
            key=lambda item: (-float(item[1]), item[0]["chunk_id"]),
        )
        hits: list[VectorSearchHit] = []
        for row, score_value in ranked:
            score = float(score_value)
            if min_score is not None and score < float(min_score):
                continue
            hits.append(VectorSearchHit(
                chunk_id=row["chunk_id"],
                document_id=row["document_id"],
                chunk_index=row["chunk_index"],
                title=row["title"],
                text=row["text"],
                score=score,
                source_type=row["source_type"],
                source_id=row["source_id"],
                source_version=row["source_version"],
                retrieved_at=row["retrieved_at"],
                allowed_scopes=_load_json_list(row["allowed_scopes"]),
                source_refs=_load_json_list(row["source_refs"]),
                evidence_ids=_load_json_list(row["evidence_ids"]),
                chunking_version=row["chunking_version"],
                content_sha256=row["content_sha256"],
                license=row["license"],
                attribution=row["attribution"],
            ))
            if len(hits) >= effective_limit:
                break
        return hits

    def search_text(
        self,
        query_text: str,
        embedder: EmbeddingProvider,
        *,
        limit: int = 5,
        scopes: Sequence[str] | None = None,
        min_score: float | None = None,
    ) -> list[VectorSearchHit]:
        """Embed a query locally and search the index."""
        if not isinstance(query_text, str):
            raise TypeError("query_text must be a string")
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if not query_text.strip():
            return []
        if not self.has_index() or limit == 0:
            return []
        vectors = embedder.embed([query_text])
        if len(vectors) != 1:
            raise VectorIndexError("embedding provider must return one query vector")
        return self.search(
            vectors[0],
            limit=limit,
            scopes=scopes,
            min_score=min_score,
        )


def build_vector_index(
    corpus: KnowledgeCorpus,
    embedder: EmbeddingProvider,
    path: str | Path = DEFAULT_INDEX_PATH,
    *,
    index_version: str = DEFAULT_INDEX_VERSION,
    built_at: str | None = None,
    max_limit: int = DEFAULT_MAX_SEARCH_LIMIT,
) -> VectorIndex:
    """Build a persistent index and return the open adapter."""
    index = VectorIndex(path, max_limit=max_limit)
    try:
        index.build(
            corpus,
            embedder,
            index_version=index_version,
            built_at=built_at,
        )
    except Exception:
        index.close()
        raise
    return index


__all__ = [
    "DEFAULT_INDEX_PATH",
    "DEFAULT_INDEX_VERSION",
    "DEFAULT_MAX_SEARCH_LIMIT",
    "SCHEMA_VERSION",
    "VectorIndex",
    "VectorIndexError",
    "VectorSearchHit",
    "build_vector_index",
]
