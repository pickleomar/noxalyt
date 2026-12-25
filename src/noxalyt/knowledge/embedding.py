"""Local embedding adapter for approved knowledge chunks.

The default provider uses ``fastembed`` with ``BAAI/bge-small-en-v1.5`` (384
dimensional ONNX embeddings). Imports are lazy so tests and deployments that
only use ingestion or a fake provider do not need the retrieval dependency
installed or a model cache available.
"""

from dataclasses import dataclass
from typing import Protocol, Sequence

DEFAULT_EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_EMBEDDING_VERSION = "1"
DEFAULT_EMBEDDING_DIMENSION = 384


class EmbeddingError(RuntimeError):
    """Raised when an embedding provider cannot produce valid vectors."""


class EmbeddingProvider(Protocol):
    """Small boundary shared by the real and test embedding providers."""

    model_name: str
    dimension: int
    version: str

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Return one dense vector per input text, in input order."""
        ...


@dataclass(frozen=True)
class EmbeddingMetadata:
    """Versioned embedding provenance recorded in index metadata."""

    model_name: str
    dimension: int
    version: str


class FastEmbedEmbeddingProvider:
    """Deterministic local ONNX embedding provider backed by ``fastembed``."""

    def __init__(
        self,
        model_name: str = DEFAULT_EMBEDDING_MODEL,
        *,
        dimension: int | None = None,
        version: str = DEFAULT_EMBEDDING_VERSION,
        cache_dir: str | None = None,
        local_files_only: bool = False,
        threads: int | None = None,
    ) -> None:
        if not isinstance(model_name, str) or not model_name.strip():
            raise ValueError("embedding model name must be a non-empty string")
        if not isinstance(version, str) or not version.strip():
            raise ValueError("embedding version must be a non-empty string")
        if dimension is not None and (type(dimension) is not int or dimension <= 0):
            raise ValueError("embedding dimension must be a positive integer or null")
        if threads is not None and (type(threads) is not int or threads <= 0):
            raise ValueError("threads must be a positive integer or null")

        try:
            from fastembed import TextEmbedding
        except ImportError as exc:  # pragma: no cover - exercised only without dependency
            raise EmbeddingError(
                "fastembed is required for local embeddings; install requirements-retrieval.txt"
            ) from exc

        self.model_name = model_name.strip()
        self.version = version.strip()
        self.cache_dir = cache_dir
        self.local_files_only = bool(local_files_only)
        self._embedder = TextEmbedding(
            model_name=self.model_name,
            cache_dir=cache_dir,
            threads=threads,
            local_files_only=self.local_files_only,
        )
        self.dimension = dimension or self._supported_dimension(
            TextEmbedding, self.model_name
        )
        if not self.dimension:
            raise EmbeddingError(
                f"could not determine embedding dimension for model: {self.model_name}"
            )

    @staticmethod
    def _supported_dimension(embedding_class, model_name: str) -> int | None:
        try:
            for item in embedding_class.list_supported_models():
                if item.get("model") == model_name:
                    dim = item.get("dim")
                    return int(dim) if isinstance(dim, int) and dim > 0 else None
        except Exception:  # pragma: no cover - defensive around optional dependency
            return None
        return None

    @property
    def metadata(self) -> EmbeddingMetadata:
        return EmbeddingMetadata(
            model_name=self.model_name,
            dimension=self.dimension,
            version=self.version,
        )

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        if isinstance(texts, str):
            raise TypeError("embed expects a sequence of texts, not a single string")
        cleaned = list(texts)
        if not cleaned:
            return []
        if not all(isinstance(text, str) for text in cleaned):
            raise TypeError("embed only accepts string inputs")
        try:
            vectors = list(self._embedder.embed(cleaned))
        except Exception as exc:  # pragma: no cover - backend-specific failures
            raise EmbeddingError(f"local embedding failed: {type(exc).__name__}") from exc
        if len(vectors) != len(cleaned):
            raise EmbeddingError(
                f"embedding provider returned {len(vectors)} vectors for {len(cleaned)} inputs"
            )
        result: list[list[float]] = []
        for vector in vectors:
            values = [float(value) for value in vector]
            if len(values) != self.dimension:
                raise EmbeddingError(
                    f"embedding dimension mismatch: expected {self.dimension}, got {len(values)}"
                )
            result.append(values)
        return result


__all__ = [
    "DEFAULT_EMBEDDING_DIMENSION",
    "DEFAULT_EMBEDDING_MODEL",
    "DEFAULT_EMBEDDING_VERSION",
    "EmbeddingError",
    "EmbeddingMetadata",
    "EmbeddingProvider",
    "FastEmbedEmbeddingProvider",
]
