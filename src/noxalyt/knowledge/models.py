"""Approved knowledge document, chunk, and ingestion manifest models."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import re

ALLOWED_SOURCE_TYPES = frozenset({
    "runbook",
    "mitre_attack",
    "cwe",
    "cve",
    "threat_intel",
    "owasp",
})
ALLOWED_REVIEW_STATUSES = frozenset({"approved", "draft", "deprecated"})
CHUNKING_VERSION = "knowledge-chunk-v1"

_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._:-]{2,127}$")
_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,63}$")
_SCOPE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
_EVIDENCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class KnowledgeValidationError(ValueError):
    """Raised when knowledge metadata or content violates the Phase 2 schema."""


def sha256_text(text: str) -> str:
    """Return the lowercase SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class KnowledgeDocument:
    """One approved source document after redaction and validation."""

    document_id: str
    title: str
    source_type: str
    source_id: str
    source_version: str
    retrieved_at: str
    review_status: str
    allowed_scopes: tuple[str, ...]
    source_refs: tuple[str, ...]
    content: str
    content_sha256: str
    license: str | None = None
    attribution: str | None = None
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class KnowledgeChunk:
    """A deterministic, provenance-preserving passage from a document."""

    chunk_id: str
    document_id: str
    chunk_index: int
    title: str
    text: str
    content_sha256: str
    source_type: str
    source_id: str
    source_version: str
    retrieved_at: str
    allowed_scopes: tuple[str, ...]
    source_refs: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    chunking_version: str
    license: str | None = None
    attribution: str | None = None


@dataclass(frozen=True)
class IngestionManifest:
    """Versioned metadata for a reproducible knowledge ingestion run."""

    ingestion_run_id: str
    created_at: str
    source_snapshot_sha256: str
    chunking_version: str
    embedding_model: str | None
    embedding_dimension: int | None
    embedding_version: str | None
    index_version: str | None
    document_count: int
    chunk_count: int
    redaction_count: int
    redaction_applied: bool
    document_ids: tuple[str, ...]


@dataclass(frozen=True)
class KnowledgeCorpus:
    """Validated documents, deterministic chunks, and ingestion provenance."""

    documents: tuple[KnowledgeDocument, ...]
    chunks: tuple[KnowledgeChunk, ...]
    manifest: IngestionManifest


def _require_text(value, name: str, *, max_length: int = 500) -> str:
    if not isinstance(value, str) or not value.strip():
        raise KnowledgeValidationError(f"{name} must be a non-empty string")
    if len(value) > max_length:
        raise KnowledgeValidationError(f"{name} exceeds {max_length} characters")
    return value


def _require_tuple_of_text(value, name: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise KnowledgeValidationError(f"{name} must be a list or tuple of strings")
    if not value and not allow_empty:
        raise KnowledgeValidationError(f"{name} must not be empty")
    items = []
    for item in value:
        items.append(_require_text(item, name, max_length=500))
    return tuple(items)


def _validate_utc_timestamp(value: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise KnowledgeValidationError("retrieved_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise KnowledgeValidationError("retrieved_at must include a UTC offset")


def validate_document(document: KnowledgeDocument, *, require_approved: bool = True) -> None:
    """Validate one document against the frozen Phase 2 knowledge schema."""
    if not isinstance(document, KnowledgeDocument):
        raise KnowledgeValidationError("document must be a KnowledgeDocument")

    if not isinstance(document.document_id, str) or not _ID_PATTERN.fullmatch(document.document_id):
        raise KnowledgeValidationError("document_id must be a lowercase stable identifier")
    _require_text(document.title, "title", max_length=200)
    if document.source_type not in ALLOWED_SOURCE_TYPES:
        raise KnowledgeValidationError(f"unsupported source_type: {document.source_type}")
    if not isinstance(document.source_id, str) or not _ID_PATTERN.fullmatch(document.source_id):
        raise KnowledgeValidationError("source_id must be a lowercase stable identifier")
    if not isinstance(document.source_version, str) or not _VERSION_PATTERN.fullmatch(document.source_version):
        raise KnowledgeValidationError("source_version must be a short non-empty version string")
    _validate_utc_timestamp(document.retrieved_at)
    if document.review_status not in ALLOWED_REVIEW_STATUSES:
        raise KnowledgeValidationError(f"unsupported review_status: {document.review_status}")
    if require_approved and document.review_status != "approved":
        raise KnowledgeValidationError("only approved knowledge documents can be ingested")

    scopes = _require_tuple_of_text(document.allowed_scopes, "allowed_scopes", allow_empty=False)
    for scope in scopes:
        if not _SCOPE_PATTERN.fullmatch(scope):
            raise KnowledgeValidationError(f"invalid allowed scope: {scope}")

    refs = _require_tuple_of_text(document.source_refs, "source_refs", allow_empty=False)
    for ref in refs:
        if len(ref) > 500:
            raise KnowledgeValidationError("source reference exceeds 500 characters")

    if not isinstance(document.content, str) or not document.content.strip():
        raise KnowledgeValidationError("content must be a non-empty string")
    if document.content_sha256 != sha256_text(document.content):
        raise KnowledgeValidationError("content_sha256 does not match document content")

    if document.license is not None:
        _require_text(document.license, "license", max_length=200)
    if document.attribution is not None:
        _require_text(document.attribution, "attribution", max_length=200)

    for evidence_id in _require_tuple_of_text(document.evidence_ids, "evidence_ids"):
        if not _EVIDENCE_ID_PATTERN.fullmatch(evidence_id):
            raise KnowledgeValidationError(f"invalid evidence_id: {evidence_id}")
