"""Build a deterministic knowledge corpus and ingestion manifest."""

from datetime import datetime, timezone
import json
from pathlib import Path

from noxalyt.knowledge.chunking import DEFAULT_MAX_CHARS, chunk_document
from noxalyt.knowledge.models import (
    CHUNKING_VERSION,
    IngestionManifest,
    KnowledgeChunk,
    KnowledgeCorpus,
    KnowledgeDocument,
    KnowledgeValidationError,
    sha256_text,
    validate_document,
)
from noxalyt.knowledge.sources import load_source_directory


def _document_payload(document: KnowledgeDocument) -> dict:
    return {
        "document_id": document.document_id,
        "title": document.title,
        "source_type": document.source_type,
        "source_id": document.source_id,
        "source_version": document.source_version,
        "retrieved_at": document.retrieved_at,
        "review_status": document.review_status,
        "allowed_scopes": list(document.allowed_scopes),
        "source_refs": list(document.source_refs),
        "content": document.content,
        "content_sha256": document.content_sha256,
        "license": document.license,
        "attribution": document.attribution,
        "evidence_ids": list(document.evidence_ids),
    }


def build_corpus(
    documents: list[KnowledgeDocument] | tuple[KnowledgeDocument, ...],
    *,
    redaction_count: int = 0,
    created_at: str | None = None,
    chunking_version: str = CHUNKING_VERSION,
    max_chars: int = DEFAULT_MAX_CHARS,
    embedding_model: str | None = None,
    embedding_dimension: int | None = None,
    embedding_version: str | None = None,
    index_version: str | None = None,
) -> KnowledgeCorpus:
    """Validate documents, chunk deterministically, and build provenance."""
    if type(redaction_count) is not int or redaction_count < 0:
        raise KnowledgeValidationError("redaction_count must be a non-negative integer")
    if embedding_dimension is not None and (
        type(embedding_dimension) is not int or embedding_dimension <= 0
    ):
        raise KnowledgeValidationError("embedding_dimension must be a positive integer or null")

    ordered_documents = tuple(sorted(documents, key=lambda document: document.document_id))
    if not ordered_documents:
        raise KnowledgeValidationError("no approved knowledge documents found")
    seen_ids: set[str] = set()
    for document in ordered_documents:
        validate_document(document, require_approved=True)
        if document.document_id in seen_ids:
            raise KnowledgeValidationError(f"duplicate document_id: {document.document_id}")
        seen_ids.add(document.document_id)

    chunks: list[KnowledgeChunk] = []
    for document in ordered_documents:
        chunks.extend(chunk_document(
            document,
            max_chars=max_chars,
            chunking_version=chunking_version,
        ))

    snapshot_payload = [_document_payload(document) for document in ordered_documents]
    snapshot_sha256 = sha256_text(json.dumps(
        snapshot_payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ))
    manifest = IngestionManifest(
        ingestion_run_id=f"ingest-{snapshot_sha256[:16]}",
        created_at=created_at or datetime.now(timezone.utc).isoformat(),
        source_snapshot_sha256=snapshot_sha256,
        chunking_version=chunking_version,
        embedding_model=embedding_model,
        embedding_dimension=embedding_dimension,
        embedding_version=embedding_version,
        index_version=index_version,
        document_count=len(ordered_documents),
        chunk_count=len(chunks),
        redaction_count=redaction_count,
        redaction_applied=redaction_count > 0,
        document_ids=tuple(document.document_id for document in ordered_documents),
    )
    return KnowledgeCorpus(
        documents=ordered_documents,
        chunks=tuple(chunks),
        manifest=manifest,
    )


def ingest_directory(
    source_dir: str | Path,
    *,
    created_at: str | None = None,
    chunking_version: str = CHUNKING_VERSION,
    max_chars: int = DEFAULT_MAX_CHARS,
    embedding_model: str | None = None,
    embedding_dimension: int | None = None,
    embedding_version: str | None = None,
    index_version: str | None = None,
) -> KnowledgeCorpus:
    """Load approved local source snapshots and build a deterministic corpus.
    1. Go inside the knowledge directory and collect the approved documents.
2. Organize those documents into a collection ready for processing."""
    documents, redaction_count = load_source_directory(source_dir)
    return build_corpus(
        documents,
        redaction_count=redaction_count,
        created_at=created_at,
        chunking_version=chunking_version,
        max_chars=max_chars,
        embedding_model=embedding_model,
        embedding_dimension=embedding_dimension,
        embedding_version=embedding_version,
        index_version=index_version,
    )
