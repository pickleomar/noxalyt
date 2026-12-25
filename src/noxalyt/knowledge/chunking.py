"""Deterministic passage chunking with stable provenance-bearing IDs."""

import re

from noxalyt.knowledge.models import (
    CHUNKING_VERSION,
    KnowledgeChunk,
    KnowledgeDocument,
    sha256_text,
    validate_document,
)

DEFAULT_MAX_CHARS = 800
MIN_CHUNK_CHARS = 50


def _split_long_paragraph(paragraph: str, max_chars: int) -> list[str]:
    sentences = [
        part.strip()
        for part in re.split(r"(?<=[.!?])\s+", paragraph)
        if part.strip()
    ]
    pieces: list[str] = []
    current = ""
    for sentence in sentences:
        if len(sentence) > max_chars:
            if current:
                pieces.append(current)
                current = ""
            for start in range(0, len(sentence), max_chars):
                piece = sentence[start:start + max_chars].strip()
                if piece:
                    pieces.append(piece)
            continue
        candidate = f"{current} {sentence}".strip() if current else sentence
        if len(candidate) > max_chars and current:
            pieces.append(current)
            current = sentence
        else:
            current = candidate
    if current:
        pieces.append(current)
    return pieces


def chunk_text(text: str, *, max_chars: int = DEFAULT_MAX_CHARS) -> list[str]:
    """Split text into deterministic paragraph/sentence chunks."""
    if max_chars < MIN_CHUNK_CHARS:
        raise ValueError(f"max_chars must be at least {MIN_CHUNK_CHARS}")
    if not isinstance(text, str):
        raise TypeError("chunk_text expects a string")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        return []
    paragraphs = [
        paragraph.strip()
        for paragraph in re.split(r"\n\s*\n", normalized)
        if paragraph.strip()
    ]
    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        if len(paragraph) > max_chars:
            if current:
                chunks.append(current)
                current = ""
            chunks.extend(_split_long_paragraph(paragraph, max_chars))
            continue
        candidate = f"{current}\n\n{paragraph}" if current else paragraph
        if len(candidate) > max_chars and current:
            chunks.append(current)
            current = paragraph
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def chunk_document(
    document: KnowledgeDocument,
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    chunking_version: str = CHUNKING_VERSION,
) -> tuple[KnowledgeChunk, ...]:
    """Create reproducible chunks and IDs for one approved document."""
    validate_document(document, require_approved=True)
    chunks: list[KnowledgeChunk] = []
    for index, text in enumerate(chunk_text(document.content, max_chars=max_chars)):
        text_hash = sha256_text(text)
        chunk_id = (
            f"{document.document_id}:{chunking_version}:{index:04d}:{text_hash[:12]}"
        )
        chunks.append(KnowledgeChunk(
            chunk_id=chunk_id,
            document_id=document.document_id,
            chunk_index=index,
            title=document.title,
            text=text,
            content_sha256=text_hash,
            source_type=document.source_type,
            source_id=document.source_id,
            source_version=document.source_version,
            retrieved_at=document.retrieved_at,
            allowed_scopes=document.allowed_scopes,
            source_refs=document.source_refs,
            evidence_ids=document.evidence_ids,
            chunking_version=chunking_version,
            license=document.license,
            attribution=document.attribution,
        ))
    return tuple(chunks)
