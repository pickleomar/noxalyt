"""Local snapshot source adapters for approved knowledge documents."""

import json
from pathlib import Path

from noxalyt.knowledge.models import (
    ALLOWED_REVIEW_STATUSES,
    ALLOWED_SOURCE_TYPES,
    KnowledgeDocument,
    KnowledgeValidationError,
    sha256_text,
    validate_document,
)
from noxalyt.knowledge.redaction import redact_text

MARKDOWN_SUFFIXES = {".md", ".markdown"}
JSONL_SUFFIXES = {".jsonl"}
JSON_SUFFIXES = {".json"}

_REQUIRED_FIELDS = {
    "document_id",
    "title",
    "source_type",
    "source_id",
    "source_version",
    "retrieved_at",
    "review_status",
    "allowed_scopes",
    "source_refs",
    "content",
}
_OPTIONAL_FIELDS = {"license", "attribution", "evidence_ids"}
_ALLOWED_FIELDS = _REQUIRED_FIELDS | _OPTIONAL_FIELDS


def _fail(origin: str, message: str) -> KnowledgeValidationError:
    return KnowledgeValidationError(f"{origin}: {message}")


def _parse_markdown(path: Path) -> tuple[dict, str]:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        raise _fail(str(path), "Markdown source must start with JSON front matter")
    end = next(
        (index for index in range(1, len(lines)) if lines[index].strip() == "---"),
        None,
    )
    if end is None:
        raise _fail(str(path), "Markdown source front matter is not closed")
    metadata_text = "\n".join(lines[1:end]).strip()
    if not metadata_text:
        raise _fail(str(path), "Markdown source front matter is empty")
    try:
        metadata = json.loads(metadata_text)
    except json.JSONDecodeError as exc:
        raise _fail(str(path), f"invalid front matter JSON: {exc.msg}") from exc
    if not isinstance(metadata, dict):
        raise _fail(str(path), "Markdown source front matter must be a JSON object")
    content = "\n".join(lines[end + 1:]).strip()
    if not content:
        raise _fail(str(path), "Markdown source body is empty")
    return metadata, content


def document_from_mapping(
    metadata: dict,
    content: str | None = None,
    *,
    origin: str = "<memory>",
    apply_redaction: bool = True,
) -> tuple[KnowledgeDocument, int]:
    """Build and validate one document from untrusted local metadata/text."""
    if not isinstance(metadata, dict):
        raise _fail(origin, "document metadata must be a JSON object")
    unknown = set(metadata) - _ALLOWED_FIELDS
    if unknown:
        raise _fail(origin, f"unknown metadata fields: {', '.join(sorted(unknown))}")
    missing = _REQUIRED_FIELDS - set(metadata)
    if content is not None:
        missing = missing - {"content"}
    if missing:
        raise _fail(origin, f"missing metadata fields: {', '.join(sorted(missing))}")

    if content is None:
        content = metadata.get("content")
    if not isinstance(content, str) or not content.strip():
        raise _fail(origin, "content must be a non-empty string")
    title = metadata.get("title")
    if not isinstance(title, str) or not title.strip():
        raise _fail(origin, "title must be a non-empty string")

    source_type = metadata.get("source_type")
    if source_type not in ALLOWED_SOURCE_TYPES:
        raise _fail(origin, f"unsupported source_type: {source_type}")
    review_status = metadata.get("review_status")
    if review_status not in ALLOWED_REVIEW_STATUSES:
        raise _fail(origin, f"unsupported review_status: {review_status}")
    if review_status != "approved":
        raise _fail(origin, "only approved knowledge documents can be ingested")

    def list_field(name: str, *, required: bool) -> tuple[str, ...]:
        if name not in metadata:
            if required:
                raise _fail(origin, f"{name} is required")
            return ()
        value = metadata[name]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise _fail(origin, f"{name} must be a list of strings")
        return tuple(value)

    allowed_scopes = list_field("allowed_scopes", required=True)
    source_refs = list_field("source_refs", required=True)
    evidence_ids = list_field("evidence_ids", required=False)

    license_value = metadata.get("license")
    attribution_value = metadata.get("attribution")
    if license_value is not None and (not isinstance(license_value, str) or not license_value.strip()):
        raise _fail(origin, "license must be a non-empty string or null")
    if attribution_value is not None and (not isinstance(attribution_value, str) or not attribution_value.strip()):
        raise _fail(origin, "attribution must be a non-empty string or null")

    if apply_redaction:
        title_result = redact_text(title)
        content_result = redact_text(content)
        title = title_result.text.strip()
        content = content_result.text.strip()
        redaction_count = len(title_result.redactions) + len(content_result.redactions)
    else:
        redaction_count = 0
        title = title.strip()
        content = content.strip()

    try:
        document = KnowledgeDocument(
            document_id=metadata.get("document_id"),
            title=title,
            source_type=source_type,
            source_id=metadata.get("source_id"),
            source_version=metadata.get("source_version"),
            retrieved_at=metadata.get("retrieved_at"),
            review_status=review_status,
            allowed_scopes=allowed_scopes,
            source_refs=source_refs,
            content=content,
            content_sha256=sha256_text(content),
            license=license_value,
            attribution=attribution_value,
            evidence_ids=evidence_ids,
        )
        validate_document(document, require_approved=True)
    except KnowledgeValidationError as exc:
        raise _fail(origin, str(exc)) from exc
    return document, redaction_count


def _parse_jsonl(path: Path) -> list[tuple[dict, str]]:
    rows: list[tuple[dict, str]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise _fail(f"{path}:{line_number}", f"invalid JSON: {exc.msg}") from exc
        if not isinstance(record, dict):
            raise _fail(f"{path}:{line_number}", "JSONL record must be an object")
        content = record.get("content")
        if not isinstance(content, str):
            raise _fail(f"{path}:{line_number}", "JSONL record must include string content")
        metadata = {key: value for key, value in record.items() if key != "content"}
        rows.append((metadata, content))
    return rows


def _parse_json(path: Path) -> list[tuple[dict, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise _fail(str(path), f"invalid JSON: {exc.msg}") from exc
    records = data if isinstance(data, list) else [data]
    rows: list[tuple[dict, str]] = []
    for index, record in enumerate(records):
        origin = f"{path}[{index}]"
        if not isinstance(record, dict):
            raise _fail(origin, "JSON source record must be an object")
        content = record.get("content")
        if not isinstance(content, str):
            raise _fail(origin, "JSON source record must include string content")
        metadata = {key: value for key, value in record.items() if key != "content"}
        rows.append((metadata, content))
    return rows


def load_source_file(path: Path) -> list[tuple[KnowledgeDocument, int]]:
    """Load one source file (.md/.markdown/.json/.jsonl)."""
    suffix = path.suffix.lower()
    if suffix in MARKDOWN_SUFFIXES:
        metadata, content = _parse_markdown(path)
        return [document_from_mapping(metadata, content, origin=str(path))]
    if suffix in JSONL_SUFFIXES:
        return [
            document_from_mapping(metadata, content, origin=f"{path}:{index}")
            for index, (metadata, content) in enumerate(_parse_jsonl(path), 1)
        ]
    if suffix in JSON_SUFFIXES:
        return [
            document_from_mapping(metadata, content, origin=f"{path}[{index}]")
            for index, (metadata, content) in enumerate(_parse_json(path))
        ]
    raise _fail(str(path), f"unsupported knowledge source suffix: {suffix}")


def load_source_directory(source_dir: str | Path) -> tuple[tuple[KnowledgeDocument, ...], int]:
    """Load all approved source snapshots from a directory deterministically."""
    root = Path(source_dir)
    if not root.is_dir():
        raise KnowledgeValidationError(f"knowledge source directory not found: {root}")
    documents: list[KnowledgeDocument] = []
    redaction_count = 0
    seen_ids: set[str] = set()
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        for document, count in load_source_file(path):
            if document.document_id in seen_ids:
                raise _fail(str(path), f"duplicate document_id: {document.document_id}")
            seen_ids.add(document.document_id)
            documents.append(document)
            redaction_count += count
    documents.sort(key=lambda item: item.document_id)
    return tuple(documents), redaction_count


__all__ = [
    "document_from_mapping",
    "load_source_directory",
    "load_source_file",
]
