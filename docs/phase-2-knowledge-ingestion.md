# Phase 2 slice 1: knowledge ingestion, redaction, and chunking

This slice implements the first part of Phase 2: approved knowledge documents,
allow-list-friendly redaction, deterministic chunking, provenance metadata, and
local source adapters. Embeddings, the vector index, Neo4j ingestion, and the
real four-mode retrieval service were completed in the later Phase 2 slices;
see [`docs/retrieval.md`](retrieval.md).

## Implemented modules

### `src/noxalyt/knowledge/models.py`

Frozen dataclasses and validation for:

- `KnowledgeDocument` — approved source document metadata and content;
- `KnowledgeChunk` — deterministic passage with document/source provenance;
- `IngestionManifest` — versioned ingestion metadata and source snapshot hash;
- `KnowledgeCorpus` — documents, chunks, and manifest;
- `KnowledgeValidationError`.

Validation enforces UTC timestamps, allow-listed source types/scopes, stable
IDs, non-empty source refs, `approved` status, and a matching
`content_sha256`.

### `src/noxalyt/knowledge/redaction.py`

`redact_text` removes common secret forms before content is hashed, stored, or
embedded:

- private key blocks
- authorization headers and bearer/basic tokens
- JWTs
- secret/token/password assignments
- flag-like values
- AWS, GitHub, API, and Slack token patterns

It returns only category labels and counts for audit metadata, never matched
secret values.

### `src/noxalyt/knowledge/sources.py`

Local snapshot adapters:

- Markdown with JSON front matter (`--- ... ---`)
- JSONL documents
- JSON single objects or arrays

Documents are redacted and validated while loading. Duplicate document IDs,
unapproved documents, malformed metadata, and unsupported source types are
rejected. Directory loading is sorted and deterministic.

### `src/noxalyt/knowledge/chunking.py`

Deterministic paragraph/sentence chunking with bounded chunks and stable IDs:

```text
<document_id>:<chunking_version>:<index>:<text_hash_prefix>
```

`knowledge-chunk-v1` is the current chunking version. Chunk IDs change when
content or chunking version changes.

### `src/noxalyt/knowledge/ingest.py`

`build_corpus` and `ingest_directory`:

- validate and sort approved documents;
- produce deterministic chunks;
- compute `source_snapshot_sha256` and deterministic `ingestion_run_id`;
- record embedding/index metadata placeholders for later Phase 2 steps;
- record redaction counts and whether redaction was applied.

## Added knowledge snapshots

Under `data/knowledge/sources/`:

- `runbooks/ssh-bruteforce-triage.md`
- `runbooks/web-request-triage.md`
- `mitre-attack/techniques.jsonl` — 3 curated technique records
- `cwe/weaknesses.jsonl` — 3 curated weakness records
- `cve/cve-2021-44228.jsonl` — 1 curated CVE reference
- `threat-intel/safe-fixture.jsonl` — 1 synthetic safe fixture

`data/knowledge/README.md` documents the format and the sensitive-data
boundary. The current corpus has 10 approved documents and no raw telemetry,
secrets, payloads, SQL text, file contents, flags, or held-out labels.

## Dependencies

`requirements-retrieval.txt` was installed into the project `.venv`:

- `fastembed==0.10.0`
- `neo4j==6.4.1`
- `numpy==2.5.5`
- `onnxruntime==1.32.0`

## Tests

Added `tests/test_knowledge.py` with 10 tests covering:

- secret redaction categories and removal;
- document validation and tamper rejection;
- unapproved and malformed metadata rejection;
- deterministic bounded chunking and chunk ID stability;
- directory ingestion from Markdown and JSONL;
- duplicate and empty corpus rejection;
- repository snapshot completeness and provenance.

Commands run:

```sh
python3 -m unittest discover -s tests
.venv/bin/python -m unittest discover -s apps/api/tests
```

Results:

- Core suite: **69 tests passed**
- API suite: **10 tests passed**

## Next step

Completed in the remaining Phase 2 slices: local embedding adapter, SQLite/NumPy
vector index, Neo4j knowledge graph, real four-mode retrieval service,
development evaluation, and security tests. See [`docs/retrieval.md`](retrieval.md).
