# Phase 2 dependency and scope spike

**Date:** 2026-12-24  
**Status:** decisions recorded; Phase 2 implementation completed (see
[`docs/retrieval.md`](retrieval.md)).

This spike validates the Phase 2 runtime dependencies and freezes the initial
knowledge/RAG/KG scope before implementation. The goal is to avoid adding
heavy or incompatible packages and to keep the five logical data stores
separate.

## 1. Dependency findings

Test environment: Python `3.14.10`, project `.venv`, Docker `28.5.2`, Docker
Compose `2.40.3`. A disposable `/tmp` virtual environment was used for package
installation and smoke tests so the project `.venv` was not changed.

| Candidate | Result | Decision |
|---|---|---|
| `fastembed==0.10.0` | Installed from a cp314-compatible wheel set. `BAAI/bge-small-en-v1.5` produces 384-dimensional vectors. First run including model download and embedding took ~8.1 s; a cached `local_files_only=True` run took ~0.18 s. Model cache is ~65 MB. | **Use** for local/offline embeddings |
| `numpy==2.5.5` | cp314 wheel available and tested. | **Use** for vector persistence/scoring |
| `onnxruntime==1.32.0` | Installed as the `fastembed` runtime dependency. | **Pin** through `requirements-retrieval.txt` |
| `neo4j==6.4.1` | Pure-Python wheel installed. Connected to `neo4j:5-community` server `5.26.35` and executed `RETURN 1`. | **Use** as the Python driver |
| `docker.io/library/neo4j:5-community` | Image pulled (~575 MB) and started with localhost-only mapped ports. Startup/connectivity smoke test passed; container was stopped afterwards. | **Use** for local Neo4j deployment |
| `sentence-transformers==6.3.0` | Dry-run resolves, but pulls `torch` and CUDA/NVIDIA packages, making the local setup much heavier. | **Do not use** for Phase 2 default |
| Separate vector database | Not needed for the Phase 2 corpus size and adds another service. | **Defer** |

Installed dependency pins are recorded in
[`requirements-retrieval.txt`](../requirements-retrieval.txt).

### Offline caveat

`fastembed` downloads the embedding model from Hugging Face on first use. After
the model is cached, `local_files_only=True` works without network access.
Phase 2 must record the model name, dimension, cache/preload requirement, and
index version in retrieval metadata. Do not claim fully offline operation on a
fresh machine until the model cache has been pre-warmed or bundled.

## 2. Frozen Phase 2 scope

### 2.1 Knowledge sources

Tracked source snapshots live under `data/knowledge/`; generated indexes live
under ignored `data/local/knowledge/` and are not committed.

Initial Phase 2 corpus:

- curated SOC runbooks relevant to the Noxalyt lab types;
- a small approved subset of MITRE ATT&CK technique records;
- a small approved subset of CWE/CVE reference records;
- a local, safe threat-intelligence fixture behind the same source-adapter
  interface.

Phase 2 implements local snapshot readers first. Live fetching of untrusted
external feeds is not the default path; it should be added only with explicit
source allow-listing, versioning, and poisoning controls. Held-out evaluation
labels and expected answers must never be ingested into the knowledge index or
knowledge graph.

### 2.2 Document and provenance schema

Every approved knowledge document must carry:

- `document_id` — stable identifier independent of storage path;
- `title`;
- `source_type` — `runbook`, `mitre_attack`, `cwe`, `cve`, `threat_intel`, or
  another allow-listed adapter type;
- `source_id` and `source_version` — upstream identifier and version;
- `retrieved_at` — ISO-8601 UTC timestamp;
- `review_status` — only `approved` records are indexed/queryable;
- `allowed_scopes` — generic domain tags, not lab-specific answer labels;
- `source_refs` — URLs or local source references;
- `license` / `attribution` where applicable;
- `content_sha256` — integrity hash of the approved source content;
- optional `evidence_ids` only when the source itself is an evidence-linked
  record.

The ingestion metadata must also record:

- `chunking_version` and stable `chunk_id` values;
- `embedding_model`, `embedding_dimension`, and `embedding_version`;
- `index_version`, build timestamp, and ingestion run ID;
- redaction status and validation results.

### 2.3 Sensitive-data boundary

Knowledge ingestion and graph ingestion must exclude:

- raw payloads, request/response bodies, SQL text, file contents, and flags;
- credentials, passwords, tokens, session secrets, API keys, and private keys;
- raw operational records when normalized allow-listed fields are sufficient.

Redaction is allow-list-first, not only regex-based. Operational evidence in
the graph is represented by allow-listed entity types, relationships, and
`evidence_id` references. The existing `web-audit-v1` projection and other
lab adapters stay outside the shared knowledge contracts.

### 2.4 Vector index

Phase 2 will use a local SQLite-backed index with NumPy float32 vectors and
cosine similarity. It stays in its own logical store under
`data/local/knowledge/` rather than in the case database.

Requirements:

- persisted passage text, metadata, source/version, and embedding;
- top-k retrieval, scope filters, deterministic ordering, and call limits;
- scores and provenance returned with every passage;
- no-result behavior that is explicit and testable;
- index rebuild is deterministic for the same source snapshot and settings.

The SQLite+NumPy approach is sized for the Phase 2 corpus and can be replaced
behind the vector-index adapter if the corpus grows substantially.

### 2.5 Knowledge graph

Use Docker Compose under `deploy/knowledge/` (rather than `labs/knowledge/`)
for Neo4j, bound to localhost with credentials from local environment/config.
The graph store remains separate from operational evidence, case state, vector
index, and audit/experiment records.

Planned node families:

- reference knowledge: `Document`, `Chunk`, `Technique`, `Weakness`,
  `Vulnerability`, and supporting concepts;
- observed operational entities: allow-listed host, user, IP, alert, and
  evidence references derived from normalized records.

Every relationship must carry source/evidence provenance. Observed facts and
reference knowledge are distinct from model-generated hypotheses; hypotheses
are not ingested into the knowledge graph in Phase 2. Graph queries are
read-only, scoped, limited, and return provenance.

### 2.6 Retrieval modes and evaluation

The real retrieval adapter must implement the Phase 1 `RetrievalService`
contract for all four modes:

- `none`: no reference knowledge retrieval; incident evidence remains an
  explicit workflow input, not a hidden retrieval call;
- `vector`: local passage retrieval with source/version/provenance;
- `graph`: scoped Neo4j query returning graph facts with provenance;
- `hybrid`: combine vector and graph results with deterministic merging,
  deduplication, scoring, and call limits.

Evaluation cases go under `experiments/cases/retrieval/` and cover retrieval
quality, source coverage, citation/provenance coverage, no-result behavior,
scope isolation, and latency. Add security tests for secret redaction,
unapproved-source exclusion, and RAG poisoning/provenance handling. Do not
evaluate against or leak held-out ENPCS/Market answers.

## 3. Out of scope for Phase 2

- Replacing the Phase 3 LangGraph workflow or SLM serving.
- Real controlled-response execution or RBAC.
- Dashboard RAG/KG views.
- Exhaustive live threat-intelligence ingestion and poisoning experiments.
- Fine-tuning or changing the Phase 0/1 evaluation baselines.

## 4. Immediate Phase 2 implementation order

1. Add `src/noxalyt/knowledge/` document/source schema and redaction/validation.
2. Add approved local source snapshots under `data/knowledge/`.
3. Add the local embedding adapter and SQLite+NumPy vector index.
4. Add `deploy/knowledge/` Neo4j Compose setup, schema, and ingestion/query
   helpers.
5. Implement the real four-mode `RetrievalService` and wire it through
   dependency injection.
6. Add retrieval evaluation cases and security tests.
7. Write `docs/retrieval.md` and the Phase 2 completion summary.
