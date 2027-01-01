# Phase 2: approved knowledge retrieval

**Status:** complete for the solo Phase 2 scope (local embeddings, SQLite/NumPy
vector index, Neo4j knowledge graph, four-mode retrieval service, evaluation,
and security tests). The Phase 1 walking-skeleton API remains on the fake
retrieval default unless the local backend is explicitly configured or injected.

Phase 2 keeps the logical stores separate:

| Logical store | Location | Purpose |
|---|---|---|
| Operational evidence/case state | existing `data/local/cases.sqlite3` and saved batches | Evidence IDs, cases, workflow state, audit records |
| Approved knowledge snapshots | tracked `data/knowledge/sources/` | Reviewed runbooks, MITRE ATT&CK, CWE, OWASP, CVE/advisory subsets, safe threat-intel fixture |
| Vector index | ignored `data/local/knowledge/index.sqlite3` | Chunk text, metadata, provenance, float32 embeddings |
| Knowledge graph | local Neo4j Compose in `deploy/knowledge/` | Approved reference facts and allow-listed observed entities |
| Experiment/evaluation records | tracked `experiments/cases/retrieval/` | Synthetic development cases and recorded results |

No raw payloads, credentials, tokens, request/response bodies, SQL text, file
contents, or flag values are placed in knowledge, retrieval passages, or
retrieval provenance. The corpus is allow-listed snapshots only; held-out
ENPCS/Market labels and answers are not used as knowledge or expected retrieval
answers. Model-generated hypotheses are not ingested into the graph.

## 1. Approved knowledge ingestion (Phase 2 slice 1)

Implemented in `src/noxalyt/knowledge/`:

- `models.py` — frozen `KnowledgeDocument`, `KnowledgeChunk`,
  `IngestionManifest`, and `KnowledgeCorpus` with UTC timestamps, allow-listed
  source types/scopes, approved-status enforcement, stable IDs, and
  `content_sha256` validation.
- `redaction.py` — `redact_text()` removes common secret forms before content is
  hashed, stored, embedded, or returned.
- `chunking.py` — deterministic chunking (`knowledge-chunk-v1`) with stable
  provenance-bearing chunk IDs.
- `sources.py` — Markdown-with-JSON-front-matter, JSONL, and JSON adapters.
- `ingest.py` — `build_corpus()` / `ingest_directory()` with source-snapshot
  hashing and manifest provenance.

The tracked corpus contains 68 approved documents and produces 68 chunks with
zero redactions (10 runbooks, 6 ATT&CK techniques, 15 CWEs, 9 OWASP guidance
documents, 27 CVE/advisory documents, and 1 safe threat-intel fixture). Details are in
[`docs/phase-2-knowledge-ingestion.md`](phase-2-knowledge-ingestion.md) and
`data/knowledge/README.md`.

## 2. Local embeddings and vector index (Phase 2 slice 2)

### Embedding adapter

`src/noxalyt/knowledge/embedding.py` defines the `EmbeddingProvider` boundary
and `FastEmbedEmbeddingProvider`:

- Model: `BAAI/bge-small-en-v1.5` (ONNX, 384 dimensions).
- Local/offline-friendly: the model is cached once under
  `data/local/knowledge/model-cache/` (ignored by git); after that,
  `local_files_only=True` runs without network access.
- Lazy `fastembed` import so ingestion, deterministic tests, and the fake API
  default do not require the retrieval dependency or model download.
- Embedding model name, dimension, and version are recorded in index metadata
  and retrieval provenance.

### Vector index

`src/noxalyt/knowledge/vector_index.py` implements a separate SQLite + NumPy
adapter:

- SQLite tables: `index_meta`, `documents`, `chunks`.
- Stored per chunk: passage text, document/chunk IDs, title, content hash,
  source type/ID/version, retrieval timestamp, allowed scopes, source refs,
  evidence IDs, chunking version, license/attribution, and float32 embedding.
- Cosine similarity in NumPy; deterministic ordering by score descending then
  `chunk_id`.
- Scope filtering, `limit` clamping to `max_limit` (default 20), `min_score`
  filtering, and explicit no-result behavior for empty index, empty query,
  `limit == 0`, no scope match, or threshold filtering.
- Build metadata includes `schema_version`, `index_version`, ingestion run ID,
  source snapshot hash, chunking version, embedding model/dimension/version,
  document/chunk counts, `built_at`, and a logical `index_checksum`.
- Rebuilds are logically deterministic for the same corpus and embedding
  settings (same checksum and chunk/embedding rows). The index refuses to store
  corpus chunks containing secret-like content and validates embedding count
  and dimension.
- SQLite access is guarded with a re-entrant lock and
  `check_same_thread=False` so FastAPI worker threads can use an injected index
  safely.

## 3. Neo4j knowledge graph (Phase 2 slice 3)

`deploy/knowledge/compose.yaml` runs `neo4j:5-community` (verified server
`5.26.35` community) bound to loopback only:

- Bolt: `bolt://127.0.0.1:17687`
- Browser/HTTP: `http://127.0.0.1:17474`

Credentials default to local development values and are configured once in
the ignored root `.env` (`NOXALYT_NEO4J_*`), shared by the API and Compose.
Start/stop:

```sh
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d
```

See `deploy/knowledge/README.md` for details.

`src/noxalyt/knowledge/graph.py` provides:

- `Neo4jKnowledgeGraph` — schema constraints/indexes, explicit approved-corpus
  ingestion, allow-listed observed-entity ingestion, and read-only scoped
  `query_facts()`.
- `InMemoryKnowledgeGraph` — deterministic adapter used by unit/retrieval tests
  and the memory evaluation backend.
- Schema: `Document`, `Chunk`, typed reference entities (`Technique`,
  `Weakness`, `Vulnerability`, `Runbook`, `ThreatIntel`, `Guidance`), and
  `ObservedEntity` nodes with `Host`, `User`, `IP`, `Alert`, or `Evidence`
  labels.
- Every reference relationship (`DESCRIBES`, `REFERENCES`, `HAS_CHUNK`) and
  every observed relationship (`CONNECTED_TO`, `AUTHENTICATED_AS`, `TRIGGERED`,
  `OBSERVED_ON`, `RELATED_TO`, `HAS_EVIDENCE`) carries source/evidence
  provenance.
- Observed entities/relationships are allow-listed, require non-empty evidence
  IDs, reject secret-like text, and reject model-hypothesis kinds/types. They
  are scoped by `case_id` and kept separate from approved reference knowledge.
- Graph queries extract safe query terms, apply allowed-scope filters, rank
  reference and observed facts by bounded safe-term relevance, return
  `GraphFact` records with provenance, and cap results at `max_limit`.

## 4. Real four-mode retrieval service

`src/noxalyt/retrieval/real.py` implements `LocalRetrievalService` behind the
existing `RetrievalService` contract:

| Mode | Behavior |
|---|---|
| `none` | No reference knowledge; explicit provenance (`backend: none`, status `ok`). Incident evidence remains the workflow's responsibility. |
| `vector` | Embeds the query locally and returns scoped, cited passages from the SQLite/NumPy index. |
| `graph` | Queries reference facts (and case-scoped observed facts when `case_id` is supplied) from the knowledge graph. |
| `hybrid` | Runs vector and graph retrieval, returns both result types, deduplicates by passage ID / fact identity, and orders deterministically. |

Retrieval behavior and safeguards:

- Every passage/fact has a provenance entry with source ID/version/refs, content
  hash or evidence IDs, and allowed scopes where applicable.
- Raw query text is not stored in provenance; only `query_sha256` is recorded.
- `limit` is clamped to the service `max_limit` (default 20); `none`, `limit=0`,
  blank queries, unavailable scopes, and unconfigured/failed backends return
  explicit status/provenance rather than fabricated results.
- Backend failures are reported with sanitized `status: error` and
  `error_type` only.
- `RetrievalRequest` accepts optional bounded `scopes`. Workflow RAG and graph
  nodes derive fixed topic queries and scope filters from allow-listed safe
  evidence event kinds (or safe rule metadata) through
  `src/noxalyt/knowledge/retrieval_plan.py`; raw evidence fields, payloads, and
  case identifiers are never embedded in the query.
- `src/noxalyt/retrieval/factory.py` builds the local service from environment
  settings. `apps/api/main.py` accepts an injected retrieval service and uses
  the local factory only when `NOXALYT_RETRIEVAL_BACKEND=local`; otherwise the
  existing `FakeRetrievalService` remains the default for Phase 1 tests.

Environment variables for the local backend:

| Variable | Default |
|---|---|
| `NOXALYT_RETRIEVAL_BACKEND` | `fake` when unset (`local` enables the real service; root `.env.example` sets `local`) |
| `NOXALYT_KNOWLEDGE_INDEX` | `data/local/knowledge/index.sqlite3` |
| `NOXALYT_EMBEDDING_MODEL` | `BAAI/bge-small-en-v1.5` |
| `NOXALYT_EMBEDDING_CACHE` | FastEmbed default unless set |
| `NOXALYT_EMBEDDING_LOCAL_FILES_ONLY` | false (`1/true/yes/on` enables offline mode) |
| `NOXALYT_NEO4J_URI` / `_USER` / `_PASSWORD` / `_DATABASE` | unset; graph disabled if URI unset |
| `NOXALYT_RETRIEVAL_MAX_LIMIT` / `NOXALYT_RETRIEVAL_MIN_SCORE` | `20` / unset |

## 5. Evaluation and security verification

### Development retrieval evaluation

`experiments/cases/retrieval/cases.json` contains 36 safe synthetic development
cases covering all four modes, scope filtering, unavailable-scope no-result
behavior, zero limit, empty query, expected documents/facts, limit accounting,
provenance coverage, and the curated CWE/OWASP/ATT&CK/CVE/runbook topics. The evaluator is
`src/noxalyt/knowledge/retrieval_eval.py`; it is not a held-out benchmark and
does not compare ENPCS or Market-lab scores.

Recorded real run (`RESULTS.md` / `results.json`):

- Embedding: `BAAI/bge-small-en-v1.5` (384 dimensions, cached/offline run)
- Graph: real local Neo4j (`neo4j-knowledge-graph`)
- Index: 68 documents, 68 chunks, schema `1`, index version
  `knowledge-index-v1`, embedding version `1`
- Result: **36/36 cases passed**, average provenance/citation coverage
  **1.000**

| Mode | Cases | Passed | Avg latency (ms) | Avg provenance coverage | Backend calls |
|---|---:|---:|---:|---:|---:|
| `none` | 1 | 1 | 0.029 | 1.000 | 1 |
| `vector` | 24 | 24 | 5.864 | 1.000 | 24 |
| `graph` | 6 | 6 | 67.747 | 1.000 | 6 |
| `hybrid` | 5 | 5 | 9.984 | 1.000 | 9 |

Latency includes local embedding plus local index/graph lookup on this machine;
it is not model-inference latency. The first graph query includes connection
warm-up.

### Security tests

`tests/test_retrieval_security.py` and related tests verify:

- Secret redaction before hashing, indexing, graph storage, and retrieval;
  secrets are absent from passages, facts, graph search text, and provenance.
- Unapproved (`draft`) sources are rejected by source loading and corpus
  building; only approved knowledge reaches the index/graph.
- Poisoning-like instruction text, when present in an approved snapshot, is
  returned only as cited data with source/scope/hash provenance, not executed
  as an instruction; retrieval has no action-execution path.
- Observed graph facts require evidence IDs and reject model-hypothesis entity
  or relationship types.
- Vector index build rejects unredacted secret-like chunks; query text is
  represented in provenance only as a hash.

### Verification commands

```sh
# Retrieval dependencies (project venv)
.venv/bin/python -m pip install -r requirements-retrieval.txt

# Core deterministic tests (system Python is sufficient; optional integration
# tests are skipped unless explicitly enabled)
python3 -m unittest discover -s tests

# Analyst API tests
.venv/bin/python -m unittest discover -s apps/api/tests

# Optional real FastEmbed smoke test
NOXALYT_TEST_FASTEMBED=1 \
NOXALYT_EMBEDDING_CACHE=data/local/knowledge/model-cache \
.venv/bin/python -m unittest tests.test_vector_index.FastEmbedIntegrationTests -v

# Start local Neo4j with the shared root .env, then run optional real graph test
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d
NOXALYT_TEST_NEO4J_URI=bolt://127.0.0.1:17687 \
NOXALYT_TEST_NEO4J_USER=neo4j \
NOXALYT_TEST_NEO4J_PASSWORD=noxalyt-local-dev \
.venv/bin/python -m unittest tests.test_knowledge_graph.Neo4jIntegrationTests -v

# Build the local index and run the development retrieval evaluation
PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.retrieval_eval \
  --graph-backend neo4j \
  --neo4j-uri bolt://127.0.0.1:17687 \
  --neo4j-user neo4j \
  --neo4j-password noxalyt-local-dev \
  --local-files-only
```


- Core suite: **211 tests OK** (2 optional integration tests skipped without
  env vars).
- Analyst API suite: **45 tests OK**.
- Optional FastEmbed integration: **1 test OK**.
- Optional Neo4j integration: **1 test OK** (Neo4j 5.26.35 community).
- Retrieval evaluation: **36/36 passed**, provenance coverage **1.000**.
- Local factory smoke (real FastEmbed + real Neo4j, cached/offline): all four
  modes returned expected statuses (`none`, `vector`, `graph`, `hybrid`).

## 6. Limitations and next steps

- Phase 2 is a small approved corpus and a development suite; it is not a
  production-scale retrieval benchmark and does not establish held-out ENPCS or
  Market-lab retrieval quality.
- Neo4j graph search is lexical (`CONTAINS` over approved metadata/text), not
  semantic; graph facts are simple reference relationships and normalized
  observed entities.
- `fastembed` needs a one-time ~65 MB model download unless the cache is
  already present; the cache is local/ignored, not committed.
- Neo4j Compose is a local development deployment with a development default
  password; it must not be exposed beyond localhost without credential changes.
- The Phase 1 workflow and API still use the fake workflow runner and fake
  retrieval unless the local backend is explicitly enabled/injected. Real
  agent workflow integration belongs to Phase 3.
- No live threat-intel ingestion, fine-tuning, generic full-telemetry data
  model, or held-out retrieval evaluation is included here; those remain future
  work as scoped in the solo plan.
