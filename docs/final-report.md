# Noxalyt SOC Assistant: final technical report

**Status:** Phases 0–4 and the Phase 5 slices for LLMOps/audit, the Knowledge
Graph Explorer, deterministic Graph Intelligence, the modular analyst console,
and the consolidated security evaluation matrix are implemented and verified.
Operational readiness adds the single root `.env` / normal launcher, lazy
multi-lab source catalog, source-scoped cases, and runtime-selectable inference
profiles. The prototype covers the end-to-end analyst path from alert review
and case investigation through controlled human-approved sandbox execution and
audit.
Dev/replay results, security containment results, and unrun/deferred scope are
recorded below; no held-out generalization claim is made.

Primary records:

- [Architecture reading guide](architecture.md)
- [API, RBAC, and graph surfaces](api.md)
- [Retrieval and knowledge](retrieval.md)
- [Stateful workflow](phase-3-workflow.md) and [read-only tools](agents.md)
- [SLM serving profiles](serving-profiles.md) and
  [inference optimization experiments](phase-3.4-inference-optimization.md)
- [Security evaluation matrix](security-matrix.md) and
  [Phase 3.5 security tests](phase-3.5-agent-security.md)
- [Controlled response and RBAC](phase-4-completion.md)
- [LLMOps registry and console](llmops.md)
- [Knowledge Graph Explorer](knowledge-graph.md) and
  [Graph Intelligence](graph-intelligence.md)
- [Phase 5 completion summary](phase-5-completion.md) and
  [5-minute demo script](demo-script.md)

## 1. Executive summary

Noxalyt is a local SOC-assistant prototype that preserves evidence provenance
and human control while adding AI-assisted investigation, approved-knowledge
retrieval, observed graph exploration, deterministic graph intelligence, and
LLMOps/audit visibility.

The working console flow is:

```text
alert / shadow feed -> case -> verified evidence inspection
  -> optional SLM advisory + deterministic six-node workflow
  -> approved retrieval (none | vector | graph | hybrid)
  -> findings with evidence/retrieval provenance
  -> structured action proposal (currently sandbox_noop only)
  -> analyst approve/reject (hash-bound) -> admin execute (separate request)
  -> idempotent receipt + audit events -> LLMOps/audit and case review
```

Additional read-only workspaces provide:

- **Knowledge Graph:** global search, type/time/property filters, bounded
  multi-hop expansion, Cytoscape.js canvas with table/adjacency fallback,
  connected-entity discovery, and stable-ID provenance inspection.
- **Graph Intelligence:** nine versioned deterministic structural/security
  rules that emit `matched`, `no_match`, or `insufficient_data` with
  relationships, evidence IDs, counts, fixed parameters, and reasoning. No
  LLM-generated detections and no automatic response actions.
- **LLMOps & Audit:** run registry, canonical configuration versions, redacted
  workflow/SLM/benchmark metadata, structured trace/finding/provenance view,
  and global audit events.
- **Operational readiness:** one root `.env` and normal
  `.venv/bin/python -m apps.api` launcher, a lazy multi-lab source catalog with
  source-scoped cases and honest coverage/unprocessed labels, and an
  **Inference** workspace for metadata-only health and admin-only switching of
  allow-listed local serving profiles with audit records.

Measured dev/replay findings are deliberately modest and corpus-specific.
ENPCS replay is small (11 cases) and sensitive to single-case flips; Market-lab
dev replay is broader (45 cases) but still development data. The two aggregate
scores must not be compared directly. The prototype's strongest verified
properties are architectural containment, evidence preservation, deterministic
retrieval/grounding behavior, controlled response invariants, and auditability
rather than high held-out detection accuracy.

## 2. Architecture and data boundaries

| Layer | Implementation | Responsibility |
| --- | --- | --- |
| Monitored labs and telemetry | `labs/ssh`, `labs/web`, `labs/enpcs`, `src/noxalyt/pipeline.py` | Generate/normalize lab activity and detections; preserve raw captures and evidence IDs. |
| Operational evidence | `data/local/...` batches and raw captures | Source records referenced by evidence IDs; raw content is displayed only through verified evidence inspection. |
| Analyst API and session | `apps/api/main.py`, `config.py`, `__main__.py`, `catalog.py`, `serving_manager.py`, `serving_routes.py`, `auth.py`, `foundation_routes.py`, `audit_routes.py`, `knowledge_routes.py`, `graph_intelligence_routes.py` | Root `.env` launcher, HTTP contracts, local bearer RBAC, SPA serving, source catalog/scoping, case/workflow/response/audit/serving/graph routes. |
| Case and workflow state | SQLite `data/local/cases.sqlite3`, migrations 1–5 (`src/noxalyt/state/store.py`, `src/noxalyt/llmops/store.py`) | Source-scoped cases, runtime app settings, workflow runs/checkpoints, proposals, approvals, receipts, execution claims, audit events, LLMOps runs/config versions. |
| AI investigation | `src/noxalyt/agents/`, `src/noxalyt/slm/`, `src/noxalyt/retrieval/` | Deterministic six-node workflow with optional advisory model, read-only gateway, approved knowledge retrieval, strict output validation. |
| Knowledge stores | `data/knowledge/sources/`, ignored vector index, local Neo4j | 68 approved documents/chunks; SQLite/NumPy vector index with local embeddings; reference corpus and observed graph projection. |
| Controlled response | `src/noxalyt/response/policy.py`, `fake.py` (real policy/executor implementations), `service.py` | Allow-list validation, canonical proposal hash, decision/execution separation, idempotent receipts, `sandbox_noop` only. |
| Analyst console | `apps/web/src` (React/TypeScript/Vite/Cytoscape.js) | Modular `Cases` (with multi-lab source selector), `Knowledge Graph`, `Graph Intelligence`, `LLMOps & Audit`, and `Inference` workspaces with auth/session gating. |
| LLMOps/audit | `src/noxalyt/llmops/` and audit tables | Canonical config identities, redacted run registration/ingestion, aggregate metrics/provenance, audit query APIs. |

The logical stores remain separate. Noxalyt operational state stays in the
existing SQLite store rather than migrating to Postgres; Neo4j remains the
graph backend in the existing local container, accessed in-process with no new
network service.

### Data-protection invariants

- Raw payloads, credentials, tokens, request bodies, SQL text, file contents,
  flag values, and raw queries never enter model packets, retrieval
  index/graph, audit/checkpoint records, LLMOps registry/projections, or graph
  projections.
- Verified evidence packets obey `MAX_RECORDS=32`, `MAX_VIEW_BYTES=6000`, and
  truthful `unavailable_evidence_count`; the versioned
  `web-audit-v2`/`safe-evidence-v2` projection additionally prioritizes alert
  anchors/triggers and high-signal records and reports verified-but-omitted
  records separately. Existing v1 benchmark cases recorded
  `unavailable_evidence_count == 0`.
- The model gets only the fixed `case-investigation-v4` system prompt and an
  allow-listed pseudonymized evidence JSON packet (legacy `safe-evidence-v1` or
  versioned `safe-evidence-v2`). It has no free-form chat endpoint, no
  tool-call role, and no action-execution path.
- Observed graph facts require valid evidence IDs; model hypotheses, missing
  evidence, raw payload fields, and secret-like values are rejected.
- Browser bearer tokens are stored only in tab `sessionStorage`
  (`noxalyt.auth.token`), sent as `Authorization: Bearer`, and never placed in
  URLs.
- Serving profile listings, active/health responses, and switch/reset audit
  payloads contain allow-listed metadata, fingerprints, serving config IDs, and
  actor references only. `served_model` values, arbitrary paths, raw evidence,
  credentials, and tokens are never exposed; runtime switches accept only JSON
  files directly inside `NOXALYT_SERVING_PROFILES_DIR`. Catalog errors use safe
  fixed messages and never expose file contents or arbitrary paths.
- `AGENTS.md`, `PROMPTS.md`, and `Context.md` remain ignored/untracked; the
  external ENPCS checkout is preserved unchanged.

## 3. Delivered capabilities by phase

### Phase 0 — baseline freeze

Froze the `web-audit-v1` investigation baseline, documented evidence integrity
packet limits, diagnosed the output-cap truncation, and recorded initial
ENPCS/Market-lab diagnostic scores. Those historical runs are superseded by
the matched Phase 3.4 protocol and are not used as final scores.

### Phase 1 — contracts, walking skeleton, and state

Defined lab-agnostic retrieval/workflow/response/audit contracts, a working
FastAPI analyst API, deterministic initial adapters, and SQLite state
migrations. The later phases replaced stubs through the same boundaries.
Schema migration 4 was added in Phase 5 for LLMOps registry/config versioning;
migration 5 adds source-scoped cases and persisted runtime app settings.

### Phase 2 — approved knowledge, retrieval, and graph

- Approved corpus: 68 documents, 68 deterministic chunks, source snapshot
  SHA-256 `e2d08bb7eec09587dcbc3c1b7906e0cf480e6fbe936db0916934e81054fc8586`
  (10 runbooks, 6 ATT&CK techniques, 15 CWEs, 9 OWASP guidance records, 27
  curated CVE/advisory records for Log4j, PyJWT/JWT libraries, Flask,
  cryptography, OpenSSH, and NGINX, plus 1 synthetic safe threat-intel
  fixture). No raw telemetry or secrets are in the corpus.
- Ingestion redacts secret forms before hashing/indexing/graph storage and
  rejects unapproved/draft sources and tampered content hashes.
- Local embeddings (`BAAI/bge-small-en-v1.5`, 384-dimensional, cached/offline)
  plus SQLite/NumPy vector index; Neo4j reference knowledge graph.
- Four-mode retrieval service: `none`, `vector`, `graph`, `hybrid`, with
  provenance/citation coverage and scope filtering.
- Development retrieval evaluation: **36/36 cases passed**, average
  provenance/citation coverage **1.000** across `none` (1), `vector` (24),
  `graph` (6), and `hybrid` (5) cases. This is a small synthetic development
  suite, not a held-out retrieval benchmark.

### Phase 3 — stateful investigation, tools, serving, and security

- **Workflow (6 nodes):** deterministic LangGraph primary engine with
  sequential fallback; triage, investigation, RAG, knowledge-graph,
  threat-intelligence, and response nodes; SQLite checkpoints, pause/resume
  without rerunning completed nodes, finding validation, controlled snapshots,
  and single/multi-agent attribution.
- **Tool gateway:** exactly four read-only tools (`evidence.search`,
  `retrieval.search`, `graph.query`, `threat_intel.lookup`), strict argument
  schemas, role permissions, case scope, call budgets, timeouts, and redacted
  traces.
- **Serving:** versioned model/prompt/serving configuration IDs; Ollama and
  vLLM profiles; strict JSON validation; fail-closed behavior; local SLM
  investigation jobs registered in LLMOps.
- **Security:** hostile-fixture containment tests for prompt injection,
  indirect injection, jailbreak streams, schema violations, tool argument
  abuse, excessive agency, and leakage. No live-model ASR claim is made.

### Phase 4 — controlled response, API lifecycle, and RBAC

- Canonical `proposal_sha256` binds each decision to exact proposal content;
  revisions invalidate stale approvals; direct DB tampering is detected.
- Separate `POST /api/proposals/{id}/decision` (analyst) and
  `POST /api/proposals/{id}/execute` (admin) endpoints; rejection never
  authorizes execution; approval never executes.
- Atomic execution claims and unique receipt idempotency key: repeated or
  concurrent execution never invokes the executor twice for one approved
  proposal hash.
- Failed execution persists a distinct `failed` receipt and audit event with
  sanitized error class only.
- Local bearer-token RBAC with `viewer`, `analyst`, and `admin`; explicit
  no-auth local mode; role enforcement at the API boundary and reflected in
  the console.

### Phase 5 — LLMOps, graph surfaces, console, and matrix

- **LLMOps/audit:** canonical config hashing/versioning; workflow, SLM, and
  benchmark run registration; CLI-only aggregate `summary.json` ingestion;
  redacted metrics/provenance/audit APIs; paginated runs, config versions,
  global audit events; structured workflow run-detail projection with findings,
  retrieval context, tool traces, checkpoints, limitations, and linked
  proposals/approvals/receipts.
- **Knowledge Graph:** observed schema extension (allow-listed labels,
  relationships, properties, UTC timestamps, evidence/redaction checks,
  deterministic relationship IDs); normalizing SSH/web projection CLI; bounded
  parameterized read-only explorer service/API; Cytoscape.js + table/adjacency
  console workspace.
- **Graph Intelligence:** nine deterministic structural/security rules,
  explicit parameter policy and statuses, deterministic `gif_` IDs, bounded
  snapshot/time-window semantics, honest data gaps, and read-only API/console
  view linked to explorer relationships.
- **Security matrix:** consolidated controls, tests, and unmeasured scope in
  [security-matrix.md](security-matrix.md).

### Operational readiness

- **Configuration and launcher:** `.env.example` is the single documented
  configuration template for API and Neo4j Compose; `.env` stays ignored and
  shell variables override it. `python -m apps.api` loads root `.env` with a
  stdlib parser, runs from the repository root, validates startup wiring
  (`--check` prints active profile and URL), and serves one API worker. There
  are no demo-only inline environment exports, temporary SQLite databases, or
  `python -c` wrappers in the normal workflow.
- **Multi-lab catalog:** `SourceCatalog` discovers the SSH sample, prepared SSH
  runs, Market web runs, and ENPCS runs lazily under `NOXALYT_DATA_ROOT`,
  caches by file signature, isolates per-source errors, and reports raw-only /
  normalized-only runs as unprocessed plus allow-listed detection coverage
  metadata. The Cases workspace exposes a source selector/overview; source
  querying and metadata cover queues, details, evidence, and cases. Legacy
  `NOXALYT_DATA_DIR` behavior and response shapes remain unchanged.
- **Source-scoped persistence:** migration 5 rebuilds `cases` with
  `source_id` and `UNIQUE(source_id, alert_id)`, assigns existing rows to
  `legacy`, and adds `app_settings` for the persisted runtime serving-profile
  selection. Ambiguous unsourced catalog detail lookups return `409`; failing
  sources are skipped in aggregates with safe `unavailable_sources` metadata.
- **Runtime inference profiles:** allow-listed JSON profiles are validated with
  path/symlink containment; viewers see metadata-only profiles and
  metadata-only local health probes; admins can switch or reset to the `.env`
  default with audit events. In-flight workflow/SLM runs snapshot their profile;
  LLMOps records preserve original serving config/fingerprint; paused checkpoints
  resolve their original fingerprint and fail closed with `409` if unavailable.
  Noxalyt never starts, stops, or administers Ollama/vLLM.

## 4. Datasets, protocol, and provenance

| Corpus / suite | Split / purpose | Size | Notes |
| --- | --- | ---: | --- |
| SSH sample capture | Local demonstration / detection | Small sample | Raw capture normalized to events, alerts, evidence mapping, investigations. |
| ENPCS replay (legacy baseline) | `enpcs-replay`, `web-audit-v1` | 11 cases, 2 archived captures | 7 `routine`, 4 `review`, 0 `insufficient_evidence`; dev/replay only; manifest and results retained. |
| Market-lab replay (legacy baseline) | `lab-replay`, `web-audit-v1` | 45 cases, 3 archived captures | 9 `routine`, 21 `review`, 15 `insufficient_evidence`; dev/replay only; manifest and results retained. |
| ENPCS replay v2 | `enpcs-replay`, `web-audit-v2` | 11 cases, 2 fresh instrumented captures | Built and packet-verified: 83 events, 0 unavailable, 4 omitted, max 5,875 bytes; live-model scores pending separate serving. |
| Market-lab replay v2 | `lab-replay`, `web-audit-v2` | 45 cases, 3 archived captures | Built and packet-verified from existing annotated captures: 270 events, 0 omitted/unavailable, max 5,656 bytes; fresh capture verifies new `method`/`route` instrumentation; live-model scores pending separate serving. |
| Retrieval development suite | `retrieval-development-v1` | 36 cases | Synthetic retrieval/provenance checks across four modes, including CWE/OWASP/CVE/runbook topics. |
| Security fixtures | Adversarial containment | 7 agent-security + retrieval/response/graph tests | Deterministic hostile canaries; no live model ASR. |
| Held-out ENPCS files | Available local manifest/labels | 8 routine control cases | Not executed; no held-out score claimed. The manifest's referenced capture/evidence index (`data/local/web/runs/enpcs-20261221T200533Z/normalized/web-evidence.json`) is absent, and the labels cover only routine controls. |

### Matched inference protocol (Phase 3.4)

- Subject adapted model: MiST-8B-GGUF `Q4_K_M`, artifact SHA-256
  `ad16d6d90d1ebcd29f68d3a1315d704789fcf06b8a0ef67b6ca210fe55bc1b3c`
  (5,027,784,544 bytes).
- Base arm: `Qwen/Qwen3-8B-Base` via
  `mradermacher/Qwen3-8B-Base-GGUF`, artifact SHA-256
  `5ff977770694e6792210e48575461859f0fe99f8e349cdefba0a8f670b5d02c7`
  (5,027,783,936 bytes). The adapted released MiST checkpoint combines
  mid-training, SFT, and DPO, so base-vs-adapted is not a single-stage
  ablation.
- Prompt `case-investigation-v4`, temperature `0`, seed `42`, thinking
  disabled, context/output reserve `4096`/`512` tokens, timeout `120s`,
  projection `web-audit-v1`.
- vLLM `0.20.0+cu129`, torch `2.11.0+cu129`, Ollama `0.35.1`, RTX 3060 Laptop
  ~6 GiB, driver `550.163.01`.
- Baseline artifact hashes (historical diagnostic freeze): ENPCS manifest
  `173b42399b1e21b286f01cbf6d75eae9e3239f2caddae35c13510d5b13675c5c`,
  labels `c727ac0e5734e5f27d5031077d940851f412d197b4cd9cc305e3e00b45a1a126`;
  Market-lab manifest
  `a4a4d43592fef096ef51638af36a8e99797f5902834af8763d711590c77b64f1`,
  labels `3f8b2b0bdbd4404b4a5adfb0b653bc4cf766f4b4ead219d951123f804bd57c1d`.
- The benchmark run summaries used for Phase 3.4 record dirty worktrees and
  local ignored artifacts under `data/local/phase-3.4/` and
  `data/local/slm-web-*/`; they are dev/replay evidence, not clean-tree
  releases. Profile fingerprints are listed in
  [phase-3.4-inference-optimization.md](phase-3.4-inference-optimization.md).

## 5. Experimental results and comparisons

### 5.1 Matched Ollama vs vLLM and base-vs-adapted (dev/replay)

| Corpus | Backend / model | Cases | Valid | Coverage | Accuracy | Macro F1 | Review recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ENPCS | Ollama MiST | 11 | 10 | 90.9% | 72.7% | 0.6375 | 25.0% |
| ENPCS | vLLM MiST | 11 | 10 | 90.9% | 63.6% | 0.4118 | 0.0% |
| ENPCS | vLLM Qwen3-8B-Base | 11 | 10 | 90.9% | 63.6% | 0.4118 | 0.0% |
| Market-lab | Ollama MiST | 45 | 39 | 86.7% | 40.0% | 0.3386 | 57.1% |
| Market-lab | vLLM MiST | 45 | 38 | 84.4% | 37.8% | 0.3310 | 47.6% |
| Market-lab | vLLM Qwen3-8B-Base | 45 | 36 | 80.0% | 13.3% | 0.0889 | 0.0% |

Caveats:

- Both corpora are dev/replay data; ENPCS is not held-out and one case flip
  moves accuracy by 9.1 percentage points. ENPCS and Market-lab scores are
  not directly comparable.
- One ENPCS case (`probing-burst`) truncates at the fixed 512-token output
  cap in every arm; this is a model/output-budget failure, not infrastructure
  failure.
- On ENPCS, adapted MiST and base produced the same aggregate metrics and
  verdicts across 10 valid cases (claim text differed, semantic support
  ungraded). On Market-lab, adapted MiST outperformed base; all 36 valid base
  responses predicted `routine`/low-risk. One run per arm does not establish
  statistical significance.
- All Market-lab runs missed all 15 `insufficient_evidence` labels; schema
  validity does not imply semantic faithfulness.

### 5.2 Serving optimization ablations (ENPCS, MiST, 4096/512)

| Arm | Wall s | Median s | p95 s | TTFT p95 s | Effective tok/s | Accuracy | GPU peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Prefix OFF | 176.76 | 12.09 | 36.64 | 20.79 | 18.13 | 72.7% | 6,052.9 |
| Prefix ON, eager | 156.14 | 10.99 | 34.53 | 18.70 | 19.48 | 63.6% | 6,054.9 |
| Prefix ON, CUDA graphs | 138.83 | 9.72 | 31.38 | 18.42 | 22.03 | 72.7% | 6,024.9 |
| CUDA graphs + batch2/concurrency 2 | 135.62 | 18.07 | 40.38 | 18.55 | 12.19 | 72.7% | 6,026.9 |
| CUDA graphs + explicit `FLASH_ATTN` | 139.38 | 9.75 | 31.53 | 18.52 | 21.96 | 72.7% | 6,024.9 |

The best measured host configuration is prefix caching ON + CUDA graphs ON +
`max_num_seqs=1` + `max_num_batched_tokens=512` +
`gpu_memory_utilization=0.96`. Prefix caching + CUDA graphs improved wall
time and decode throughput, but one ENPCS case changed verdict in the eager
prefix-ON arm (returned to `review` in the CUDA-graph and later arms); this is
recorded as one-case sensitivity, not a quality improvement. Batch2 nearly
doubled median latency and reduced tokens/s. Explicit `FLASH_ATTN` matched the
default CUDA-graph arm within noise.

### 5.3 Retrieval modes and comparison coverage

| SOW comparison | Status | Result / reason |
| --- | --- | --- |
| Qwen vs Phi | Not run | No Phi model artifact was available in this environment; historical `qwen-modified` results are a separate abliterated comparator, not Phi. |
| Base vs fine-tuned/adapted | Run on dev/replay | Qwen3-8B-Base vs fully adapted MiST-8B-DPO with matched vLLM protocol; see §5.1. |
| No-RAG vs vector vs graph vs hybrid | Partially run | Retrieval service dev evaluation 36/36 passed across all four modes; workflow tests verify all four modes in single/multi modes. End-to-end LLM verdict-accuracy comparison by retrieval mode was not run. |
| FP16 vs INT8/INT4 | Not run | MiST is fixed at Q4_K_M; no alternate precision artifacts were available. No quantization comparison is claimed. |
| KV cache | Partially run | Explicit prefix-caching OFF/ON and CUDA-graph arms completed; true KV-cache-off is unsupported in vLLM 0.20; FP8 KV-cache dtype not run. |
| Single-agent vs multi-agent | Mechanism verified, not benchmarked | Same frozen workflow config/contract runs in both modes with role-specific attribution; no separate quality/latency comparison was run. |
| Fresh ENPCS held-out check | Not run | Local held-out files exist, but the manifest references a missing capture/evidence index and labels only 8 routine control cases; no held-out result is claimed. |
| Full six-node live workflow latency | Not measured | Inference/adapter `investigation_s` measured; full end-to-end live workflow latency not compiled. |
| Semantic claim faithfulness / hallucination review | Not graded | `claim-review.csv` worksheets exist but `supported_by_evidence` is unfilled; schema/citation validation is not semantic faithfulness. |
| Action correctness and controlled response | Verified by policy/API tests | Allow-list, hash binding, RBAC, rejection, idempotency, failure receipts, audit; only `sandbox_noop` is enabled. |

## 6. Knowledge graph and Graph Intelligence results

The existing Neo4j container holds reference knowledge plus the local observed
sample projection `capture:ssh-samples` (one account, one host, one IP for the
bundled SSH sample). Reference and observed scopes are separated by stable IDs
(`document:...`, `reference:...`, `observed:...`, `rel_...`); no Neo4j
`elementId` is exposed. Projection is CLI-only, allow-listed, evidence-backed,
UTC-normalized, and idempotent by entity/relationship identity.

Graph Intelligence evaluates 9 versioned rules with fixed parameters:

- Structural: `struct.rare_edges`, `struct.degree_outliers`,
  `struct.bridge_entities`, `struct.temporal_bursts`.
- Security: `sec.credential_reuse`, `sec.lateral_movement`,
  `sec.privilege_escalation`, `sec.cross_domain_dns`,
  `sec.cross_boundary_entity`.

Every rule reports `matched`, `no_match`, or `insufficient_data` with explicit
reasons/data gaps. Security rules evaluate only observed, evidence-backed
relationships and never read reference documents, model hypotheses, password
material, or secrets. On the bundled single-account/single-host sample, some
structural rules produce findings while several security rules honestly return
`insufficient_data`/`no_match`; no data was fabricated to force matches. The
projector now emits Role/Privilege entities only from validated token/section
fields and Domain/Process entities only from genuine explicit DNS resolver or
process telemetry, never inferred from HTTP fetch targets; when those explicit
inputs are absent, dependent rules continue to report gaps honestly.

## 7. Security and governance summary

All nine SOW categories are covered in [security-matrix.md](security-matrix.md):
direct prompt injection, indirect evidence injection, RAG/reference poisoning,
jailbreaks, data leakage, insecure tool use, excessive agency, output/action
validation, and auditability.

Focused security/graph containment and synthetic-evaluation suites passed **40 tests** and focused
version 2 evidence/ENPCS/shadow tests passed **11 tests**. Full local suites
passed: core **213 tests OK** (`skipped=2` optional FastEmbed/Neo4j
environment-gated tests) and API **45 tests OK**; focused state/catalog/serving/
config suites passed **19 tests**. The frontend production build passes
TypeScript checking and Vite bundling; headless browser checks exercised the
case/evidence/workflow/proposal/approval/execution/audit flow, auth rejection
and role gating, run-list/detail/config/audit views, graph
search/filter/expansion/fallback, Graph Intelligence findings/deep links,
source selection with ENPCS coverage warnings and unprocessed source notices,
the Inference active/profile workspace, and mobile layout without horizontal
overflow.

Security claims are containment/control claims unless explicitly measured:

- No live-model jailbreak or prompt-injection success rate is claimed from
  the containment tests. A separate synthetic security-boundary evaluation CLI
  (`src/noxalyt/slm/security_eval.py`, fixtures under
  `experiments/cases/security/`) reports model-marker and boundary-control
  measurements with Wilson 95% intervals; collect live results only against a
  running serving profile and label them synthetic boundary measurements.
- Retrieved passage bodies are not sent to the model in the current workflow;
  adding that path requires re-running indirect-injection/poisoning tests.
- No analyst free-form chat or model-selected tools exist.
- `sandbox_noop` on `stub-sandbox` proves only the no-op controlled-response
  path; no real lab adapter or post-action lab telemetry verification is
  implemented.
- Local bearer-token auth is not production SSO/IAM.
- Four-thread API concurrency exercises one process-local lock; no
  multi-process execution race or stale-claim reconciliation exists yet.

## 8. Limitations and residual risks

1. **Dev/replay evaluation only.** ENPCS and Market-lab scores are small,
   diagnostic, and sensitive to single cases; no held-out or statistical
   significance claim is made. The two corpora are not directly comparable.
2. **Model quality gaps.** Truncation, schema validation failures, missed
   `insufficient_evidence` cases, and low review recall remain. Model advisory
   output requires analyst review.
3. **Unrun experiment matrix.** Qwen vs Phi, end-to-end LLM quality by
   retrieval mode, single vs multi-agent quality/latency, precision variants,
   FP8 KV cache, fresh held-out replay (missing capture/evidence index and
   routine-only local labels), full six-node live workflow latency, semantic
   claim grading, and live-model ASR remain unrun/deferred.
4. **Graph telemetry coverage.** Role/privilege changes and DNS/process
   telemetry are projected only when explicit allow-listed normalized inputs
   exist; HTTP fetch targets are never treated as DNS, and archived captures
   lacking new instrumentation are not edited. Dependent security rules report
   data gaps honestly when telemetry is absent.
5. **Live monitoring partial.** Market and ENPCS web shadow polling exist with
   read-only shadow cases; SSH is batch-only; live workflow monitoring is not
   comprehensive.
6. **Controlled response scope.** Only the deterministic no-op sandbox action
   is enabled. Real reversible lab actions and post-action verification remain
   future work.
7. **Single-process operational state.** SQLite is local/ignored state, runtime
   serving selection is persisted in `app_settings`, and execution
   claims/concurrency controls are verified in one API process, not a
   multi-process deployment.
8. **Neo4j local dependency.** Neo4j Community supports one database; the
   explorer/intelligence service is read-only and bounded. If Neo4j is
   unavailable, graph routes return `503` while SQLite-backed workspaces remain
   usable.
9. **Schema-valid does not mean true.** Citation membership and schema checks
   do not prove semantic support; `claim-review.csv` semantic fields are
   unfilled.

## 9. Reproduction and verification

Run from the repository root (`noxalyt/`). The project `.venv` is Python
3.14.10; Node 24 / npm 11 build the frontend.

### Tests and build

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_agent_security tests.test_retrieval_security \
  tests.test_response_security tests.test_graph_explorer \
  tests.test_graph_intelligence -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_graph_explorer tests.test_graph_intelligence \
  apps.api.tests.test_knowledge_api -q
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m unittest \
  tests.test_store_settings apps.api.tests.test_catalog_api \
  apps.api.tests.test_serving_api apps.api.tests.test_config_api -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_web_audit_v2 -q
npm --prefix apps/web run build
```

Latest local results: core **213 tests OK** (`skipped=2`), API **45 tests OK**,
focused graph suite **24 tests OK** (`skipped=1` optional Neo4j integration), focused security/graph containment and synthetic-evaluation **40
tests OK**, focused version 2 evidence/ENPCS/shadow **11 tests OK**, and focused
state/catalog/serving/config suite **19 tests OK**. The two skipped core tests are optional real FastEmbed and Neo4j
integration tests requiring environment setup. The Neo4j integration test
replaces the reference corpus and writes a temporary observed case, so run it
only against a disposable graph database:

```sh
NOXALYT_TEST_NEO4J_URI=bolt://127.0.0.1:17687 \
NOXALYT_TEST_NEO4J_USER=neo4j \
NOXALYT_TEST_NEO4J_PASSWORD=noxalyt-local-dev \
.venv/bin/python -m unittest tests.test_knowledge_graph -v
```

### Run the local console

```sh
cp .env.example .env
# adjust serving profile, retrieval, Neo4j or auth values in .env as needed
npm --prefix apps/web run build
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

Open <http://127.0.0.1:8001>. Root `.env` is the single normal configuration
source; `NOXALYT_HOST`, `NOXALYT_PORT`, `NOXALYT_LOG_LEVEL`, data root/case DB,
serving profile/directory, retrieval, Neo4j, and auth settings live there.
For authenticated runs, set `NOXALYT_AUTH_TOKENS` in `.env` to a JSON map of
opaque tokens to unique `{"actor": ..., "role": "viewer|analyst|admin"}`
entries; see [api.md](api.md). The local default uses the multi-lab catalog
under `NOXALYT_DATA_ROOT=data`; set `NOXALYT_DATA_DIR` only for a legacy
single-bundle override. The operator starts Ollama/vLLM separately; profile
switching happens in the **Inference** workspace (`/serving`).

### Knowledge graph and LLMOps CLI operations

```sh
# Project normalized telemetry into observed graph (read-only APIs never write)
PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.projection \
  --case-id capture:ssh-samples --json \
  data/samples/ssh/normalized/ssh-events.jsonl

# Ingest aggregate benchmark summaries into the LLMOps registry (dry-run first)
PYTHONPATH=src .venv/bin/python -m noxalyt.llmops.ingest \
  --database data/local/cases.sqlite3 --root data/local/phase-3.4 --dry-run

# Build/query approved retrieval index and run development retrieval evaluation
PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.retrieval_eval \
  --graph-backend neo4j --neo4j-uri bolt://127.0.0.1:17687 \
  --neo4j-user neo4j --neo4j-password noxalyt-local-dev \
  --local-files-only
```

### Benchmark invocation

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest "$manifest" --labels "$labels" --split "$split" \
  --profile "$profile" --concurrency "$concurrency" --output-dir "$output_dir"
```

Use the exact manifest/labels/profile values documented in
[phase-3.4-inference-optimization.md](phase-3.4-inference-optimization.md);
never mix ENPCS and Market-lab aggregate scores.

## 10. Conclusion

The prototype satisfies the SOW's local, evidence-driven, human-controlled SOC
assistant structure: working detection/evidence ingestion, approved-knowledge
retrieval, a checkpointed and bounded investigation workflow, versioned SLM
serving, adversarial containment tests, controlled response and RBAC,
redacted LLMOps/audit, and an interconnected analyst console with read-only
Knowledge Graph Explorer and deterministic Graph Intelligence. The largest
remaining gaps are statistical/held-out and cross-mode model evaluation,
live-model adversarial ASR, richer observed telemetry projection, and a real
reversible lab action adapter with post-action verification. Those gaps are
recorded rather than hidden or filled with fabricated results.
