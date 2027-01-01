# LLMOps registry, audit read APIs, and LLMOps & Audit console (Phase 5 Slice 5.1–5.2)

**Status:** The LLMOps registry, benchmark-summary ingestion CLI, shared SQLite
migrations 4–5, viewer-protected read APIs, and the modular **LLMOps & Audit**
console view are implemented. Workflow and SLM records include the canonical
serving configuration/fingerprint snapshot selected when each run starts, and
runtime profile switch/reset events record metadata-only profile descriptions
in the audit trail—without storing raw prompts, packets, or model outputs.

The registry records **what ran**, with **which canonical configuration**, on
**which dataset/model**, with **redacted metrics, failures, artifacts, and audit
events**. It deliberately does not store raw prompts, raw packet/event bodies,
model context text, credentials, tokens, or per-case benchmark decisions.

## 1. What is recorded

| Source type | Written by | Run identity | Stored content |
| --- | --- | --- | --- |
| `workflow` | `persist_result()` in `apps/api/foundation_routes.py` | persisted workflow `result.run_id` | Case-workflow config version, result counts/status, safe workflow findings/traces/provenance, proposal/approval/receipt links |
| `slm_investigation` | `InvestigationJobs` background lifecycle | SLM job `run_id` | Versioned serving/prompt metadata projection, state/metrics, redacted validated decision, terminal audit events |
| `benchmark` | CLI `python -m noxalyt.llmops.ingest --root <dir>` | deterministic `benchmark:<dir>:<model>:<sha12>` | Canonical serving config version, aggregate summary metrics/failure reasons, artifact relative paths + SHA-256 hashes, safe run metadata |

Benchmark ingestion reads `summary.json` and, if present, hashes
`results.jsonl`. It never copies the per-case `results.jsonl` lines into the
registry, API, or audit payloads. Raw `serving_config` values inside model
metrics are dropped; config metadata is taken from the versioned
`serving_configs` summary block.

Workflow runs already emit their own lifecycle audit events. SLM jobs emit
`slm.started` and `slm.completed`/`slm.failed`. Benchmark ingestion emits
`llmops.run.ingested` only when a run is first inserted, so rerunning the CLI is
idempotent.

## 2. State schema migrations 4 and 5

`src/noxalyt/state/store.py` migrates the shared SQLite database from schema 3
to schema 4 while preserving existing cases, workflow runs, proposals, receipts,
and audit events:

- `llmops_config_versions`: immutable content-addressed rows
  (`config_version`, `kind`, `config_json`, `config_sha256`, `created_at`).
- `llmops_runs`: one row per source run with source reference, dataset, model,
  prompt/retrieval/agent fields, status, metrics/failures JSON, safe detail JSON,
  and timestamps.
- Indexes for run ordering/source/config filtering and audit `event_type`
  filtering.

Migration 5 later extends the same shared database without changing the LLMOps
tables: `cases` gains `source_id` with `UNIQUE(source_id, alert_id)` (existing
cases become `legacy`), and `app_settings` stores runtime state such as the
selected allow-listed serving profile. In-flight workflow and SLM runs snapshot
the active profile; LLMOps records keep the original serving config/fingerprint,
and paused checkpoints resume only with their original profile fingerprint.

Configuration versions are computed from canonical compact JSON plus the config
kind:

```text
config_sha256 = sha256(kind + "\n" + canonical_json(config))
config_version = "cfg:" + config_sha256[:16]
```

Repeated registration of the same kind/config returns the existing version;
the same config under a different kind receives a different version.

## 3. Benchmark ingestion CLI

The ingestion path is local/CLI-only; there is no write API.

```sh
PYTHONPATH=src .venv/bin/python -m noxalyt.llmops.ingest \
  --database data/local/cases.sqlite3 \
  --root data/local/phase-3.4 \
  --dry-run
```

Options: `--database` (defaults to `data/local/cases.sqlite3`), `--root`
(required directory scanned recursively for `summary.json`), `--dry-run`
(read-only inspection), and `--json`.

Dry-run against the local Phase 3.4 artifacts currently reports:

```text
found=12 inserted=0 updated=0 would_insert=12 would_update=0 errors=0
```

A real ingest of the same directory inserted 12 benchmark runs and 8 distinct
configuration versions, then a second ingest produced
`found=12 inserted=0 updated=12 would_insert=0 would_update=0 errors=0` with
still 12 runs and 12 `llmops.run.ingested` audit events. Malformed summaries
are reported per relative path and skipped; other summaries still ingest.

## 4. Read APIs

All routes are read-only and require the `viewer` role when
`NOXALYT_AUTH_TOKENS` enables auth. Query limits are bounded; invalid query
types/bounds return `422`; missing runs/config versions return `404`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/llmops/runs` | List redacted runs; filters `source_type`, `dataset`, `model`, `config_version`, `status`; pagination `limit`/`offset`. |
| `GET` | `/api/llmops/runs/{run_id}` | Run record, full configuration version metadata, safe projected details, and linked audit events. |
| `GET` | `/api/llmops/config-versions` | List configuration versions with pagination. |
| `GET` | `/api/llmops/config-versions/{config_version}` | Read one configuration version. |
| `GET` | `/api/audit-events` | Global audit query; filters `case_id`, `run_id`, `event_type`; pagination `limit`/`offset`. |

List responses use the shape:

```json
{"items": [], "total": 0, "limit": 25, "offset": 0}
```

Run detail response shape:

```json
{
  "run": {},
  "config": {},
  "details": {},
  "audit_events": []
}
```

Source-specific `details` are projections, not raw persisted blobs:

- **benchmark:** relative artifact paths, SHA-256 hashes, split/projection,
  capture groups, git revision/dirty flag, and serving/config identifiers.
- **workflow:** status plus redacted findings, evidence IDs, retrieval refs and
  provenance, tool traces, checkpoint summaries, limitations, and linked
  proposal records with approvals and receipts. No checkpoint `state_json` or raw
  case evidence is included.
- **slm_investigation:** case ID, lifecycle state, validated decision, and a
  sanitized failure error for failed runs. No raw model input, packet, prompt,
  or serving response is stored.

Existing case-scoped `GET /api/cases/{case_id}/audit-events` remains unchanged.

## 5. LLMOps & Audit console

The top-level **LLMOps & Audit** navigation item opens `/llmops`; a run detail
deep link uses `/llmops/{run_id}`. The view is read-only and viewer-accessible
when authentication is enabled.

- **Registry runs:** filterable by source type, dataset, model, config version,
  and status, with pagination; selecting a run updates the detail deep link.
- **Run detail:** run/config metadata, aggregate metrics and failures, linked
  audit events, and structured projection sections. For workflow runs it renders
  findings with evidence IDs/limitations, retrieval refs and provenance, tool
  traces, checkpoints, limitations, and linked action proposals with approvals
  and receipts. Benchmark and SLM runs display their redacted projected detail.
- **Configuration versions:** content-addressed config list with pagination and
  a detail inspector for canonical JSON and metadata.
- **Global audit events:** queryable by case ID, run ID, and event type with
  pagination.
- **Cross-links:** case workflow/audit views link to `/llmops`; run details link
  back to source cases by real case IDs when present.

The console obtains actor/role from `/api/session` and keeps bearer tokens only
in tab `sessionStorage`; tokens are sent as `Authorization: Bearer` headers and
never placed in URLs. The LLMOps view exposes no write/ingest controls — the
ingestion path remains CLI-only.

## 6. Scope and limits

- Benchmark metrics are aggregate summary values; direct cross-dataset score
  comparisons still require the same backend/profile and are not performed by
  the registry.
- Workflow registration reflects the latest persisted result if a run is
  resumed; existing workflow audit events remain the transition history.
- SLM registration records terminal success/failure and restart-interrupted
  failures; it does not record partial token streams.
- The local SQLite registry is ignored runtime state by default; no exported
  manifests or raw benchmark artifacts are committed as part of this slice.
- The console does not expose benchmark ingestion or direct registry mutation;
  operators run the local CLI.
- The LLMOps & Audit view is distinct from the Knowledge Graph Explorer and
  deterministic Graph Intelligence views; it does not trigger graph rules or
  response actions.

## 7. Verification

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_llmops -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest apps.api.tests.test_llmops_api -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests -v
npm --prefix apps/web run build
```

The slice tests cover canonical config identity, schema 3→4 upgrade with
existing data preserved, run upsert/filter/pagination, audit filters/counting,
redacted benchmark ingestion/idempotence/dry-run, malformed-summary skipping,
workflow/SLM registration, viewer auth enforcement, workflow proposal/receipt
projection, and absence of raw benchmark decision/serving secrets from stored
records and API responses. Headless browser checks exercised run list/detail,
configuration version inspection, global audit events, and case workflow →
approval → execution → audit flow against an isolated SQLite test fixture.

Latest full local runs: core suite 211 tests OK (`skipped=2`), API suite 45
tests OK; LLMOps slice suites 7 + 4 tests OK. Focused operational-readiness
suites (state settings, catalog, serving, config) add 19 tests OK; profile
switch/reset audit payloads contain metadata and fingerprints only.
