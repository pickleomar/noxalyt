# Noxalyt analyst API, controlled response, RBAC, and graph surfaces (Phases 4–5)

**Status:** Phase 4 controlled-response, state migration, API, local auth/RBAC,
and security tests are implemented. Phase 5 Slice 5.1 adds the LLMOps registry
and read-only audit APIs; Slice 5.2 adds the modular analyst console, read-only
Knowledge Graph Explorer, and deterministic Graph Intelligence. The default
response action remains the allow-listed deterministic `sandbox_noop` on
`stub-sandbox`; no real lab state is changed.

## 1. What changed from the walking skeleton

The Phase 1 walking skeleton executed an approved proposal inside the decision
endpoint. Phase 4 separates the lifecycle into two explicit permissions:

```text
proposal (proposed)
   ├── POST /decision {decision: "rejected"} -> rejected (terminal; never executes)
   └── POST /decision {decision: "approved"} -> approved
          └── POST /execute (admin) -> executed (succeeded) | failed (terminal)
```

Key invariants:

- Approving a proposal does **not** execute it.
- Execution requires a separate `POST /api/proposals/{proposal_id}/execute`
  request and the `admin` role when authentication is enabled.
- Approval and rejection bind to the exact canonical proposal SHA-256 hash.
  Changing proposal content invalidates old approvals.
- Validation is allow-list-first. Unknown actions, targets, parameters, or
  malformed evidence/rationale/risk fields are rejected before approval.
- Receipts are persisted with status, verification references, proposal hash,
  and an idempotency key; retries return the existing receipt and do not invoke
  the executor again.
- Every state change writes a redacted `audit_events` row.

## 2. Authentication and roles

### Root `.env` configuration

Copy `.env.example` to the ignored root `.env` once and adjust settings there.
Existing shell environment variables override values from `.env`. Normal
launches use the module entry point from the repository root:

```sh
cp .env.example .env
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

The launcher loads `.env`, changes to the repository root, validates host,
port, log level, frontend build, data/serving/retrieval/auth configuration,
and then starts one Uvicorn process. `--check` runs the same validation and
prints the active inference profile and console URL without starting a server.
Relative paths in `.env` resolve from the repository root. `NOXALYT_HOST`,
`NOXALYT_PORT`, `NOXALYT_LOG_LEVEL`, and `NOXALYT_WEB_DIR` configure serving.

| Variable | Behavior |
| --- | --- |
| `NOXALYT_DATA_ROOT` | Multi-lab data root discovered lazily by the source catalog. Expected layouts are `samples/ssh/normalized`, `local/ssh/runs/<run>/normalized`, and `local/web/runs/<run>/`. `.env.example` sets `data`. |
| `NOXALYT_DATA_DIR` | Legacy single-bundle override. When set, it takes precedence over `NOXALYT_DATA_ROOT` and preserves the original response shapes. |
| `NOXALYT_SHADOW_DIR` | Optional live web shadow batch directory; read-only queue behavior is unchanged. |
| `NOXALYT_CASE_DB` | SQLite state database; defaults to `data/local/cases.sqlite3`. |
| `NOXALYT_EVIDENCE_ROOT` | Root used to resolve verified evidence references; defaults to the repository root. |
| `NOXALYT_SERVING_PROFILE` | Allow-listed startup/reset inference profile JSON path; `.env.example` selects `experiments/inference/profiles/mist-ollama-4096.json`. |
| `NOXALYT_SERVING_PROFILES_DIR` | Directory of JSON profiles that runtime selection may switch to; defaults to the startup profile's parent. |
| `NOXALYT_RETRIEVAL_BACKEND` | `local` or `fake` (`.env.example` sets `local`); `local` expects the ignored vector index at `NOXALYT_KNOWLEDGE_INDEX`. |
| `NOXALYT_NEO4J_URI` / `_USER` / `_PASSWORD` / `_DATABASE` | Read-only Neo4j connection; `.env` is shared with `deploy/knowledge/compose.yaml`. |

### Local authentication

Authentication is disabled when `NOXALYT_AUTH_TOKENS` is not configured. This
keeps the localhost console usable for development and existing API tests.
`NOXALYT_AUTH_MODE=disabled` makes that choice explicit (the `.env.example`
local default).

For authenticated local runs, set `NOXALYT_AUTH_TOKENS` in `.env` to a JSON
object mapping opaque bearer tokens to unique actor names and roles, and set
`NOXALYT_AUTH_MODE=required`:

```sh
NOXALYT_AUTH_TOKENS={"dev-viewer-token":{"actor":"viewer-1","role":"viewer"},"dev-analyst-token":{"actor":"analyst-1","role":"analyst"},"dev-admin-token":{"actor":"admin-1","role":"admin"}}
NOXALYT_AUTH_MODE=required
```

| Variable | Behavior |
| --- | --- |
| `NOXALYT_AUTH_TOKENS` | Optional JSON token map. When non-empty, authentication is enabled. |
| `NOXALYT_AUTH_MODE` | `auto` (default; enabled if tokens exist), `disabled` (explicit local no-auth escape hatch), or `required` (refuse startup without tokens). |
| `NOXALYT_AUTH_REQUIRED` | Backward-compatible boolean alias (`1`/`true`/`yes`) for requiring configured tokens. |

Invalid JSON, duplicate actor names, unknown roles, empty tokens, or an invalid
mode fail startup. Clients send `Authorization: Bearer <token>`. Tokens are
compared in constant time, are never written to the database or logs, and are
not a replacement for production SSO/IAM.

### Role hierarchy

| Role | Permissions |
| --- | --- |
| `viewer` | Read routes: session, status, discovered sources, saved alerts/observations/cases, evidence, saved SLM investigations, workflow runs/checkpoints, proposals, receipts, audit events, LLMOps runs/config versions, active/list inference profile metadata, Knowledge Graph Explorer, and Graph Intelligence. |
| `analyst` | `viewer` plus open case, start SLM investigation, start/resume workflow runs, and approve/reject proposals. |
| `admin` | `analyst` plus execute approved proposals and switch/reset runtime inference profiles. |

Missing or invalid credentials return `401`. An authenticated role below the
required role returns `403`. The console obtains the current principal from
`GET /api/session`, which returns `auth_enabled`, `actor`, `role`, and
`permissions` (`view`, `analyze`, `admin`). Role-gated controls in the console
reflect those permissions; the API remains the enforcement boundary.

Decision actor handling:

- **Auth enabled:** the actor is derived from the authenticated principal. If a
  caller supplies `actor`, it must exactly match the authenticated actor or the
  request returns `422`. Omitting `actor` is valid.
- **Auth disabled (local dev):** `actor` remains required in the decision body
  for compatibility with the local walking skeleton.

## 3. Endpoints

### Existing analyst routes (auth-checked when enabled)

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/session` | `viewer` | Current auth mode, actor, role, and permissions. |
| `GET` | `/api/status` | `viewer` | Feed state; in catalog mode reports source count and aggregate alert/observation/event counts. |
| `GET` | `/api/sources` | `viewer` | Discovered SSH, Market web, ENPCS, and live shadow sources with lab, run, `kind`, `read_only`, adapter, alert/observation counts, safe coverage metadata, and error status. Includes unprocessed raw/normalized-only runs without parsing them. |
| `GET` | `/api/alerts`, `/api/alerts/{alert_id}` | `viewer` | List/detail saved alerts. Catalog mode augments rows with source metadata and accepts optional `source`; unsourced detail lookup returns `409` when ambiguous. |
| `GET` | `/api/observations`, `/api/observations/{item_id}` | `viewer` | List/detail observations. Catalog mode supports `source` and source metadata the same way. |
| `GET` | `/api/alerts/{alert_id}/evidence/{event_id}` | `viewer` | Verify and read cited alert evidence; accepts optional `source` in catalog mode. |
| `GET` | `/api/observations/{item_id}/evidence/{event_id}` | `viewer` | Verify and read cited observation evidence; accepts optional `source` in catalog mode. |
| `POST` | `/api/alerts/{alert_id}/case` | `analyst` | Open or reuse a source-scoped saved case (`?source=`). Read-only (`409`) in shadow mode. |
| `GET` | `/api/cases`, `/api/cases/{case_id}` | `viewer` | List/detail saved cases; `GET /api/cases` accepts optional `source` (case IDs remain globally unique). |
| `GET` | `/api/cases/{case_id}/evidence/{event_id}` | `viewer` | Verify and read cited case evidence. |
| `GET` | `/api/cases/{case_id}/slm-investigations` | `viewer` | List saved SLM investigations. |
| `POST` | `/api/cases/{case_id}/slm-investigations` | `analyst` | Start an asynchronous local investigation; read-only (`409`) in shadow mode. |

Source catalog behavior:

- Unprocessed raw-only and normalized-only runs have zero alerts and cannot open
  cases until pipeline preparation generates review outputs; detection-only
  runs are labeled and show detection output without a reviewed finding.
- Aggregate alert/observation/case lists skip a failing source and include
  `unavailable_sources` with a safe source ID/error; selecting that source
  returns `503`. Legacy `NOXALYT_DATA_DIR` responses do not include source
  fields, preserving existing exact-shape tests.
- ENPCS and Market-lab stay distinct (`lab`/`lab_label`, `run_id`); ENPCS
  aggregates are never compared directly with Market-lab scores. Detection
  coverage metadata is allow-listed; zero-alert counts with insufficient
  observed telemetry are shown as coverage gaps, not benign evidence.
- Live shadow batches are discovered as `kind="shadow"` sources with
  `read_only=true`, `adapter`, and `run_id`. Opening a case, starting an SLM
  investigation, and starting or resuming a workflow are refused (`409`) for
  shadow sources; saved cases remain readable from their existing database.
  Case snapshots include their evidence `projection` for replay.

### Serving profile routes

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/serving/profiles` | `viewer` | Metadata-only allow-listed profile listing with valid/active flags and fingerprints. Invalid profiles show generic errors without paths or file contents. |
| `GET` | `/api/serving/active` | `viewer` | Active profile metadata, source (`env`/`saved`/`env_fallback`), serving config ID, and metadata-only health probe. |
| `POST` | `/api/serving/profile` | `admin` | Switch to an allow-listed profile by `{"profile_id": "..."}`; persists in `app_settings`, probes health, and appends a `serving.profile_changed` audit event (`run_id="serving-profile"`, `payload_ref="profile:<id>"`). |
| `POST` | `/api/serving/reset` | `admin` | Delete the saved selection and restore the `.env` default; appends `serving.profile_reset` (`payload_ref="profile:env-default"`). |

The app never starts, stops, or administers model servers. Workflow and SLM
runs snapshot the active profile at start; resumed workflow checkpoints resolve
their original profile fingerprint and return `409` if it is unavailable.
Profile audit payloads contain metadata and fingerprints only, never
`served_model` paths, raw evidence, credentials, or tokens.

### Workflow, proposal, execution, and audit routes

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/cases/{case_id}/workflow-runs` | `analyst` | Start a workflow run and persist run/proposals; read-only (`409`) in shadow mode. |
| `POST` | `/api/workflow-runs/{run_id}/resume` | `analyst` | Resume from the latest valid checkpoint; read-only (`409`) in shadow mode. |
| `GET` | `/api/workflow-runs/{run_id}/checkpoints` | `viewer` | List checkpoint summaries (no state payloads). |
| `GET` | `/api/cases/{case_id}/workflow-runs` | `viewer` | List persisted runs for a case. |
| `GET` | `/api/workflow-runs/{run_id}` | `viewer` | Read one workflow run/result. |
| `GET` | `/api/cases/{case_id}/proposals` | `viewer` | List action proposals and lifecycle state. |
| `GET` | `/api/proposals/{proposal_id}` | `viewer` | Read proposal, hash/version, approvals, and receipts. |
| `GET` | `/api/proposals/{proposal_id}/receipts` | `viewer` | List execution receipts. |
| `POST` | `/api/proposals/{proposal_id}/decision` | `analyst` | Record approval or rejection. Never executes. |
| `POST` | `/api/proposals/{proposal_id}/execute` | `admin` | Execute one approved exact proposal; idempotent. |
| `GET` | `/api/cases/{case_id}/audit-events` | `viewer` | List case audit events. |

### LLMOps registry and global audit routes (Phase 5 Slice 5.1)

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/llmops/runs` | `viewer` | List redacted benchmark/workflow/SLM runs with filters and pagination. |
| `GET` | `/api/llmops/runs/{run_id}` | `viewer` | Read run, config version, safe projected details, and linked audit events. |
| `GET` | `/api/llmops/config-versions` | `viewer` | List content-addressed configuration versions. |
| `GET` | `/api/llmops/config-versions/{config_version}` | `viewer` | Read one configuration version. |
| `GET` | `/api/audit-events` | `viewer` | Global audit event query with `case_id`/`run_id`/`event_type` filters and pagination. |

These routes are read-only; benchmark summary ingestion is a local CLI
(`python -m noxalyt.llmops.ingest`). See [LLMOps registry and audit read APIs](llmops.md)
for schema, ingestion, redaction, and detail-projection rules.

### Knowledge Graph Explorer routes

Read-only, parameterized, bounded queries over the shared Neo4j graph. No
client-supplied Cypher and no write endpoints.

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/knowledge/types` | `viewer` | Entity/relationship type counts for a scope. |
| `GET` | `/api/knowledge/entities` | `viewer` | Entity search with text, type, scope, case, property, and time filters. |
| `GET` | `/api/knowledge/entities/{entity_id}` | `viewer` | Stable-ID entity detail with incident relationships. |
| `GET` | `/api/knowledge/entities/{entity_id}/relationships` | `viewer` | Filtered incident relationships. |
| `GET` | `/api/knowledge/relationships/{relationship_id}` | `viewer` | Stable-ID relationship detail and provenance. |
| `POST` | `/api/knowledge/expand` | `viewer` | Bounded multi-root, multi-hop expansion (depth 1–3). |
| `GET` | `/api/knowledge/connected` | `viewer` | Connected-entity discovery ranked by degree. |

Query parameters, property-filter syntax, bounds, response fields, and schema
details are documented in [Knowledge Graph Explorer](knowledge-graph.md).

### Graph Intelligence routes

Read-only deterministic rule evaluation; no LLM-generated detections and no
automatic response actions.

| Method | Path | Minimum role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/graph-intelligence/rules` | `viewer` | Versioned rule catalog, fixed parameter policy, and default scope. |
| `GET` | `/api/graph-intelligence/findings` | `viewer` | Evaluate rules over a bounded snapshot with scope/window/category/rule filters. |
| `GET` | `/api/graph-intelligence/findings/{finding_id}` | `viewer` | Deterministically re-evaluate and return one finding plus its rule result. |

Rule IDs, fixed parameters, statuses, finding-ID construction, and security
semantics are documented in [Graph Intelligence](graph-intelligence.md).

### Console routes and auth behavior

The console is served by the same FastAPI application from the built frontend
(`apps/web/dist`). SPA routes cover:

```text
/                      /alerts                     /alerts/{alert_id}
/observations          /observations/{item_id}     /cases
/cases/{case_id}       /knowledge                  /graph-intelligence
/llmops                /llmops/{run_id}            /serving
```

The top-level navigation is **Cases**, **Knowledge Graph**, **Graph
Intelligence**, **LLMOps & Audit**, and **Inference**. Cases includes a
multi-lab source selector, source overview, coverage/unprocessed notices, and
source-scoped queue/detail links; Inference shows active profile health,
allow-listed profiles, and admin-only switch/reset controls. When
authentication is enabled, a missing or rejected token renders a local access
gate; the bearer token is stored only in browser tab `sessionStorage`
(`noxalyt.auth.token`) and sent as an `Authorization: Bearer` header. It is
never placed in URLs. Session changes refetch `/api/session` and
permission-gated views. See [Serving profiles](serving-profiles.md),
[Knowledge Graph Explorer](knowledge-graph.md),
[Graph Intelligence](graph-intelligence.md), and
[LLMOps registry and audit read APIs](llmops.md) for the views.

### Decision request

```json
{
  "decision": "approved",
  "reason": "Reviewed evidence and scope."
}
```

With authentication disabled, include `"actor": "analyst-1"`. Unknown fields
return `422`; `reason` is optional and bounded to 1000 characters. A proposal
not in `proposed` status returns `409`.

Successful decision response shape:

```json
{
  "proposal": {"proposal_id": "…", "status": "approved", "proposal_sha256": "…", "proposal_version": 1, "…": "…"},
  "decision": {"proposal_id": "…", "decision": "approved", "actor": "analyst-1", "proposal_sha256": "…", "…": "…"},
  "receipt": null
}
```

A rejected decision returns a rejected proposal and `receipt: null`; calling
`/execute` later returns `409`.

### Execute request

```sh
curl -s -X POST \
  -H "Authorization: Bearer $NOXALYT_ADMIN_TOKEN" \
  http://127.0.0.1:8001/api/proposals/<proposal_id>/execute
```

Successful first execution returns:

```json
{
  "proposal": {"proposal_id": "…", "status": "executed", "…": "…"},
  "decision": {"decision": "approved", "actor": "analyst-1", "proposal_sha256": "…", "…": "…"},
  "receipt": {
    "proposal_id": "…",
    "status": "succeeded",
    "outcome": "Allow-listed sandbox no-op completed; no lab state changed.",
    "verification_refs": ["sandbox:noop"],
    "timestamp": "…",
    "proposal_sha256": "…",
    "idempotency_key": "<proposal_id>:<proposal_sha256>"
  },
  "idempotent": false
}
```

A retry returns `200` with the same receipt and `"idempotent": true`. Failed
execution is recorded distinctly with `status: "failed"`, proposal status
`failed`, and an `execution.failed` audit event. At most once execution is
enforced by an in-process lock, an atomic SQLite execution claim, and a unique
receipt idempotency index; a concurrent attempt while another process holds
the claim returns `409` rather than invoking the executor twice.

## 4. Proposal validation and canonical binding

`src/noxalyt/response/policy.py` defines the allow-list and canonical hash:

- Required fields: `proposal_id`, `case_id`, `action_type`, `target`,
  `parameters` (JSON object), `evidence_ids` (non-empty unique list), `rationale`
  (1–1000 characters), and `risk` (`low|medium|high|unknown`).
- Canonical hash: SHA-256 over sorted, compact JSON of
  `proposal_id`, `case_id`, `action_type`, `target`, `parameters`,
  `evidence_ids`, `rationale`, and `risk`. Lifecycle fields such as status do
  not change the hash.
- Allowed action/target: `sandbox_noop` / `stub-sandbox` only.
- Allowed parameters for `sandbox_noop`: optional short printable-string keys
  `case_id` (must equal the proposal case), `mode`, and `agent_mode`
  (`single|multi`). Any other key or value type is rejected.
- `shell`, HTTP write, arbitrary host targets, path/command arguments, and
  unknown action types are not representable in the allow-list.

The store persists `proposal_sha256` and `proposal_version` on each proposal.
A content change through the store revision path increments the version,
returns the proposal to `proposed`, and leaves prior approval rows with the old
hash, making them stale. Direct database tampering without updating the stored
hash is detected by the `proposal_hash_valid` integrity check; tampering with
both content and stored hash is detected because the recorded approval hash no
longer matches the current content.

`ApprovalDecision` and `ExecutionReceipt` include `proposal_sha256`; receipts
also include `idempotency_key`. The executor revalidates the proposal and
rejects missing/mismatched approval hashes, rejections, unsupported actions, or
out-of-scope targets before invoking any adapter. Adapter failures are
sanitized and fail closed (`status: "failed"`, no verification reference).

## 5. State persistence

`SqliteStateStore` schema migration 3 adds:

- `action_proposals.proposal_sha256` and `proposal_version`;
- `approval_decisions.proposal_sha256`;
- `execution_receipts.proposal_sha256` and unique `idempotency_key`;
- `execution_claims` for atomic at-most-once claims.

Migration backfills hashes for existing proposal/approval/receipt rows. Existing
case snapshots, workflow runs, checkpoints, and the `cases` table stay
compatible. Findings and evidence links remain persisted in the workflow run
`result_json` and checkpoint state, with audit events recording lifecycle
transitions. Audit payloads contain hashes, actor, decision/status,
idempotency keys, and verification references, not raw parameters or secrets.

Phase 5 Slice 5.1 adds schema migration 4 with `llmops_config_versions` and
`llmops_runs`; existing tables and audit events remain compatible. See
[LLMOps registry and audit read APIs](llmops.md).

Multi-lab source and runtime serving support adds schema migration 5:

- rebuilds `cases` with `source_id` and `UNIQUE(source_id, alert_id)`,
  assigning existing cases to `source_id = 'legacy'`; legacy single-bundle
  behavior continues to use that source scope;
- adds `app_settings(key, value_json, updated_at)` for the persisted runtime
  inference-profile selection (`serving.active_profile`).

Case workflows, checkpoints, proposals, approvals, receipts, LLMOps records,
and audit events still open the same SQLite database. Profile switches write
only allow-listed metadata, fingerprints, and actor references to audit
events, never raw evidence, payloads, or served model paths.

## 6. Error behavior

| Status | When |
| --- | --- |
| `401` | Missing or invalid bearer token when auth is enabled. |
| `403` | Authenticated role is lower than the route requirement. |
| `404` | Case, run, LLMOps run/config version, proposal, graph entity/relationship, deterministic finding, or requested source/item does not exist. |
| `409` | Not awaiting decision; not approved; rejection; stale approval; tampered proposal; already completed/failed state; shadow-mode write; execution in progress; ambiguous unsourced catalog item; checkpoint inference profile unavailable; dynamic serving manager unconfigured. |
| `422` | Malformed request fields, invalid decision/actor, invalid source/serving profile selection or traversal/symlink rejection, invalid LLMOps/graph/intelligence query parameters, or proposal fails action/target/parameter policy validation. |
| `503` | Neo4j/configured graph backend unavailable, selected source bundle unavailable, or one or more aggregate source bundles failed while resolving an unsourced detail; internal driver/file details are not exposed. |

## 7. Verification and scope limits

Phase 4 tests:

```sh
.venv/bin/python -m unittest tests.test_response_security -v
.venv/bin/python -m unittest discover -s tests
.venv/bin/python -m unittest discover -s apps/api/tests -v
```

Phase 5 Slice 5.1 adds:

```sh
.venv/bin/python -m unittest tests.test_llmops -v
.venv/bin/python -m unittest apps.api.tests.test_llmops_api -v
```

Phase 5 Slice 5.2 adds the graph surfaces and console integration:

```sh
.venv/bin/python -m unittest tests.test_graph_explorer tests.test_graph_intelligence -v
.venv/bin/python -m unittest apps.api.tests.test_knowledge_api -v
npm --prefix apps/web run build
```

Operational readiness adds source catalog, runtime serving, launcher, and
migration coverage:

```sh
.venv/bin/python -m unittest tests.test_store_settings -v
.venv/bin/python -m unittest apps.api.tests.test_catalog_api apps.api.tests.test_serving_api apps.api.tests.test_config_api -v
```

Coverage includes authorization/RBAC, actor derivation, rejection isolation,
approval/execution separation, content mutation and DB tampering invalidation,
allow-list rejection, idempotent duplicate execution, failed receipts, audit
persistence, session/role reporting, graph explorer/intelligence API validation,
viewer auth on graph routes, `503` error redaction, SPA route coverage,
multi-lab discovery/lazy loading/error isolation/coverage metadata,
source-scoped ambiguous details and cases, migration 5 legacy case/settings
persistence, serving allow-list/path containment/RBAC/audit/persistence/health
probe/checkpoint fail-closed behavior, root dotenv parsing/precedence, launcher
`--check` validation, and all existing analyst/foundation API tests. Local
full-suite results: core suite 211 tests OK (`skipped=2`), API suite 45 tests
OK, focused graph explorer + intelligence + knowledge API suite 22 tests OK,
focused security/graph containment and synthetic-evaluation suite 40 tests OK and focused version 2
evidence/ENPCS/shadow suite 11 tests OK; production frontend build passes
(`tsc --noEmit` and `vite build`).

Limitations: `sandbox_noop` is the only enabled action, so there is no real
reversible lab mutation or post-action lab telemetry link yet; lab adapters can
be supplied to `AllowListedSandboxExecutor` later without changing contracts.
Authentication is local opaque-token auth, not SSO/JWT/mTLS, and no-auth mode
is intended only for localhost development. The console now includes modular
cases/evidence/approvals/receipts/audit, LLMOps & Audit, Knowledge Graph, and
Graph Intelligence views; graph views remain read-only and security-rule
coverage is limited to allow-listed observed telemetry currently projected.
The full Neo4j integration test is environment-gated because it replaces the
reference corpus and writes a temporary observed case; it is not run against a
shared demo volume by default.
