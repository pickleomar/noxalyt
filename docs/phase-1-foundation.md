# Phase 1 foundation: contracts, walking skeleton, and state

Phase 1 establishes the stable boundaries for the later SOW phases. It does
**not** implement real retrieval, Neo4j, LangGraph, SLM workflow execution,
RBAC, dashboard views, or a real lab response. Those replace the deterministic
stubs through the same interfaces without changing the API/case shapes.

**Later status:** Phase 2 replaced retrieval, Phase 3 added the stateful
workflow/serving/security slices, and Phase 4 replaced the response stubs with
the policy gate, allow-list executor, separate approval/execution endpoints,
idempotent receipts, and local auth/RBAC. The current API is documented in
[`docs/api.md`](api.md) and the Phase 4 record is
[`docs/phase-4-completion.md`](phase-4-completion.md).

## Shared contracts

`src/noxalyt/contracts.py` defines the lab-agnostic contracts:

- Retrieval: `RetrievalRequest`, `Passage`, `GraphFact`, `RetrievalResult`
- Workflow: `WorkflowConfig`, `ActionProposal`, `InvestigationResult`
- Controlled response: `ApprovalDecision`, `ExecutionReceipt`
- Audit/LLMOps: `RunRecord`, `AuditEvent`

Keep lab-specific projections (`web-audit-v1`, ENPCS semantics) in adapters,
not in these shared types.

## Ports and Phase 1 adapters

| Boundary | Interface | Phase 1 implementation | Later replacement |
|---|---|---|---|
| Retrieval | `noxalyt.retrieval.RetrievalService` | `FakeRetrievalService` | Phase 2 vector/graph/hybrid service |
| Workflow | `noxalyt.agents.WorkflowRunner` | `FakeWorkflowRunner` | Phase 3 LangGraph/SLM workflow |
| Approval | `noxalyt.response.ApprovalGate` | `FakeApprovalGate` alias | Phase 4 `PolicyApprovalGate` (implemented) |
| Execution | `noxalyt.response.SandboxExecutor` | `FakeSandboxExecutor` alias | Phase 4 `AllowListedSandboxExecutor` (implemented; `sandbox_noop` only) |
| Audit | `noxalyt.llmops.AuditStore` | `SqliteStateStore` | Phase 5 LLMOps experiment store |
| Case read | `noxalyt.state.CaseStore` | `SqliteStateStore` | remains compatible with existing `cases` table |

The Phase 1 response action is deliberately named `sandbox_noop` and only the
`stub-sandbox` target is accepted. It never touches a lab.

## Persistence

`SqliteStateStore` uses the existing analyst case database path
(`data/local/cases.sqlite3` by default) and adds versioned schema migration 1
(later phases add migrations 2, 3, and 4 for checkpoints/locks, controlled
response hashes/claims/idempotency, and LLMOps runs/config versions):

- `schema_migrations`
- `cases` — unchanged existing schema
- `workflow_runs`
- `action_proposals`
- `approval_decisions`
- `execution_receipts`
- `audit_events`

The existing `cases` API remains compatible. New tables use JSON columns for
contract payloads so Phase 2–4 can extend implementation behavior without
rewriting the case snapshot format.

## Walking-skeleton API

Mounted by `apps.api.main:create_app` through
`apps/api/foundation_routes.py`:

- `POST /api/cases/{case_id}/workflow-runs`
  - Optional JSON config: `model`, `prompt_version`, `retrieval_mode`,
    `agent_mode`, `serving_config_id`.
  - Runs the configured workflow stub, persists the run/proposal, and writes
    redacted audit events.
- `GET /api/cases/{case_id}/workflow-runs`
- `GET /api/workflow-runs/{run_id}`
- `GET /api/cases/{case_id}/proposals`
- `GET /api/proposals/{proposal_id}`
- `POST /api/proposals/{proposal_id}/decision`
  - Body: `{"decision": "approved" | "rejected", "actor": "...", "reason": "..."}`
  - Persists one exact-proposal decision. As of Phase 4 this does **not**
    execute; an approved proposal requires a separate
    `POST /api/proposals/{proposal_id}/execute` request (admin role when auth
    is enabled). See [`docs/api.md`](api.md).
- `GET /api/proposals/{proposal_id}/receipts`
- `GET /api/cases/{case_id}/audit-events`

These endpoints are intentionally a foundation skeleton. They do not replace
the existing dashboard routes or SLM investigation routes.

## Phase 1 environment check

Checked:

- Python `3.14.10`, project `.venv` available.
- FastAPI `0.168.1`, Uvicorn `0.58.0`, httpx `0.29.0` available in `.venv`.
- Node `v24.22.2`, npm `11.19.1` available.
- Docker `28.5.2` and Docker Compose `2.40.3` available.
- Ollama models present: `qwen3.5:4b`, `qwen3.5:2b`, a MiST 8B GGUF, and an
  additional Qwen 8B model.
- Not installed yet: `langgraph`, `neo4j`, `sentence_transformers`, `numpy`,
  `sklearn`.

Phase 2/3 must either add the needed dependencies to project requirements or
keep a documented local fallback behind the adapter interfaces. Do not claim
Neo4j, LangGraph, or embedding-model support until those dependencies are
actually installed and exercised.

## Tests

Core suite:

```sh
python3 -m unittest discover -s tests
```

API suite:

```sh
.venv/bin/python -m unittest discover -s apps/api/tests
```

Coverage added in Phase 1:

- `tests/test_foundation.py` — contract shapes, retrieval modes, workflow stub,
  exact-proposal approval/execution rules, migration idempotence, persistence,
  and audit scoping.
- `apps/api/tests/test_foundation_api.py` — full walking-skeleton API flow,
  rejection behavior, validation errors, audit events, and reload persistence.
