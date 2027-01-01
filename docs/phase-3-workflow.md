# Phase 3.1: stateful investigation workflow

**Status:** the stateful workflow/checkpoint slice is implemented and verified.
Read-only tool gateway enforcement (3.2) is documented in
[`docs/agents.md`](agents.md) and integrated into the nodes. Versioned SLM
serving (3.3) is implemented under `src/noxalyt/serving/` and documented in
[`docs/slm-investigation.md`](slm-investigation.md). Phase 3.4 inference
optimization experiments are documented in
[`docs/phase-3.4-inference-optimization.md`](phase-3.4-inference-optimization.md);
the full security matrix (3.5) is documented in
[`docs/phase-3.5-agent-security.md`](phase-3.5-agent-security.md), and the
Phase 3 completion summary is [`docs/phase-3-completion.md`](phase-3-completion.md).
The analyst API defaults to `FakeWorkflowRunner` when no serving profile is
configured. Setting `NOXALYT_SERVING_PROFILE` wires `StatefulWorkflowRunner`
with `propose_action=True`, so the real six-node workflow creates the
deterministic `sandbox_noop` proposal in `proposed` status while approval and
execution remain separate analyst/admin actions. An explicitly injected runner
retains control.

## 1. Dependency decision

LangGraph was verified in the project `.venv` on Python `3.14.10`:

- `langgraph==1.3.6` (pin recorded in [`requirements-agents.txt`](../requirements-agents.txt));
- its resolved runtime includes `langchain-core==1.9.8`,
  `langgraph-checkpoint==4.4.2`, `langgraph-prebuilt==1.2.0`,
  `langgraph-sdk==0.4.17`, and `xxhash==4.1.0`;
- a six-node `StateGraph` compiled, streamed node-by-node, and supported
  resuming from a checkpointed `next_node` through a conditional entry edge.

LangGraph is the primary orchestration engine. A small, documented sequential
fallback in `src/noxalyt/agents/graph.py` executes the same node functions and
checkpoint protocol when the optional dependency is absent (for example, the
system-Python base test environment). The fallback is not a second workflow
implementation; checkpoints remain in Noxalyt's SQLite state store.

## 2. Implemented modules

| Module | Responsibility |
|---|---|
| `src/noxalyt/agents/state.py` | Versioned JSON workflow state (`workflow-state-v1`), safe alert context, canonical hashes, finding construction/validation, provenance allow-list filtering, and `InvestigationResult` building. |
| `src/noxalyt/agents/nodes.py` | Deterministic `triage`, `investigation`, `rag`, `knowledge_graph`, `threat_intelligence`, and `response` nodes. |
| `src/noxalyt/agents/graph.py` | LangGraph `StateGraph` topology with conditional start at `next_node`; sequential fallback with identical node execution. |
| `src/noxalyt/agents/runner.py` | `StatefulWorkflowRunner.start` / `run` / `resume`, durable node checkpoints, run leases, safe failure results, and no-rerun resume validation. |
| `src/noxalyt/state/store.py` | SQLite schema migration 2 (`workflow_checkpoints`, `workflow_run_locks`) plus checkpoint/lock methods. |
| `apps/api/foundation_routes.py` | Injected stateful runner support: start persists paused/failed/completed runs, `POST /api/workflow-runs/{run_id}/resume`, and `GET /api/workflow-runs/{run_id}/checkpoints`. |
| `src/noxalyt/contracts.py` | Backward-compatible optional `retrieval_provenance` field on `InvestigationResult`. |

The existing `OllamaClient`, benchmark runner/splits, prompt version, fake
defaults, and Phase 1/2 contracts remain unchanged.

## 3. Workflow behavior

### Node sequence and modes

All runs execute the same ordered nodes:

`triage -> investigation -> rag -> knowledge_graph -> threat_intelligence -> response`

- `WorkflowConfig.agent_mode` selects actor attribution: `single` uses
  `single-agent`; `multi` uses role-specific agents (`triage-agent`,
  `investigation-agent`, `knowledge-agent`, `intelligence-agent`, and
  `response-agent`). Tool traces record the actor for each step. This slice
  establishes deterministic orchestration and permissions; model-backed
  reasoning is added in the serving slice.
- `WorkflowConfig.retrieval_mode` controls reference lookups without changing
  the workflow contract:
  - `none`: no retrieval calls; explicit skipped/unavailable traces and limitation;
  - `vector`: RAG node calls the retrieval adapter in `vector` mode;
  - `graph`: knowledge-graph node calls the adapter in `graph` mode;
  - `hybrid`: RAG calls `vector` and knowledge-graph calls `graph`, combining
    both provenance sets without duplicate references.
- `none` and all reference modes work with the Phase 2 `LocalRetrievalService`
  and with `FakeRetrievalService` for deterministic tests.

### Findings, facts, hypotheses, and proposals

Findings use a strict schema with `epistemic_status` in `observed`,
`hypothesis`, `reference`, `limitation`, or `recommendation`:

- **Observed** findings must cite case evidence IDs that were present on the
  alert; the workflow never invents evidence IDs.
- **Reference** findings must cite retrieval passage IDs or graph fact
  identities returned by the retrieval adapter.
- **Hypotheses** require valid supporting citations and remain in a separate
  `hypotheses` list; the deterministic slice does not promote them into
  observed facts.
- **Recommendations/limitations** may be uncited when they describe a gap or a
  required human safeguard.
- Unknown citations, duplicate finding IDs, invalid statuses, and uncited
  observed/reference/hypothesis findings fail validation before a result is
  returned.

`InvestigationResult` includes structured findings, evidence IDs, retrieval
references, sanitized retrieval provenance, checkpoint summaries, redacted tool
traces, limitations, and proposals. The deterministic response node does not
propose executable actions unless the runner is explicitly constructed with
`propose_action=True` (used to exercise the approval/audit contracts without
executing anything). Even then the only action is the existing `sandbox_noop`
stub; the response node never executes actions.

Threat-intelligence lookup and operational evidence search are injected
read-only provider boundaries in this slice, and both are invoked only through
`ReadOnlyToolGateway` with strict schemas, scoped permissions, call budgets,
timeouts, and redacted traces. When no provider is configured, the nodes record
explicit unavailable traces and limitations instead of fabricating results.
See [`docs/agents.md`](agents.md) for the Phase 3.2 tool gateway contract.

### Checkpoint and resume semantics

`StatefulWorkflowRunner`:

1. Validates workflow config and creates a JSON state with canonical config
   hash and case snapshot hash.
2. Streams LangGraph nodes, persisting a `workflow_checkpoints` row after every
   completed node (sequence = number of completed nodes).
3. Stores integrity hashes for state and config, plus the case snapshot hash.
4. Supports a testing/demo pause via `stop_after_node`; a paused result is
   persisted by the API with status `paused`.
5. Resumes from the latest checkpoint, validates checkpoint schema, hashes,
   node order, next node, and the supplied case snapshot, then starts LangGraph
   at `next_node`. Completed nodes are never rerun. If the final node
   checkpoint exists but the API has not persisted the run yet (for example,
   a process stopped just before finalization), resume returns the completed
   snapshot without rerunning nodes or creating duplicate proposals. The API
   returns `409` when an already-persisted run is completed.
6. Uses short-lived SQLite run leases to reject concurrent resume attempts.

Checkpoints are sufficient to resume even when no final `workflow_runs` row
exists yet. Resume validation rejects tampered checkpoint state/config hashes,
identity mismatches, out-of-order node histories, and changed case snapshots.
A retrieval/provider failure is recorded safely as a trace and limitation; an
unexpected node failure returns a `failed` result with sanitized error type
only, leaving the last successful checkpoint available for recovery.

## 4. Data protection

- Nodes do not directly read raw incident payloads. The `evidence.search`
  adapter re-verifies raw records and projects only allow-listed fields through
  the existing safe evidence packet builder; triage/investigation metadata uses
  an allow-listed alert summary (`alert_id`, `rule_id`, `triggered_at`,
  evidence count) redacted with the shared `redact_text()` helper.
- Checkpoint state does not contain raw evidence references, alert usernames,
  source IPs, request/response bodies, file contents, SQL text, credentials, or
  flag values; the case snapshot is represented only by its SHA-256 hash.
- Retrieval provenance is filtered through an allow-list; raw query text is
  excluded and only a query SHA-256 appears in tool traces.
- Tool traces contain tool/node/actor/status, mode, backend, counts, limit, and
  hashed query references suitable for audit.
- No held-out ENPCS/Market-lab labels or expected answers are used.

## 5. API integration

`create_app` / `create_foundation_router` keep the existing fake defaults.
Passing `workflow_runner=StatefulWorkflowRunner(store, ...)` enables the new
workflow. New routes:

- `POST /api/workflow-runs/{run_id}/resume` — resumes from the latest
  checkpoint; `409` if already completed; `422` for checkpoint/snapshot errors;
- `GET /api/workflow-runs/{run_id}/checkpoints` — returns checkpoint summaries
  (no state payloads).

Start/resume audit events are `workflow.paused`, `workflow.failed`,
`workflow.completed`, and `workflow.resumed`; proposal audits remain
`proposal.created` and feed the existing approval/execution routes.

## 6. Verification


```sh
python3 -m unittest discover -s tests
# 101 tests OK, 3 optional skipped (base Python; sequential fallback)

.venv/bin/python -m unittest tests.test_agents -v
# 7 tests OK (LangGraph 1.3.6 primary engine exercised)

.venv/bin/python -m unittest discover -s apps/api/tests
# 14 tests OK
```

Coverage added:

- `tests/test_agents.py` — migration 2/checkpoint integrity/locks, all four
  retrieval modes in single/multi modes, citations, resume without rerunning
  completed nodes, snapshot/lock rejection, safe retrieval failure, optional
  threat-intel provider and proposal path, redaction checks, finding validation,
  and LangGraph engine verification when installed.
- `apps/api/tests/test_agents_api.py` — paused start, checkpoint listing,
  resume, audit events, duplicate-resume rejection, and missing-resource
  handling.
- `tests/test_foundation.py` — updated migration-version assertion to cover
  schema migrations 1 and 2.

## 7. Later Phase 3 slices and remaining caveats

Versioned SLM serving (3.3) is implemented under `src/noxalyt/serving/` and
documented in [`docs/slm-investigation.md`](slm-investigation.md). Phase 3.4
inference optimization experiments and their scope decisions are documented in
[`docs/phase-3.4-inference-optimization.md`](phase-3.4-inference-optimization.md).
Phase 3.5 agent/LLM security tests are recorded in
[`docs/phase-3.5-agent-security.md`](phase-3.5-agent-security.md), and the
Phase 3 completion summary is [`docs/phase-3-completion.md`](phase-3-completion.md).
The workflow nodes remain deterministic with optional evidence-only model
advice; full six-node end-to-end live workflow latency and live-model
attack-success rates remain unmeasured.
