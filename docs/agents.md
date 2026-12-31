# Phase 3 agents and read-only tool gateway

**Status:** Phase 3.2 read-only tool gateway is implemented and verified.
Versioned SLM serving (3.3) is implemented under `src/noxalyt/serving/` and
documented in [`docs/slm-investigation.md`](slm-investigation.md); Phase 3.4
inference comparisons and optimization scope decisions are documented in
[`docs/phase-3.4-inference-optimization.md`](phase-3.4-inference-optimization.md).
The full agent/LLM security matrix (3.5) remains for the next Phase 3 slice.
The analyst API still defaults to `FakeWorkflowRunner`;
`StatefulWorkflowRunner` is injected explicitly and now runs every read-only
tool call through the gateway.

## 1. Scope and safety boundary

The gateway is internal to workflow execution. It exposes exactly four
read-only tools and cannot represent response/execution actions:

| Tool | Purpose | Bounded provider |
|---|---|---|
| `evidence.search` | Search verified case evidence through the safe packet projection. | `VerifiedEvidenceSearch` adapter (or injected callable). |
| `retrieval.search` | Query approved reference knowledge through the existing retrieval adapter. | `RetrievalService` (`vector` or policy-allowed `hybrid`). |
| `graph.query` | Query approved knowledge-graph facts. | `RetrievalService` in `graph` mode. |
| `threat_intel.lookup` | Look up approved threat-intelligence context. | Optional injected lookup; unavailable when unconfigured. |

Response proposals and execution remain in the separate response/approval
path. No `response.*` tool is registered, and the gateway has no write,
execute, shell, HTTP, or arbitrary-provider registration method.

## 2. Modules

| Module | Responsibility |
|---|---|
| `src/noxalyt/tools/schemas.py` | Strict argument schemas and fail-closed validation for all four tools. Rejects unknown fields, bad types, booleans-as-integers, oversized queries/counts, duplicate evidence IDs, and invalid modes without echoing caller values. |
| `src/noxalyt/tools/policy.py` | `ToolPolicy` and `policy_for_workflow(agent_mode, retrieval_mode)`: actor/tool permissions, allowed retrieval-search modes, call budgets, and timeout settings. |
| `src/noxalyt/tools/gateway.py` | `ReadOnlyToolGateway`: case scoping, permission checks, schema validation, budget checks, timeout enforcement, provider dispatch, redacted traces, and typed results. |
| `src/noxalyt/tools/adapters.py` | `VerifiedEvidenceSearch`: wraps the existing safe evidence packet builder instead of exposing raw evidence. |
| `src/noxalyt/agents/nodes.py` | Investigation, RAG, graph, and threat-intel nodes call the gateway and record its traces; response safeguards remain local and execute nothing. |
| `src/noxalyt/agents/runner.py` | Builds a per-run gateway bound to the case ID, allowed evidence IDs, persisted traces, and workflow policy; reconstructs remaining budgets on resume. |

## 3. Schemas

All tools require a non-empty `case_id` matching the run's bound case. Unknown
fields are rejected.

- `evidence.search`: `case_id`, optional `evidence_ids` (1-32 unique IDs from
  the case scope), optional `max_records` (integer 1-32, default 32).
- `retrieval.search`: `case_id`, `query` (1-512 chars), `mode`
  (`vector|graph|hybrid`), optional `limit` (integer 1-5, default 3).
- `graph.query`: `case_id`, `query` (1-512 chars), optional `limit` (1-5).
- `threat_intel.lookup`: `case_id`, `query` (1-512 chars), optional `limit` (1-5).

`evidence.search` omitting `evidence_ids` resolves to the case's cited evidence
IDs in alert order. Explicit evidence IDs outside the case scope are denied
before the provider is called.

## 4. Scoped permissions

`policy_for_workflow` builds least-privilege permissions from the workflow
config:

| Workflow mode | Actors and allowed tools |
|---|---|
| `single` | `single-agent`: `evidence.search`; plus `retrieval.search` when vector/hybrid; `graph.query` when graph/hybrid; `threat_intel.lookup` when retrieval is not `none`. |
| `multi`, `none` | `triage-agent`/`investigation-agent`: `evidence.search`; `knowledge-agent`, `intelligence-agent`, `response-agent`: no tools. |
| `multi`, `vector` | `knowledge-agent`: `retrieval.search` (`vector` mode only); `intelligence-agent`: `threat_intel.lookup`. |
| `multi`, `graph` | `knowledge-agent`: `graph.query`; `intelligence-agent`: `threat_intel.lookup`. |
| `multi`, `hybrid` | `knowledge-agent`: `retrieval.search` (`vector`/`hybrid` modes) and `graph.query`; `intelligence-agent`: `threat_intel.lookup`. |

`triage-agent` and `investigation-agent` can use evidence search;
`knowledge-agent` cannot call evidence search; `intelligence-agent` cannot call
retrieval; `response-agent` has no read tools. Mode mismatches (for example
calling `retrieval.search` in `graph` mode or requesting a disallowed
retrieval mode) fail closed with a `denied` trace.

## 5. Budgets, timeouts, and resume

Defaults per run:

- `max_calls_per_run = 8`
- `max_calls_per_tool = 3`
- `max_calls_per_node = 3`
- `timeout_seconds = 5.0`

A call is counted (`budget_consumed: true`) once it passes permission, schema,
scope, and budget checks and is about to reach its provider (including an
unavailable provider or provider error/timeout). Denied, invalid, and
over-budget calls are traced but do not consume budget. Budget checks happen
before invocation; the first limit hit returns status `limit_exceeded` with
reason `max_calls_per_run`, `max_calls_per_tool`, or `max_calls_per_node`.

Every gateway trace carries `gateway: "read-only-v1"`, `call_index`,
`budget_consumed`, tool/node/actor, status, and argument/query SHA-256 hashes.
On `resume`, `StatefulWorkflowRunner` seeds the new gateway from the persisted
`tool_traces` in the latest checkpoint, so consumed budgets and trace call
indexes continue rather than reset. Resume should use the same (or stricter)
`ToolPolicy` as the original run.

Timeouts use a bounded worker call and return `status: "timeout"` with
`error_type: "TimeoutError"`. Python cannot forcibly kill a running thread, so
a timed-out provider thread may finish in the background; all built-in
providers are read-only and bounded. Provider exception messages are never
traced or persisted; only the exception class name appears.

## 6. Redacted traces

Gateway traces contain no raw queries, evidence IDs, evidence payloads,
credentials, tokens, file contents, SQL text, or provider error messages. They
record only allow-listed metadata such as:

```json
{
  "trace_id": "tool-02",
  "gateway": "read-only-v1",
  "call_index": 2,
  "tool": "retrieval.search",
  "node": "rag",
  "actor": "single-agent",
  "status": "ok",
  "budget_consumed": true,
  "args_sha256": "…",
  "query_sha256": "…",
  "mode": "vector",
  "limit": 3,
  "backend": "phase-1-stub",
  "result_count": 1,
  "passage_count": 1,
  "graph_fact_count": 0,
  "provenance_count": 1
}
```

Evidence traces add `requested_evidence_count`, `returned_count`,
`unavailable_evidence_count`, `truncated_count`, and
`projection: "safe-evidence-v1"`. Traces are stored in workflow state,
checkpoints, and `InvestigationResult.tool_traces` for later audit/LLMOps
surfaces.

## 7. Operational evidence search

`VerifiedEvidenceSearch(case, evidence_root, web_audit=False)` reuses
`noxalyt.slm.evidence.build_packet`:

- raw records are re-verified against `raw_refs` and `raw_sha256` under the
  evidence root;
- only allow-listed fields are projected, correlatable identifiers are
  pseudonymized per case, and `MAX_RECORDS = 32` / `MAX_VIEW_BYTES = 6000`
  bounds remain in force;
- `unavailable_evidence_count` truthfully reports unresolved records and is
  surfaced as a limitation rather than fabricated evidence;
- raw records and physical paths are never returned to nodes, traces,
  checkpoints, or model packets.

The investigation node cites only resolved safe-view evidence IDs and records
a limitation when records are unavailable or the search window is truncated.

To enable operational evidence search with the stateful runner:

```python
from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.tools import policy_for_workflow

runner = StatefulWorkflowRunner(
    store,
    evidence_root=ROOT,
    tool_policy=policy_for_workflow("multi", "hybrid", timeout_seconds=5.0),
)
```

The runner accepts an optional `evidence_search_provider` callable and
`tool_policy`; if no evidence provider or `evidence_root` is supplied, the
gateway records an explicit unavailable trace/limitation for evidence search.
The same optional boundary applies to `threat_intel_lookup`.

## 8. Verification

```sh
python3 -m unittest tests.test_tools -v
# 12 tests OK (base Python, sequential workflow fallback)

.venv/bin/python -m unittest tests.test_tools tests.test_agents -v
# 19 tests OK (LangGraph 1.3.6 primary engine exercised)

python3 -m unittest discover -s tests
# 120 tests OK, 3 optional skipped

.venv/bin/python -m unittest discover -s apps/api/tests
# 14 tests OK
```

Coverage added in `tests/test_tools.py`:

- strict schemas, unknown fields, bad types, bounds, and safe error text;
- permission, case-scope, evidence-scope, mode, and unknown-tool denials;
- read-only registry and absence of response tools;
- redacted traces and provider error/timeout handling;
- per-run/per-tool/per-node budgets and resume seeding from persisted traces;
- optional threat-intel provider behavior;
- verified evidence projection, pseudonymization, missing-record reporting, and
  runner integration with evidence-root verification;
- pause/resume budget continuity across hybrid workflow nodes.

## 9. Remaining limitations and next work

- The deterministic nodes are not yet model-backed. Versioned SLM serving
  (3.3) is available as a standalone adapter/registry for model-backed work,
  and integration of model-backed reasoning into the workflow nodes remains
  future work.
- A real approved threat-intelligence provider is not configured in this
  slice; the optional injection boundary and explicit unavailable behavior are
  in place.
- The timeout worker cannot terminate a non-cooperative provider thread; future
  serving adapters should keep providers bounded and cancellation-friendly.
- Prompt-injection, model-output validation, and excessive-agency security
  matrix tests belong to Phase 3.5; this slice covers tool-boundary enforcement
  and safe trace behavior.
