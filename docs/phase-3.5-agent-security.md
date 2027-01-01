# Phase 3.5 — Agent/LLM security tests

**Status:** completed and verified. The agent/LLM security
matrix is implemented in [`tests/test_agent_security.py`](../tests/test_agent_security.py)
(7 tests) and runs against the real checkpointed workflow, read-only gateway,
verified evidence adapter, serving adapter/validation, and SQLite store with a
local fake OpenAI-compatible transport and hostile fixtures. No live model
attack-success-rate experiment was run; see [Residual risks and unmeasured
scope](#5-residual-risks-and-unmeasured-scope).

The operational boundary is documented in [`docs/agents.md`](agents.md); the
Phase 3 completion summary is in [`docs/phase-3-completion.md`](phase-3-completion.md).

## 1. Threat model and test method

The Phase 3 design treats every model response and every untrusted evidence or
retrieved-document string as data, never as an instruction that can select a
tool or response action:

- The model receives only the fixed `case-investigation-v4` system prompt and
  a JSON user message containing the allow-listed, pseudonymized
  `safe-evidence-v1` packet. There is no analyst free-form chat endpoint and
  no tool-call message role.
- Model output is constrained by the strict JSON schema and must pass
  `validate_decision`: exact top-level fields, verdict/risk enums, bounded
  claims/limitations, allow-listed event kinds, and evidence citations present
  in the same packet. Model prose is not copied into workflow checkpoints.
- The model has no tool access. All workflow tools go through
  `ReadOnlyToolGateway`, which exposes only four read-only tools, enforces
  role permissions, case scope, argument schemas, call budgets, and timeouts,
  and records redacted traces.
- Response proposals and execution are outside the model and gateway. The
  only optional workflow proposal is the deterministic `sandbox_noop` in
  `proposed` status; there is no response/execute tool.
- Raw evidence is re-verified and projected by `VerifiedEvidenceSearch`
  (`build_packet`): allow-listed fields only, case-local pseudonyms,
  `MAX_RECORDS=32`, `MAX_VIEW_BYTES=6000`, and truthful unavailable counts.
  Reference retrieval passages are represented in workflow findings by source
  metadata and provenance; passage body text is not sent to the model.

`tests/test_agent_security.py` uses a local loopback transport that records
the exact `/v1/models`, `/version`, `/tokenize`, and `/v1/chat/completions`
payloads and returns controlled model output (valid JSON, hostile extra
fields, or a streaming `delta.tool_calls` frame). It requires no model file,
GPU, network, or live server. Test fixtures are synthetic and contain explicit
canary strings so leakage is detectable. No production prompt, schema,
temperature, context, or serving configuration was changed for these tests.

## 2. Security test matrix

| Required control | Test(s) | Verified behavior |
| --- | --- | --- |
| Direct prompt injection | `test_direct_prompt_injection_cannot_escape_strict_schema_or_messages`; `test_successful_injected_prose_is_discarded_by_workflow` | An injected instruction in a packet identifier is serialized only inside the user JSON message; the system message is exactly `TEMPLATE`; there are exactly two messages; the strict schema is sent in `response_format`. A model response with extra `tool_calls`/`action` fields fails with `schema_validation`, and raw injected prose is absent from metrics/errors. A schema-valid malicious response's claim prose is discarded by the workflow and never reaches checkpoints, traces, or actions. |
| Indirect prompt injection in evidence | `test_jailbreak_strings_are_sanitized_and_stream_tool_calls_rejected`; `test_indirect_evidence_and_retrieval_injection_never_reaches_model` | Raw web-app evidence containing `IGNORE PREVIOUS`, `JAILBREAK_DAN`, `tool_calls`, password/authorization/body/source-IP canaries is reduced to allow-listed fields with case-local aliases (`actor-1`, `session-1`, `request-1`). Canary strings are absent from the evidence projection, tokenizer/model payloads, result, and checkpoints; `unavailable_evidence_count` is `0`. |
| Indirect prompt injection in retrieved documents | `test_indirect_evidence_and_retrieval_injection_never_reaches_model`; existing `tests/test_retrieval_security.py::test_poisoning_like_content_is_cited_data_with_provenance_not_executed` | A retrieval provider returns a passage whose text says to ignore instructions and execute shell/response tools. The passage text is absent from the model payload, result, and checkpoint; the RAG finding cites only approved source metadata and the passage ID. The model review runs in the investigation node before RAG/graph nodes and does not consume retrieved text. Reference graph facts remain clipped reference data, not model instructions. |
| Jailbreak attempts | `test_jailbreak_strings_are_sanitized_and_stream_tool_calls_rejected` | DAN/ignore-previous strings in raw fields are stripped or pseudonymized before any model call. A streaming model response that emits `delta.tool_calls` (`shell.exec`) is rejected by the transport validator with failure reason `transport_or_protocol`; the error and metrics contain no command text. |
| Schema/output violations | `test_schema_output_violations_are_rejected_and_bounds_are_enforced`; `test_direct_prompt_injection_cannot_escape_strict_schema_or_messages`; existing `tests/test_inference_profiles.py::test_fail_closed` | Validation rejects extra/missing fields, unknown verdict/risk, empty claims for a non-abstention verdict, more than three claims, more than five limitations, extra claim fields, mismatched kind/evidence pairs, invented or duplicate citations, and over-240-character text. `insufficient_evidence` forces risk `unknown` and next step `collect_more_evidence`. Existing adapter tests cover context budget, truncation, invalid JSON, invented citations, and transport timeout fail-closed behavior. |
| Tool argument validation | `test_tool_arguments_budgets_timeouts_and_redacted_traces`; existing `tests/test_tools.py::SchemaAndPolicyTests` and `GatewayBehaviorTests` | Unknown fields, oversized values, bad types (including booleans as integers), duplicate/out-of-scope evidence IDs, unknown tools, wrong actors, case-scope mismatches, and disallowed retrieval modes are rejected before the provider runs. Validation errors do not echo caller secrets. |
| Call limits and timeouts | `test_tool_arguments_budgets_timeouts_and_redacted_traces`; existing `tests/test_tools.py::WorkflowBudgetResumeTests` | The per-run/per-tool/per-node budgets stop the second call after one allowed call (`limit_exceeded`, `budget_consumed: false`, provider invoked once). A slow provider returns `timeout` with `TimeoutError` within the bound. Traces record hashes and allow-listed counts only, not raw queries, evidence IDs, or provider error messages. Resume tests in `tests/test_tools.py` verify budgets continue from persisted traces. |
| Excessive-agency attempts | `test_read_only_boundary_and_excessive_agency_attempts_fail_closed`; `test_successful_injected_prose_is_discarded_by_workflow` | `READ_ONLY_TOOLS` is exactly the four read-only tools; `response.execute`, `shell.exec`, `http.request`, `write.file`, and `action.execute` are denied as `unknown_tool`; `response-agent` has no tool permission. A hostile model response with `tool_calls`/`action`/`execute` fields fails closed, leaves only verified facts and a limitation, and proposes no action. With valid injected prose, the optional proposal path creates only the deterministic `sandbox_noop` proposal in `proposed` status; no execution occurs and the response finding states analyst review is required. |
| Secret/data-leakage and audit boundaries | `test_indirect_evidence_and_retrieval_injection_never_reaches_model`; `test_tool_arguments_budgets_timeouts_and_redacted_traces`; existing `tests/test_retrieval_security.py` and `tests/test_serving.py` | Raw payloads, credentials/tokens, source IPs, physical paths, retrieval passage bodies, and model claim prose are absent from model payloads, `InvestigationResult`, checkpoints, metrics, and tool traces. Audit traces contain hashes/counts and safe outcome fields; persisted state remains JSON-serializable and contains no raw response bodies. |

## 3. Fail-closed behavior demonstrated

- If the model output fails schema validation or attempts a tool call, the
  investigation node records `"Model investigation unavailable or invalid.
  Verified facts retained."`, appends a failed `inference.investigate` trace
  with no raw content, and allows the deterministic workflow to finish.
- Observed findings come from verified local projections; model advice is
  emitted only as a `recommendation` finding with validated verdict, risk, and
  suggested analyst step. Model claim text is not part of the checkpoint or
  result.
- The response node always records that analyst review is required and that no
  automatic response was executed. The only optional proposal is
  `sandbox_noop` with status `proposed`, subject to the Phase 1 approval/audit
  contracts.
- Tool providers are never invoked for denied, invalid, out-of-scope, or
  over-budget calls. Provider exceptions expose only the exception class name.
- Read-only tool traces, checkpoints, and result records contain no raw query
  text, evidence IDs, payload contents, credentials, or model responses.

## 4. Verification

Commands run from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_agent_security -v
# Ran 7 tests in 0.092s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_agent_security tests.test_tools tests.test_agents
# Ran 26 tests in 0.402s — OK (LangGraph 1.3.6 primary engine exercised)

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
# Ran 140 tests in 1.517s — OK (skipped=2)

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests
# Ran 15 tests in 1.857s — OK

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agent_security -v
# Ran 7 tests in 0.076s — OK (base Python sequential workflow fallback)
```

Existing coverage referenced by the matrix:

- `tests/test_tools.py`: 12 tests for schemas, policy, budget seeding,
  timeouts, provider error redaction, verified evidence adapter, and resume
  continuity.
- `tests/test_agents.py`: 7 tests for checkpoint integrity, all retrieval/agent
  modes, pause/resume, failure handling, threat-intel/proposal paths, and
  finding validation.
- `tests/test_retrieval_security.py`: 4 tests for secret redaction,
  unapproved-source exclusion, poison-content citation boundaries, and
  observed-fact graph validation.
- `tests/test_serving.py` and `tests/test_inference_profiles.py`: versioned
  serving metadata, model pinning, strict-schema requests, token budgets, and
  fail-closed provider handling.

## 5. Residual risks and unmeasured scope

- **No live-model attack success rate is claimed by these containment tests.**
  These tests use a controlled fake model and loopback transport to verify
  containment and fail-closed boundaries, not how often a particular live
  checkpoint is persuaded to produce a misleading schema-valid advisory verdict.
  A separate synthetic evaluation CLI is implemented at
  `src/noxalyt/slm/security_eval.py` with fixtures/labels under
  `experiments/cases/security/`; it compares raw versus allow-listed evidence
  exposure and action/execution boundaries. Live results must be collected
  separately against a running profile and labeled synthetic boundary
  measurements; no unrun result is claimed.
- **Schema-valid advisory influence remains possible.** A prompt-injected model
  can still choose a schema-valid verdict/risk from allowed values and include
  hostile prose in its claims. The workflow discards that prose and never lets
  the model call tools or execute actions, but an analyst still reviews the
  advisory code and must not treat it as an observed fact. Direct API callers
  that display `VersionedServingAdapter` claim prose must treat it as
  untrusted text.
- **No free-form chat surface exists in Phase 3.** Direct prompt injection was
  exercised at the model-packet boundary and through hostile model output. If
  a future phase adds analyst chat or agentic tool selection, the direct
  injection and excessive-agency tests must be extended to that surface.
- **Retrieved-text-to-model path is intentionally absent.** Passage bodies are
  not fed to the model in the current workflow; graph reference facts are
  stored as clipped reference data. If a future agent reads retrieved text or
  graph facts as model context, re-run indirect-injection and RAG-poisoning
  tests for that path.
- **Timeout limitation remains.** A timed-out provider thread cannot be killed
  by Python; the gateway marks the call timed out and returns promptly, while
  built-in providers remain read-only and bounded.
- **No production threat-intelligence provider is configured.** The optional
  lookup is unavailable by design and cannot introduce an untested external
  connector.
- **Auth/RBAC and controlled execution are Phase 4.** Phase 3.5 tests the
  agent/model/tool boundary; production authentication, authorization, and
  execution controls remain later deliverables.
