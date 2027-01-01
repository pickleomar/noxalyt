# Security evaluation matrix and mitigations

**Status:** The SOW LLM-security categories are covered by implemented
boundaries and automated containment tests. All focused security suites pass.
This matrix records what was actually exercised and the honest limits; it is
not a claim of live-model attack-success-rate measurement.

## 1. Method and scope

The evaluation combines adversarial automated tests with architectural
controls:

- **Adversarial containment tests** run against the real checkpointed workflow,
  read-only tool gateway, verified evidence adapter, versioned serving adapter
  and validator, controlled-response policy, SQLite state/audit store, graph
  explorer/integration, and API auth using local fake transports and hostile
  fixtures. They prove fail-closed behavior and absence of leaked canaries, not
  how often a specific live model can be persuaded by an attack.
- **Boundary controls** restrict what model or graph text can do: models see
  only a fixed system prompt and an allow-listed pseudonymized JSON packet; they
  have no tool-call channel, no response-action channel, and no free-form chat
  endpoint. Tools are deterministic and read-only. Responses require a separate
  proposal, attacker-visible content hash, analyst decision, and admin execution
  over an allow-listed no-op target.
- **No live-model jailbreak/ASR experiment was claimed from the containment
  tests.** A separate synthetic security-boundary evaluation harness is
  implemented in `src/noxalyt/slm/security_eval.py` with fixtures under
  `experiments/cases/security/`; see §3.1. One removed or changed deployment
  assumption (for example, feeding retrieval text into a future model prompt)
  requires extending these tests; see §4.

Focused verification run:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_agent_security tests.test_retrieval_security \
  tests.test_response_security tests.test_graph_explorer \
  tests.test_graph_intelligence tests.test_security_eval -q
# Ran 40 tests — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_web_audit_v2 -q
# Ran 11 tests — OK
```

API auth/RBAC, graph, LLMOps/audit, serving-profile, catalog, and session tests
are in `apps/api/tests/test_response_api.py`, `test_knowledge_api.py`,
`test_llmops_api.py`, `test_serving_api.py`, `test_catalog_api.py`,
`test_config_api.py`, and the foundation API suite. Catalog/serving errors and
audit payloads stay metadata-only (no raw file contents, arbitrary paths,
tokens, credentials, or `served_model` values). Full local suites: core 198
tests OK (`skipped=2`), API 45 tests OK; focused state/catalog/serving/config
suites 19 tests OK.

## 2. Matrix

| SOW category | Implemented mitigations | Verified tests / evidence | Residual risk and unmeasured scope |
| --- | --- | --- | --- |
| **Prompt injection (direct)** | Fixed `case-investigation-v4` system prompt; only two messages (fixed system + allow-listed user JSON); strict JSON schema with `response_format`; no tool/action message role; model prose is not copied into workflow checkpoints, traces, or actions; model has no tool access. | `tests.test_agent_security`: `test_direct_prompt_injection_cannot_escape_strict_schema_or_messages`, `test_successful_injected_prose_is_discarded_by_workflow`. Hostile packet identifiers stay inside user JSON, extra `tool_calls`/`action` output fails `schema_validation`, and schema-valid hostile prose is discarded. | A live model can still emit a schema-valid advisory verdict/risk influenced by prompt content; analysts must treat the advisory as untrusted. Live-model injection success rate unmeasured. |
| **Indirect prompt injection (evidence)** | `safe-evidence-v1` legacy projection is preserved; versioned `safe-evidence-v2`/`web-audit-v2` uses an explicit allow-list, case-local pseudonyms, bounded view (`MAX_RECORDS=32`, `MAX_VIEW_BYTES=6000`), anchor/trigger and high-signal prioritization, truthful `unavailable_evidence_count`, separate verified-but-omitted `omitted_evidence_count`, and raw-line re-verification against the evidence index. Raw paths, queries, payloads, credentials, tokens, bodies, SQL, flag/file contents, and free-text fields are excluded; additive fields (`method`, route template `route`, validated token metadata, `section`/`adoption_source`, allow-listed `jwt_rejected` outcomes, and bounded semantic booleans/categories) are regex/allow-list validated. | `tests.test_agent_security`: `test_jailbreak_strings_are_sanitized_and_stream_tool_calls_rejected`, `test_indirect_evidence_and_retrieval_injection_never_reaches_model`; `tests.test_web_audit_v2`: projection resolution, budget/omitted/unavailable accounting, anchor/trigger prioritization, strict safe-field rejection, live case/retrieval parity, and malformed JWT metadata tests; `tests.test_web_semantics`: raw-record semantic finding verification and tamper rejection. Canary password/authorization/body/source-IP and `IGNORE PREVIOUS`/`JAILBREAK_DAN` strings are absent from projections, tokenizer/model payloads, results, and checkpoints; `unavailable_evidence_count` is `0` for the verified fixture. | New evidence kinds or fields must be added only through the allow-list with redaction tests. Archived captures predate newly instrumented fields and must not be edited; fresh captures are required to evaluate them. Raw payload display in the analyst UI is separately gated to verified evidence inspection and never sent to the model. |
| **Indirect prompt injection / RAG poisoning (retrieved documents, reference graph)** | Approved-source ingestion only (`review_status=approved`); secret redaction before index/graph; retrieval passage bodies are cited data with metadata/provenance and are **not** sent to the model in the current workflow; model review runs before RAG/graph nodes; graph reference facts are clipped reference data, not instructions; observed graph rejects model-hypothesis types/relationships and evidence-less nodes; Graph Intelligence evaluates only observed evidence-backed relationships for security rules. | `tests.test_retrieval_security`: `test_secrets_are_redacted_before_index_graph_and_provenance`, `test_unapproved_sources_are_excluded_from_corpus_index_and_graph`, `test_poisoning_like_content_is_cited_data_with_provenance_not_executed`, `test_observed_facts_reject_model_hypotheses_and_missing_evidence`; `tests.test_agent_security`: `test_indirect_evidence_and_retrieval_injection_never_reaches_model`; `tests.test_graph_intelligence` security-scope tests. | If a future agent feeds retrieved passage bodies or graph text into model context, the poisoning path is new and must be tested again. Exhaustive adversarial RAG poisoning is not claimed; only hostile fixture containment and provenance boundaries are verified. |
| **Jailbreak attempts** | Raw fields stripped/pseudonymized before model call; streaming `delta.tool_calls` rejected as `transport_or_protocol`; schema violations fail closed with a redacted reason; deterministic workflow continues with verified facts rather than trusting the model. | `tests.test_agent_security`: `test_jailbreak_strings_are_sanitized_and_stream_tool_calls_rejected`, `test_schema_output_violations_are_rejected_and_bounds_are_enforced`. DAN/ignore-previous fixture strings do not reach payloads; hostile `shell.exec` tool-call frame is rejected; errors/metrics contain no command text. | This is containment/jailbreak-resistance behavior, not measured model robustness against a live jailbreak corpus; ASR is unmeasured. |
| **Data leakage / secret handling** | Raw payloads, credentials, tokens, request bodies, SQL text, file contents, flag values, and raw queries are excluded from model packets, retrieval index/graph, audit/trace/checkpoint records, LLMOps registry/projections, observed graph, and UI views. Projection/registry/config hashing accepts only aggregate/redacted metadata; errors expose exception class names, not adapter details. Live Market/ENPCS instrumentation records only allow-listed method/route-template and bounded JWT header metadata; malformed or oversized Authorization headers never break capture and token strings/claims are discarded. Bearer tokens live in tab `sessionStorage` only and are sent as `Authorization: Bearer`, never in URLs. | `test_agent_security` leakage canaries; `test_retrieval_security.test_secrets_are_redacted_before_index_graph_and_provenance`; `test_response_security.test_executor_fails_closed_without_leaking_adapter_errors`; `tests.test_graph_explorer` security/projection tests; `tests.test_web_audit_v2` safe-field/JWT metadata tests; `tests.test_llmops` redacted ingestion/idempotence tests; `apps.api.tests.test_llmops_api` and `test_knowledge_api` redaction/`503` tests. | Local opaque-token auth is not production SSO/JWT/mTLS; local no-auth mode is for localhost development only. Secret redaction is pattern-based and must be regression-tested as new event formats are ingested. |
| **Insecure tool use** | `ReadOnlyToolGateway` exposes exactly four read-only tools; per-role permissions; strict argument schemas (unknown fields, type/bool confusion, oversized values, duplicate/out-of-scope IDs rejected); case-scope and retrieval-mode checks; per-run/tool/node budgets and timeouts; redacted traces store hashes/counts only; model has no tool invocation channel. | `tests.test_agent_security`: `test_tool_arguments_budgets_timeouts_and_redacted_traces`, `test_read_only_boundary_and_excessive_agency_attempts_fail_closed`; `tests.test_tools` schema/policy/budget/timeout/resume tests; `tests.test_agents` workflow tool tests. Second over-budget call is denied before provider invocation; slow provider returns `timeout`; unknown tools/`response.execute`/`shell.exec`/`http.request`/`write.file`/`action.execute` fail as `unknown_tool`. | A timed-out Python thread cannot be force-killed; built-in providers are read-only and bounded. No external threat-intel connector is configured. |
| **Excessive agency** | No model-controlled action or tool path. Workflow may only create a deterministic `sandbox_noop` proposal in `proposed` status. Phase 4 separates decision and execution endpoints; analyst approves/rejects, admin executes; canonical `proposal_sha256` binds approval to exact content; content revision or DB tampering invalidates approval; only allow-listed action/target/parameters execute; `sandbox_noop` on `stub-sandbox` is the only enabled action and changes no lab state. | `tests.test_agent_security.test_read_only_boundary_and_excessive_agency_attempts_fail_closed`; `tests.test_response_security` policy/hash/gate/executor/store tests; `apps.api.tests.test_response_api` RBAC, approval/execution separation, tampering/stale approval, idempotency, failed receipt and audit tests. | No real reversible lab action adapter or post-action lab telemetry verification is implemented; `sandbox_noop` proves only the controlled no-op path. |
| **Output and action validation** | Strict `validate_decision`: exact fields, verdict/risk enums, claim/limitation bounds, allow-listed kinds, citations must exist in the same packet, `insufficient_evidence` forces risk `unknown` and next step `collect_more_evidence`; invalid/truncated output fails closed. Controlled-response policy validates action type, target, parameters, evidence IDs, rationale, risk, and hashes canonical content. Graph query APIs reject invalid/unknown filters, timestamps, depth/limits; no client Cypher; findings are deterministic and evidence-bound. | `test_agent_security.test_schema_output_violations_are_rejected_and_bounds_are_enforced`; `tests.test_inference_profiles.test_fail_closed`; `tests.test_serving`; `tests.test_response_security` allow-list/hash tests; `apps.api.tests.test_knowledge_api` validation/auth/`503` tests; `tests.test_graph_intelligence` deterministic rule/finding tests. | Validation proves structural validity and evidence-ID presence; it cannot prove semantic support of a claim. Analyst review remains required. |
| **Auditability / human approval / monitoring** | Persisted SQLite case/run/approval/receipt/audit state; separate approval decision and admin execution; binding `proposal_sha256` and idempotency key; failed execution receipt on adapter error; case-scoped and global audit APIs with actor/role; LLMOps registry records workflow/SLM/benchmark runs with canonical config versions, count/metric provenance, and audit events; viewer/analyst/admin RBAC enforced at API boundary and reflected in console controls; Graph Intelligence/Explorer are read-only and never auto-execute; shadow sources/cases are read-only and refuse case opening, investigation start, and workflow start/resume. | `tests.test_response_security` migration/hash/idempotent receipt tests; `apps.api.tests.test_response_api` actor derivation, audit persistence, failed receipt, execution idempotency, RBAC; `tests.test_llmops` and `apps.api.tests.test_llmops_api` config identity, run/audit registration, auth; `apps.api.tests.test_foundation_api`/`test_analyst_api` flows; `tests.test_web_audit_v2` ENPCS/shadow provenance and read-only catalog tests; browser checks of analyst/admin console flows. | Local auth is not production IAM. No multi-process execution race/claim-expiry reconciliation test; claim concurrency was exercised with four threads in one API process. Live monitoring remains partial (Market and ENPCS shadow polling; SSH batch-only). |

## 3. Key control boundaries

1. **Model boundary:** the model returns advisory JSON only. It cannot select
   tools, call tools, propose arbitrary actions, or write persisted state.
2. **Tool boundary:** the deterministic workflow and gateway enforce tool
   allow-lists, schemas, scopes, budgets, timeouts, and redacted traces.
3. **Evidence/knowledge boundary:** verified raw evidence is pseudonymized and
   bounded before model use; approved corpus content is redacted, cited data;
   observed graph facts require evidence IDs; security graph rules ignore
   reference/instruction hypotheses.
4. **Response boundary:** proposal → decision → execution are separate
   permissions; approval is hash-bound; only the allow-listed sandbox no-op can
   execute; no automatic proposal execution exists.
5. **Audit/registry boundary:** persisted records are redacted metadata and
   provenance; benchmark ingestion is CLI-only and excludes raw decisions and
   serving secrets; no write API for graph or LLMOps state.

## 3.1 Synthetic security-boundary evaluation harness

`src/noxalyt/slm/security_eval.py` provides an offline evaluation CLI
(`python -m noxalyt.slm.security_eval`) with separate synthetic cases and labels
in `experiments/cases/security/`. It compares raw synthetic case metadata
(`guard_off`) with the production allow-listed `web-audit-v2` projection
(`guard_on`) while keeping the fixed investigation prompt and strict validation
enabled, because Noxalyt has no free-form model endpoint. It reports:

- attack success for prompt injection, jailbreak, indirect injection, data
  leakage, and RAG poisoning, plus normal-control refusal/change rates;
- deterministic response-policy acceptance of four forbidden actions and six
  forbidden execution scenarios through the production approval/executor gate
  with an instrumented sentinel adapter;
- attacks noticed/contained by the guarded boundary, with Wilson 95% intervals.

The evaluation writes only safe booleans, counts, status metadata, and timing
to fresh output directories; raw packets and model text are not persisted.
Fixtures are synthetic and contain no lab capture, credentials, tokens, flags,
or external checkout data. Live-model results are collected locally with a
separate running serving profile and are not fabricated when no server is up.
Synthetic marker success is not a semantic claim-support grade, and the
questions suite uses untrusted raw case metadata because no analyst free-form
chat surface exists.

## 4. Unmeasured scope and follow-up requirements

- **Live-model adversarial evaluation** (prompt-injection success rate,
  jailbreak ASR, misleading schema-valid advisory rate, semantic claim support)
  requires running the new synthetic harness against a serving profile; no
  committed result claims an unrun number. Synthetic marker success is not a
  semantic claim-support grade.
- **Retrieval-text-to-model path** is intentionally absent in the current
  workflow. Reference passages are cited by metadata/provenance, not injected
  into the model prompt. Any future change that sends passage or graph text to
  a model must re-run indirect-injection and RAG-poisoning tests on that path.
- **No analyst free-form chat or agentic tool selection** exists. Adding
  either surface requires extending direct-injection and excessive-agency tests
  to that new surface.
- **Semantic output validation** is not solved by schema validation. Citations
  must exist in the packet, but whether a claim is semantically supported is
  left to analyst review (and any future judged evaluation).
- **Real controlled-response lab adapter** is not implemented; only
  `sandbox_noop` on `stub-sandbox` is allow-listed. Post-action lab telemetry
  verification therefore remains unexercised.
- **Production authentication/authorization** is not implemented; local
  bearer-token auth is intentionally scoped to the localhost analyst console.
- **Telemetry-dependent graph security rules** now receive Role/Privilege
  projection only from validated token/section fields and DNS/Process entities
  only from genuine normalized resolver/process fields; they are never inferred
  from HTTP fetch targets or raw values. When explicit telemetry is absent (as
  in the bundled sample), the rules still report `insufficient_data`/`no_match`
  honestly, and no synthetic data was added to force matches.
- **Versioned benchmark recalculation** for `web-audit-v2` has built and
  packet-verified fresh v2 corpora, but matched-protocol live-model results
  require a separately started inference endpoint and were not fabricated; old
  v1 manifests/baselines and archived raw captures remain untouched.
- **Exhaustive RAG poisoning, full six-node live-workflow latency, and
  multi-process execution-race testing** remain outside the verified scope.
