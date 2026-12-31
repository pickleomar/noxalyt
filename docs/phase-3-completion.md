# Phase 3 completion summary

**Status:** Phase 3 slices 3.1–3.5 are implemented and verified as of
2026-12-31. One Phase 3 exit-gate item remains only partially met and is
recorded honestly below: inference latency was measured, but a full six-node
end-to-end workflow latency measurement is still not compiled. Phase 4
(controlled response, API/RBAC) is next.

## 1. Delivered slices

| Slice | Deliverable | Record |
| --- | --- | --- |
| 3.1 | Stateful investigation workflow with LangGraph primary engine and sequential fallback, six deterministic nodes, SQLite checkpoints, pause/resume, finding validation, and single/multi-agent roles | [`docs/phase-3-workflow.md`](phase-3-workflow.md) |
| 3.2 | Read-only tool gateway: four read-only tools, strict argument schemas, role permissions, case scope, budgets, timeouts, and redacted traces | [`docs/agents.md`](agents.md) |
| 3.3 | Versioned SLM serving registry/adapter with model, prompt, and serving configuration IDs; Ollama and vLLM profiles; strict output validation and fail-closed behavior | [`docs/slm-investigation.md`](slm-investigation.md), [`docs/serving-profiles.md`](serving-profiles.md) |
| 3.4 | Inference optimization comparison record: matched Ollama/vLLM MiST baselines on ENPCS replay and Market-lab dev replay, matched vLLM base-vs-adapted arm, prefix caching/CUDA graphs/batching/FLASH_ATTN arms, scope decisions | [`docs/phase-3.4-inference-optimization.md`](phase-3.4-inference-optimization.md), [`../../PHASE_3_SLICE_4_INFERENCE.md`](../../PHASE_3_SLICE_4_INFERENCE.md) |
| 3.5 | Agent/LLM security matrix tests and documentation covering direct/indirect prompt injection, jailbreaks, schema violations, tool arguments/budgets/timeouts, and excessive agency | [`docs/phase-3.5-agent-security.md`](phase-3.5-agent-security.md), [`tests/test_agent_security.py`](../tests/test_agent_security.py) |

The whole Phase 3 design keeps the model advisory: the workflow remains
deterministic, the model receives only an allow-listed pseudonymized evidence
packet, the model has no tool access, and only four read-only tools are
representable through the gateway. Controlled response and execution remain
Phase 4 work.

## 2. Key verified results

### Workflow, tools, and serving

- The workflow starts and resumes from SQLite checkpoints without rerunning
  completed nodes; all four retrieval modes (`none`, `vector`, `graph`,
  `hybrid`) work in both `single` and `multi` agent modes with the same
  `WorkflowConfig` contract.
- Findings are validated by epistemic status and must cite known evidence IDs
  or retrieval provenance; observed facts are separate from model
  recommendations and reference material.
- The gateway exposes exactly `evidence.search`, `retrieval.search`,
  `graph.query`, and `threat_intel.lookup`; no response, shell, HTTP, or write
  tools exist. Invalid, out-of-scope, over-budget, and timed-out calls are
  denied/failed closed with redacted traces.
- The model receives only the fixed `case-investigation-v4` system prompt plus
  the allow-listed `safe-evidence-v1` packet. Output validation rejects extra
  fields, invalid enums, uncited/invented evidence, duplicate citations, and
  out-of-bounds text. Model prose is not persisted by the workflow.

### Phase 3.4 inference comparison (dev/replay evidence)

The matched protocol used `4096/512`, temperature `0`, seed `42`, thinking
disabled, timeout `120s`, prompt `case-investigation-v4`, and `web-audit-v1`
on the ENPCS replay split. Results are corpus-specific and are not a
statistical-significance claim:

| Corpus | Backend / model | Cases | Valid | Accuracy | Macro F1 | Notes |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| ENPCS replay | Ollama MiST | 11 | 10 | 72.7% | 0.6375 | one output-limit truncation |
| ENPCS replay | vLLM MiST | 11 | 10 | 63.6% | 0.4118 | shared `probing-burst` truncation |
| ENPCS replay | vLLM Qwen3-8B-Base | 11 | 10 | 63.6% | 0.4118 | tied aggregate/verdicts; only 10 valid cases; base is pretrained |
| Market-lab dev replay | Ollama MiST | 45 | 39 | 40.0% | 0.3386 | — |
| Market-lab dev replay | vLLM MiST | 45 | 38 | 37.8% | 0.3310 | — |
| Market-lab dev replay | vLLM Qwen3-8B-Base | 45 | 36 | 13.3% | 0.0889 | all 36 valid base responses were `routine`/low-risk |

The best measured optimized vLLM configuration was prefix caching ON + CUDA
graphs ON + `max_num_seqs=1` + `max_num_batched_tokens=512` +
`gpu_memory_utilization=0.96`; batching/concurrency 2 was not beneficial.
`FLASH_ATTN` matched default within noise. True KV-cache-off is unsupported by
vLLM 0.20; FP8 KV cache, quantization variants, and a Market-lab optimized
rerun were not executed and are recorded as unrun/deferred. The base arm is
Qwen3-8B-Base via `mradermacher/Qwen3-8B-Base-GGUF` `Q4_K_M` (SHA-256
`5ff977770694e6792210e48575461859f0fe99f8e349cdefba0a8f670b5d02c7`), using
`PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True` to avoid the documented
first-attempt OOM. The failed OOM directory
`data/local/phase-3.4/vllm-qwen3-base-enpcs-4096-01` is diagnostic only and is
excluded from evidence; successful base runs are
`data/local/phase-3.4/vllm-qwen3-base-enpcs-4096-02` and
`data/local/phase-3.4/vllm-qwen3-base-market-4096-01`.

### Phase 3.5 security matrix

`tests/test_agent_security.py` adds 7 deterministic tests using the real
workflow/store/gateway/verified-evidence/serving-validation path and a local
fake loopback model transport with synthetic hostile fixtures. It verifies:

- direct prompt-injection content cannot escape the fixed system message,
  serialized user packet, strict JSON schema, or output validator;
- raw evidence and retrieved-passage injection canaries are absent from model
  payloads, results, and checkpoints; poison passage text is represented only
  by source metadata/provenance;
- jailbreak strings and streaming `delta.tool_calls` are rejected;
- schema violations fail closed while verified deterministic facts remain;
- tool argument validation, per-run/tool/node limits, timeouts, and redacted
  traces hold;
- read-only tools remain the only tools, `response-agent` has no tool access,
  hostile model `tool_calls`/action fields fail closed, and the optional
  proposal path produces only the deterministic `sandbox_noop` in `proposed`
  status (never execution).

No live-model jailbreak/attack-success-rate experiment was run in Phase 3.5;
the tests verify architectural containment, not model refusal probability.
Details and residual risks are in
[`docs/phase-3.5-agent-security.md`](phase-3.5-agent-security.md).

## 3. Exit-gate status

| Exit gate | Status | Evidence / caveat |
| --- | --- | --- |
| Workflow starts/resumes from a case checkpoint | Met | `tests/test_agents.py`, `apps/api/tests/test_agents_api.py`, Phase 3.1 record |
| Findings cite evidence IDs or retrieval provenance | Met | `validate_findings` in `src/noxalyt/agents/state.py`; workflow and finding-validation tests |
| Tools are read-only and bounded | Met | Four-tool gateway, policies/budgets/timeouts, `tests/test_tools.py`, Phase 3.5 security tests |
| Same workflow config works across retrieval modes | Met | all four modes in single/multi modes tested in `tests/test_agents.py` |
| Metrics separate inference and full-investigation latency | **Partially met / open caveat** | Inference latency, TTFT, tokens/s, and memory were measured per benchmark run in Phase 3.4; node-level `investigation_s` is traced. A full six-node end-to-end live workflow latency measurement is not compiled; Phase 3.4 explicitly records this as unmeasured. |
| Security tests demonstrate prompt-injection and tool-boundary behavior | Met (synthetic fixtures) | `tests/test_agent_security.py`; live-model attack-success rates are not measured and no free-form analyst chat exists in Phase 3 |

## 4. Verification commands and results

Run from the repository root on 2026-12-31:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
# Ran 140 tests in 1.517s — OK (skipped=2)

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests
# Ran 15 tests in 1.857s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_agent_security tests.test_tools tests.test_agents
# Ran 26 tests in 0.402s — OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_serving tests.test_inference_profiles -v
# 20 tests OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_agent_security -v
# Ran 7 tests in 0.092s — OK

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agent_security -v
# Ran 7 tests in 0.076s — OK (base Python sequential fallback)
```

The two skipped tests are the optional real FastEmbed and real Neo4j
integration tests that require their optional environment setup.

## 5. Deferred or unrun scope

- Full six-node live workflow latency (inference versus end-to-end) as noted
  above.
- True KV-cache-off (unsupported in vLLM 0.20), FP8 KV cache, quantization
  variants, and a Market-lab optimized rerun; explicit `FLASH_ATTN` matched
  default within noise and was not selected as a separate optimization.
- Live-model red-team/jailbreak attack-success-rate measurements; Phase 3.5
  uses controlled hostile fixtures and a fake model transport.
- An analyst free-form chat surface and model-selected tools are not present in
  Phase 3; future additions must extend the security matrix to that surface.
- Production authentication/RBAC and controlled action execution are Phase 4
  deliverables.

All Phase 3 evidence preserves real evidence IDs and keeps raw payloads,
credentials, tokens, bodies, file contents, flag values, and raw queries out
of model packets, retrieval/audit/checkpoint records, and traces.
