# Phase 3.4 — Inference optimization experiments

**Status:** Phase 3.4 inference optimization record completed on 2026-12-31
for the feasible, executed arms. Matched Ollama/vLLM baselines on both frozen
dev/replay corpora, prefix-caching OFF/ON, CUDA graphs, batching/concurrency 2,
and explicit `FLASH_ATTN` are recorded below. True KV-cache-off is unsupported
by vLLM 0.20; quantization variants, FP8 KV cache, base-vs-adapted, and a
Market-lab optimized rerun were not executed and are recorded as unrun or
deferred. Full six-node workflow latency was not separately measured. Phase 3.5
agent/LLM security tests remain.

This report is the completion record for Phase 3.4. Phase A preparation,
profile parity, artifact verification, and tokenizer preflight are documented
in `../technical-reference/PHASE3-PhaseA-Serving-Preflight.md`; operational
serving instructions are in [serving-profiles.md](serving-profiles.md).

## 1. Protocol and provenance

All runs used the same frozen investigation contract and the same MiST
Q4_K_M GGUF artifact on both engines:

| Item | Value |
| --- | --- |
| Subject model | MiST-8B-GGUF, `Q4_K_M` |
| Artifact SHA-256 | `ad16d6d90d1ebcd29f68d3a1315d704789fcf06b8a0ef67b6ca210fe55bc1b3c` |
| Artifact size | 5,027,784,544 bytes |
| Ollama model tag / digest | `hf.co/mradermacher/MiST-8B-GGUF:Q4_K_M` / `7d3861529b46bd484c65a66cf29b7431f660f5aec6ca0bfdc089c9d8701813e5` |
| Prompt | `case-investigation-v4` (`prompt:case-investigation-v4`) |
| Sampling | temperature `0`, seed `42`, thinking disabled |
| Context / output reserve | `4096` / `512` tokens |
| Request timeout | `120` seconds; no shorter first-token deadline in matched profiles |
| Evidence projection | `web-audit-v1` |
| ENPCS split | `enpcs-replay` (`benchmark-04`, 11 cases, 2 capture groups) |
| Market-lab split | `lab-replay` (`benchmark-02`, 45 cases, 3 capture groups) |
| vLLM runtime | `0.20.0+cu129`; torch `2.11.0+cu129` |
| Ollama runtime | `0.35.1` |
| GPU / driver | NVIDIA RTX 3060 Laptop, ~6 GiB VRAM; driver `550.163.01` |

Run summaries record `git_revision` `1623e3baf6c1839a2e9215df3613c5432ab2dbc3`
with `git_worktree_dirty: true`: the Phase 3.4 code and documentation were
uncommitted while the measurements ran. No raw packets, model responses, or
response bodies are stored in `summary.json` or `results.jsonl`; only derived
decisions, safe metrics, hashes, and aggregate counters are present.

Both frozen manifests passed tokenizer preflight against the live 4096-token
vLLM server with `unavailable_evidence_count == 0`:

| Preflight report | Cases | Max prompt | Max required (prompt + 512) | Result |
| --- | ---: | ---: | ---: | --- |
| `data/local/phase-3.4/preflight/enpcs-benchmark-04-4096.json` | 11 | 2,754 | 3,266 | `all_fit: true` |
| `data/local/phase-3.4/preflight/market-benchmark-02-4096.json` | 45 | 3,172 | 3,684 | `all_fit: true` |

The artifact SHA-256 was verified in both reports. The earlier 3072 preflight
reports remain as evidence that 1/11 ENPCS and 3/45 Market-lab packets do not
fit at 3072; evidence was not truncated and the 512-token output reserve was
not lowered.

### 1.1 Commands

The benchmark CLI invocation is the same for every run; substitute the exact
manifest, labels, split, profile, and fresh output directory from the run
tables below. `--profile` supplies context, output tokens, and port; do not
also pass `--context`, `--output-tokens`, or `--port`.

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest "$manifest" \
  --labels "$labels" \
  --split "$split" \
  --profile "$profile" \
  --concurrency "$concurrency" \
  --output-dir "$output_dir"
```

| Corpus | Manifest | Labels | Split | Concurrency |
| --- | --- | --- | --- | ---: |
| ENPCS replay | `data/local/slm-web-enpcs-replay/manifest.json` | `data/local/slm-web-enpcs-replay/labels.json` | `enpcs-replay` | `1` (except batch2 arm: `2`) |
| Market-lab replay | `data/local/slm-web-corpus/manifest.json` | `data/local/slm-web-corpus/labels.json` | `lab-replay` | `1` |

Ollama baseline runs used the `mist-ollama-4096.json` profile against the
local Ollama server on port `11434` with the pinned MiST tag. The matched vLLM
baseline profile was:

```sh
.venv-vllm/bin/vllm serve ~/models/vllm/mist-8b.gguf \
  --served-model-name mist-8b --host 127.0.0.1 --port 8002 \
  --max-model-len 4096 --max-num-batched-tokens 512 \
  --max-num-seqs 1 --gpu-memory-utilization 0.96 --enforce-eager
```

Optimization arms used the same server base, with the profile's explicit
flags. The prefix-OFF rerun and subsequent optimization arms were launched with
`PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True` (operator note; environment
variables are not captured in `summary.json`). The flags were:

| Arm | Server flags changed from the matched base | Benchmark concurrency |
| --- | --- | ---: |
| Prefix OFF | `--no-enable-prefix-caching` (keep `--enforce-eager`) | 1 |
| Prefix ON, eager | `--enable-prefix-caching` (keep `--enforce-eager`) | 1 |
| Prefix ON, CUDA graphs | `--enable-prefix-caching`, omit `--enforce-eager` | 1 |
| Batch2 | `--enable-prefix-caching`, omit `--enforce-eager`, `--max-num-seqs 2` | 2 |
| Explicit FlashAttention | `--enable-prefix-caching`, omit `--enforce-eager`, `--attention-backend FLASH_ATTN` | 1 |

Only one backend ran at a time. Every run used a fresh output directory.

### 1.2 Profile fingerprints

| Profile | SHA-256 |
| --- | --- |
| `experiments/inference/profiles/mist-ollama-4096.json` | `c14b19d3ac3260914bb8e59a4e6cb55eec5470a60ed0623805fe2598b0f317a6` |
| `experiments/inference/profiles/mist-vllm-4096.json` | `a88010994b325eeec1ca4201fce22fc2f55895d35bf5467aa2349503333019d0` |
| `data/local/phase-3.4/profiles/mist-vllm-4096-prefix-off.json` | `aad1a5568db5aba2af71e8a1a263b0f97a1aed15a1ba981c41ae486cb8981e21` |
| `data/local/phase-3.4/profiles/mist-vllm-4096-prefix-on.json` | `3418a702328cded68f087f5a6cab8ecb1be417e572099e7a7e547b13b93d14c6` |
| `data/local/phase-3.4/profiles/mist-vllm-4096-prefix-on-cudagraph.json` | `83265d22700569feb3a288242fff8757ec9ab0bcfcabf3898b111cf168bb5802` |
| `data/local/phase-3.4/profiles/mist-vllm-4096-prefix-on-cudagraph-batch2.json` | `4b5ae9893f23f5bb3ed70c902b84b39c4ec072e6fe77f5a0dcb9fc52a8b3be19` |
| `data/local/phase-3.4/profiles/mist-vllm-4096-prefix-on-cudagraph-flash.json` | `bd1062b3f217aa6be4fb498b6fcb3b7a7887853e4b63414e102e64be3da97e7d` |

The ablation profiles live under ignored `data/local/phase-3.4/profiles/` and
are not committed. The tracked primary profiles remain the matched protocol;
the table above and the commands in §1.1 are sufficient to recreate each
optimization arm. Each run's `summary.json` carries the full
`serving_config_id` derived from its profile fingerprint.

## 2. Matched baseline results

### 2.1 Quality and failures

| Corpus | Backend / run directory | Cases | Valid | Failures | Coverage | Accuracy | Macro F1 | Review recall | Abstention |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ENPCS | Ollama `ollama-mist-enpcs-4096-01` | 11 | 10 | 1 | 90.9% | 72.7% | 0.6375 | 25.0% | 0.0% |
| ENPCS | vLLM `vllm-mist-enpcs-4096-02` | 11 | 10 | 1 | 90.9% | 63.6% | 0.4118 | 0.0% | 0.0% |
| Market-lab | Ollama `ollama-mist-market-4096-01` | 45 | 39 | 6 | 86.7% | 40.0% | 0.3386 | 57.1% | 0.0% |
| Market-lab | vLLM `vllm-mist-market-4096-01` | 45 | 38 | 7 | 84.4% | 37.8% | 0.3310 | 47.6% | 0.0% |

Failure reasons:

- ENPCS both engines: `truncated_json: 1` on
  `enpcs-architect-lesson-probing-burst` (expected `review`; output hit the
  512-token limit with `done_reason=length`, `hit_output_limit=true`).
- Market-lab Ollama: `schema_validation: 3`, `truncated_json: 3`.
- Market-lab vLLM: `schema_validation: 4`, `truncated_json: 3`.
- Both Market-lab baselines predicted `insufficient_evidence` for 0 of the 15
  insufficient-evidence labels. The abstention gap is a quality finding, not
  a serving-speed result.

### 2.2 Latency, throughput, and memory

| Backend / run directory | Wall s | Median s | p95 s | TTFT p95 s | Investigation p95 s | Effective tok/s (median) | GPU peak MiB | Peak temp °C |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ollama ENPCS `ollama-mist-enpcs-4096-01` | 94.31 | 6.24 | 17.52 | 5.76 | 17.52 | 34.74 | 5,128.9 | 68 |
| vLLM ENPCS `vllm-mist-enpcs-4096-02` | 152.13 | 10.06 | 34.53 | 18.69 | 34.53 | 21.98 | 6,054.9 | 73 |
| Ollama Market-lab `ollama-mist-market-4096-01` | 351.24 | 6.54 | 18.72 | 2.25 | 18.72 | 35.16 | 5,128.9 | 78 |
| vLLM Market-lab `vllm-mist-market-4096-01` | 561.77 | 9.73 | 37.06 | 21.27 | 37.06 | 24.07 | 6,054.9 | 67 |

`investigation_s` is the adapter call including setup and validation, not a
full six-node workflow run. It is recorded separately from `inference_s`; see
§5 for the full-workflow limitation.

Baseline caveats:

- Do not compare ENPCS and Market-lab aggregate scores directly. ENPCS has 11
  cases, 7 routine / 4 review / 0 insufficient-evidence labels, and two capture
  groups; Market-lab has 45 cases, 9 routine / 21 review / 15
  insufficient-evidence labels, and nine scenario families across three
  capture groups. Both are dev/replay corpora, not held-out benchmarks.
- One ENPCS case changes verdict between engines (`enpcs-sql-outfile-flag-write`,
  expected `review`: Ollama `review`, vLLM `routine`). On an 11-case corpus one
  case is 9.1 percentage points of accuracy and 25 percentage points of review
  recall; do not overinterpret the aggregate gap as a general engine quality
  ranking.
- The matched vLLM baseline profile left `enable_prefix_caching` unspecified
  (`null`), but the server counters show prefix-cache activity during the
  baseline: `prompt_tokens_cached_total=2960` of `11785` ENPCS prompt tokens
  and `13664` of `43459` Market-lab prompt tokens. That is why the clean
  prefix-caching ablation used explicit OFF/ON server flags rather than
  treating the unspecified baseline as a clean OFF arm.
- The initial vLLM ENPCS attempt `vllm-mist-enpcs-4096-01` was produced while
  the profile still declared the superseded `0.97`/1024 settings; it is
  diagnostic only and is not used above. The matched baseline is
  `vllm-mist-enpcs-4096-02`.
- An earlier prefix-OFF attempt failed with a CUDA OOM during prefill before
  producing usable results and was discarded; it is not part of this evidence.
  The successful rerun is `vllm-mist-prefix-off-enpcs-4096-02`.

## 3. Optimization ablations (ENPCS `benchmark-04`)

All optimization runs below used the matched 4096/512 MiST protocol, ENPCS
`enpcs-replay` only, and a fresh output directory. Quality remained 10 valid
responses / 1 failure (`truncated_json` on
`enpcs-architect-lesson-probing-burst`, coverage 90.9%) except for the one-case
verdict flip noted below.

| Arm | Run directory | Wall s | Median s | p95 s | TTFT p95 s | Prefill sum s | Decode sum s | Effective tok/s | Cached prompt tokens | Accuracy | GPU peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Prefix OFF | `vllm-mist-prefix-off-enpcs-4096-02` | 176.76 | 12.09 | 36.64 | 20.79 | 88.47 | 86.41 | 18.13 | 0 | 72.7% | 6,052.9 |
| Prefix ON, eager | `vllm-mist-prefix-on-enpcs-4096-01` | 156.14 | 10.99 | 34.53 | 18.70 | 68.35 | 85.92 | 19.48 | 2,688 | 63.6% | 6,054.9 |
| Prefix ON, CUDA graphs | `vllm-mist-prefix-on-cudagraph-enpcs-4096-01` | 138.83 | 9.72 | 31.38 | 18.42 | 67.32 | 69.71 | 22.03 | 2,688 | 72.7% | 6,024.9 |
| CUDA graphs + batch2 / concurrency 2 | `vllm-mist-cudagraph-batch2-enpcs-4096-01` | 135.62 | 18.07 | 40.38 | 18.55 | 71.35 | 162.25 | 12.19 | 2,688 | 72.7% | 6,026.9 |
| CUDA graphs + explicit `FLASH_ATTN` | `vllm-mist-cudagraph-flash-enpcs-4096-01` | 139.38 | 9.75 | 31.53 | 18.52 | 67.63 | 69.97 | 21.96 | 2,688 | 72.7% | 6,024.9 |

Cache accounting uses `prompt_tokens_cached_total` / `prompt_tokens_total`:
2,688 / 11,785 prompt tokens (22.8%) were served from cache in the prefix-ON
arms; the prefix-OFF arm reports zero hits and zero queries. Server peak KV
cache usage was 0.652 for prefix OFF, 0.655 for prefix ON eager, 0.711 for CUDA
graphs, 0.711 for explicit FlashAttention, and 0.993 for batch2.

### 3.1 Prefix caching OFF vs ON

Prefix caching ON (eager) reduced wall time from 176.76 s to 156.14 s
(-11.7%), median request latency from 12.09 s to 10.99 s (-9.1%), TTFT p95
from 20.79 s to 18.70 s (-10.1%), prefill time sum from 88.47 s to 68.35 s
(-22.7%), and raised effective tokens/s from 18.13 to 19.48 (+7.5%). Decode
time sum was essentially unchanged (86.41 s to 85.92 s).

Quality caveat: `enpcs-sql-outfile-flag-write` changed from `review` (prefix
OFF) to `routine` (prefix ON eager), reducing accuracy from 72.7% to 63.6% and
review recall from 25% to 0% on this 11-case corpus. The same case returned to
`review` in the CUDA-graph, batch2, and explicit FlashAttention arms. Treat
this as one-case nondeterminism/quality sensitivity, not a quality improvement
from prefix caching. The truncated `enpcs-architect-lesson-probing-burst`
failure is identical in every arm.

### 3.2 CUDA graphs ON vs eager

Enabling CUDA graphs (`enforce_eager=false`) with prefix caching ON reduced
wall time from 156.14 s to 138.83 s (-11.1%), median latency from 10.99 s to
9.72 s (-11.6%), decode time sum from 85.92 s to 69.71 s (-18.9%), and raised
effective tokens/s from 19.48 to 22.03 (+13.1%). TTFT p95 was effectively
unchanged (18.70 s to 18.42 s), and peak GPU memory fell slightly from
6,054.9 MiB to 6,024.9 MiB. Accuracy returned to 72.7% because the same
`enpcs-sql-outfile-flag-write` case returned to `review`; no other case changed.

### 3.3 Batching / concurrency 2

The batch2 arm (`max_num_seqs=2`, client `--concurrency 2`, CUDA graphs ON,
prefix caching ON) is a valid completed run with zero skipped requests, but it
is not beneficial for this workload. Wall time improved only from 138.83 s to
135.62 s (-2.3%), while median per-request latency nearly doubled from 9.72 s
to 18.07 s (+85.9%) and effective tokens/s fell from 22.03 to 12.19 (-44.7%).
Peak KV-cache usage reached 0.993, leaving almost no headroom on the 6 GiB GPU.
Accuracy stayed 72.7% with the same single truncated failure.

Counter caveat: this run's raw `prefix_cache_queries_total=434455` and
`prefix_cache_hits_total=62256` are inconsistent with the 11,785 prompt tokens
and 2,688 cached tokens; they appear to reflect scheduler/step-level counting
under concurrent batching. Use `prompt_tokens_cached_total` for hit accounting
and do not derive a cache-hit ratio from the raw query/hit counters for this
arm.

### 3.4 Explicit FlashAttention

The explicit `attention_backend: "FLASH_ATTN"` arm completed with 139.38 s
wall, 9.75 s median latency, 18.52 s TTFT p95, 69.97 s decode sum, 21.96
effective tokens/s, 72.7% accuracy, and the same single truncated failure.
Those numbers are effectively identical to the default CUDA-graph arm
(138.83 s wall, 9.72 s median, 18.42 s TTFT p95, 69.71 s decode sum, 22.03
effective tok/s), within run-to-run noise. This confirms that an explicitly
declared FlashAttention configuration is runnable and behaves like the default
CUDA-graph arm on this host. The server startup log was not archived inside
`data/local/phase-3.4`, so the literal `Using FLASH_ATTN attention backend`
line is not reproduced here; the effective default backend and any comparison
against a non-FlashAttention backend (for example `TRITON_ATTN`) remain
unverified/unrun. No speedup over the default is claimed.

### 3.5 Recommended vLLM configuration for this host

For this 6 GiB RTX 3060 laptop and the frozen ENPCS workload, the best measured
configuration is prefix caching ON + CUDA graphs ON + `max_num_seqs=1` +
`max_num_batched_tokens=512` + `gpu_memory_utilization=0.96`, with explicit
`--attention-backend FLASH_ATTN` if a declared backend is preferred. The
default CUDA-graph arm had the lowest observed wall time (138.83 s); the
explicit FlashAttention arm was 139.38 s and is within noise. Do not use
batch2/concurrency 2 for this workload; it trades much worse per-request
latency for only ~2% wall-time reduction. Keep the 512-token output reserve and
do not silently truncate evidence to fit smaller contexts.

## 4. Scope decisions and unrun work

| Item | Status | Decision / evidence |
| --- | --- | --- |
| Quantization variants (FP16 vs INT8/INT4) | Not run | MiST is fixed at `Q4_K_M`; no alternate quantized or unquantized MiST weights were available in this setup. No quantization comparison is claimed. |
| True KV-cache OFF | Unsupported in vLLM 0.20 | There is no supported disable-KV-cache flag. vLLM's paged-attention scheduler requires KV cache; `--no-enable-prefix-caching` only disables prefix reuse and is not a no-KV baseline. Record as unsupported/unrun rather than substituting prefix OFF. |
| KV-cache dtype FP8 | Not run | `--kv-cache-dtype fp8` (or `fp8_e4m3`/`fp8_e5m2`) is a separate cache-precision experiment, not KV-cache-off. It was not executed; no result is claimed. |
| Prefix caching | Run | OFF/ON explicit arms completed; ON improves speed but one ENPCS case changes verdict. See §3.1. |
| CUDA graphs | Run | Beneficial with prefix caching ON; see §3.2. |
| Batching / concurrency 2 | Run | Valid but not beneficial; nearly doubles median latency and halves effective tok/s. See §3.3. |
| FlashAttention | Run explicit arm | `FLASH_ATTN` profile completed and matched the default CUDA-graph arm within noise. No separate non-FlashAttention comparator; startup log line not archived. See §3.4. |
| Ollama vs vLLM | Run matched baselines | ENPCS and Market-lab baselines completed; see §2. Do not compare aggregates across corpora. |
| Market-lab optimized rerun | Not run | Optimization ablations were scoped to ENPCS only. The best serving config was not rerun on Market-lab; no Market-lab optimization claim is made. |
| Base vs fine-tuned/adapted | Deferred | MiST is the fixed subject; `qwen-modified` is an abliterated comparator, not a base model. No actual parent/base MiST checkpoint was available for a matched base-vs-adapted comparison. Future work requires the real parent checkpoint with matched quantization, backend, context/output, prompt, and evaluation protocol; MiST ablations need not be rerun if the protocol is unchanged. |
| Full six-node workflow latency | Not measured separately | `inference_s` and adapter-level `investigation_s` are recorded separately; full workflow latency including later RAG/graph/threat-intel/response nodes is not benchmarked here. This remains a limitation for the Phase 3 exit gate. |
| Held-out quality claim | Not established | ENPCS `benchmark-04` and Market-lab `benchmark-02` are dev/replay corpora. A held-out claim requires a fresh independent capture after protocol freeze; no held-out result is claimed. |

## 5. Failures, quality caveats, and limitations

- **Shared output-limit failure:** `enpcs-architect-lesson-probing-burst`
  (expected `review`) hits the 512-token output cap in every ENPCS run
  (`done_reason=length`, `hit_output_limit=true`, `failure_reason=truncated_json`).
  It is a model/output-budget failure, not an infrastructure failure. The output
  cap was intentionally kept fixed across arms; do not silently raise it or
  hide the failure.
- **One-case verdict sensitivity:** `enpcs-sql-outfile-flag-write` changed
  between `review` and `routine` across arms. With 11 ENPCS cases, one flip is
  9.1 percentage points of accuracy and 25 percentage points of review recall.
  Report the case-level change, not a quality improvement claim.
- **No semantic claim review:** `claim-review.csv` worksheets were generated
  for the new runs, but their `supported_by_evidence` column is unfilled.
  Schema/citation validation alone does not establish semantic claim truth.
- **Market-lab abstention gap:** both baseline engines predicted no
  `insufficient_evidence` verdicts despite 15 such labels in the 45-case
  corpus. This is a quality limitation, not a serving benchmark result.
- **Dev/replay only:** ENPCS and Market-lab scores must not be combined or
  treated as held-out generalization. ENPCS is small (11 cases, 2 captures)
  and is sensitive to single-case flips; Market-lab is broader but still
  dev/replay.
- **Full workflow latency:** only inference and adapter investigation latency
  are measured. A separate full-workflow benchmark (all six nodes, retrieval
  modes, checkpointing) is still needed to satisfy the workflow-latency
  requirement.
- **Unarchived runtime details:** the startup log line confirming the default
  attention backend and the `PYTORCH_CUDA_ALLOC_CONF` environment variable were
  not stored in run artifacts. The explicit FlashAttention run and the
  operator note above are the available evidence; do not claim more than that.

## 6. Verification

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest \
  tests.test_serving tests.test_inference_profiles -v
# 19 tests OK

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
# 132 tests OK (2 optional skipped)

PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests
# 15 tests OK
```

The broader suite includes the Phase 3.4 serving/profile/preflight tests and
the existing workflow, tool gateway, retrieval, and SLM tests. No git commit,
branch, or push was performed by the assistant; the repository working tree
remains owned by the operator.

## 7. Artifact index

All run artifacts are under `data/local/phase-3.4/` (ignored local evidence):

- `ollama-mist-enpcs-4096-01/`
- `vllm-mist-enpcs-4096-02/`
- `ollama-mist-market-4096-01/`
- `vllm-mist-market-4096-01/`
- `vllm-mist-prefix-off-enpcs-4096-02/`
- `vllm-mist-prefix-on-enpcs-4096-01/`
- `vllm-mist-prefix-on-cudagraph-enpcs-4096-01/`
- `vllm-mist-cudagraph-batch2-enpcs-4096-01/`
- `vllm-mist-cudagraph-flash-enpcs-4096-01/`
- `preflight/`
- `profiles/`

Each run directory contains `summary.json`, `results.jsonl`, and
`claim-review.csv`. The discarded prefix-OFF attempt and the mismatched
`vllm-mist-enpcs-4096-01` diagnostic are not used as matched evidence.
