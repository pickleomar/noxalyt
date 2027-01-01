# Serving profiles

The operator manages the engines. Noxalyt only calls local HTTP endpoints.
With no profile configured, the benchmark and legacy dashboard path retain the
existing Ollama defaults and the workflow API still uses the fake runner. A
profile selects a provider, one registered alias and a set of limits. No
service startup, weight download, model fallback or automatic retry occurs in
the client.

## Runtime selection in the console

Root `.env` is the single normal configuration source (shell environment
variables still override it):

```sh
NOXALYT_SERVING_PROFILE=experiments/inference/profiles/mist-ollama-4096.json
NOXALYT_SERVING_PROFILES_DIR=experiments/inference/profiles
```

`NOXALYT_SERVING_PROFILE` is the startup default and reset target. It must name
a valid profile JSON file. `NOXALYT_SERVING_PROFILES_DIR` is the allow-list
directory for runtime selection; it defaults to the startup profile's parent.
Only JSON files directly inside that directory can be selected with
`POST /api/serving/profile`; symlinks escaping the directory, `..` traversal,
and arbitrary paths are rejected. `served_model` values are not returned by
profile/active listings.

Open **Inference** (`/serving`) or use the API:

| Route | Role | Purpose |
| --- | --- | --- |
| `GET /api/serving/profiles` | `viewer` | Metadata-only listing of allow-listed profiles, validation state, active flag, fingerprints, and serving config IDs. Invalid files show a generic error, never raw content or paths. |
| `GET /api/serving/active` | `viewer` | Active profile metadata, source (`env`, `saved`, or `env_fallback`), fingerprint, serving config ID, and metadata-only health probe. |
| `POST /api/serving/profile` | `admin` | Body `{"profile_id": "<id>"}`; validates allow-list, persists the selection in SQLite `app_settings`, probes metadata-only health, and records a `serving.profile_changed` audit event (`run_id="serving-profile"`, `payload_ref="profile:<id>"`). |
| `POST /api/serving/reset` | `admin` | Delete the saved selection, restore the `.env` default, and record `serving.profile_reset` (`payload_ref="profile:env-default"`). |

The health probe is informational and only reads local metadata: Ollama
`/api/tags`, or vLLM `/v1/models` with a short timeout. It never starts,
stops, restarts, downloads, or administers a model server. A missing Ollama
model or mismatched vLLM served context reports `ready: false` with a safe
detail string.

New workflow runs and SLM investigation jobs capture an immutable snapshot of
the active profile when they start; in-flight runs keep using their captured
adapter even if the active profile changes. Their LLMOps configuration records
keep the original `serving_config_id` and `profile_sha256`. Paused workflow
checkpoints resolve their original profile fingerprint from the allow-listed
files on resume; if that profile is unavailable, resume fails closed with
`409` instead of silently switching to the active profile. A saved runtime
selection that disappears or becomes invalid after restart falls back to the
`.env` default with source `env_fallback` and is reported on `/api/serving/active`.
The app remains on SQLite and one API worker manages the local state.

Normal local launch is:

```sh
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

## Offline smoke test

From the repository root, use a fresh output directory for each run.

```sh
pilot=experiments/cases/slm-pilot
profiles=experiments/inference/profiles
PYTHONPATH=src .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest "$pilot/manifest.json" --labels "$pilot/labels.json" \
  --profile "$profiles/fake.json" --concurrency 2 \
  --output-dir data/local/fake-pilot-01
```

The fake returns an explicit abstention. Its scores have no model-quality
meaning. Benchmark defaults without a profile remain 4096 context and 1024
output tokens. Each example profile reserves 512 output tokens.

## Selecting a real service

Replace the profile in the command above and change the output directory.

| Profile | Purpose |
| --- | --- |
| mist-ollama-4096.json | Primary matched Ollama comparison on 11434 with the pinned MiST tag installed |
| mist-vllm-4096.json | Primary matched vLLM comparison on 8002 serving explicit name `mist-8b` |
| mist-ollama-3072.json | Diagnostic 3072-token Ollama profile |
| mist-vllm-3072.json | Diagnostic 3072-token vLLM profile serving the absolute GGUF path |
| qwen3-base-vllm-4096.json | Base-vs-adapted vLLM profile on 8002 serving explicit name `qwen3-8b-base` |

All MiST profiles declare the same Q4_K_M artifact SHA-256
(`ad16d6d9…5bc1b3c`, the full value is in each profile) and a 120-second
request timeout. For Ollama, that digest is the GGUF layer blob's SHA-256;
the Ollama manifest model digest and the GGUF file digest identify different
objects. The matched 4096 profiles are the primary comparison protocol.

`qwen3-base-vllm-4096.json` selects the base arm for comparison with MiST:
`mradermacher/Qwen3-8B-Base-GGUF` `Qwen3-8B-Base.Q4_K_M.gguf`, artifact
SHA-256 `5ff97777…0b5d02c7` (full value in the profile), converted from the
documented `Qwen/Qwen3-8B-Base` parent of MiST. It uses the same 4096/512
limits, 120-second timeout and primary vLLM flags as `mist-vllm-4096.json`,
with explicit served name `qwen3-8b-base`. On this 6 GiB host, launch the base
server with `PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True`; the first base
attempt without it hit a CUDA OOM during prefill. The base checkpoint is
pretrained, not instruction-tuned, so schema/validation failures are expected.
The base arm has now been executed on both ENPCS and Market-lab dev/replay
corpora; results are recorded in
[Phase 3.4 inference optimization](phase-3.4-inference-optimization.md) (ENPCS
tied MiST at 63.6% accuracy with the same per-case verdicts; on Market-lab
MiST scored 37.8% vs base 13.3%, and all valid base responses were `routine`).
The comparison is base versus fully adapted MiST-8B-DPO, not a single-stage
ablation, and both corpora are dev/replay only.

Context 3072 is insufficient for the frozen benchmarks with 512 output
tokens reserved. Tokenizer preflight found one of 11 ENPCS `benchmark-04`
packets requiring 3266 tokens (2754 prompt + 512 reserve) and three of 45
Market-lab `benchmark-02` packets requiring up to 3684 tokens. All 56
packets fit a 4096-token context. Do not silently truncate evidence or lower
the output reserve to make 3072 pass; use the 4096 profiles for the frozen
comparisons and keep 3072 runs separate as diagnostics or pilot runs.

Check `curl -fsS http://127.0.0.1:8002/v1/models`. The ID must match
`served_model` exactly after home directory expansion. Copy a profile locally
to select another port, alias, artifact or deployment. Profile fingerprints
include the served ID but the absolute path is omitted from metrics. The
vLLM model listing cannot prove the file digest, quantization, template or
GPU settings. Record those separately as operator declarations. The preflight
helper verifies a local file digest when `--artifact` or an existing
`served_model` path is available and never stores raw packets:

```sh
PYTHONPATH=src .venv/bin/python experiments/inference/preflight.py \
  --profile experiments/inference/profiles/mist-vllm-4096.json \
  --manifest data/local/slm-web-enpcs-replay/manifest.json \
  --split enpcs-replay --artifact ~/models/vllm/mist-8b.gguf \
  --output data/local/phase-3.4/preflight/enpcs-benchmark-04-4096.json
```

The primary 4096 server profile uses these settings on a 6 GiB RTX 3060
laptop: one sequence at a time, 512 batched tokens, a 0.96 GPU memory budget
and eager mode. A 0.94 budget failed startup because vLLM reported 4096
context needing 0.56 GiB of KV cache against 0.47 GiB available (estimated
maximum 3440). A 0.97 budget with 1024 batched tokens started and passed
tokenizer preflight, but the first chat completion ran out of GPU memory
(24 MiB needed with only 17 MiB free). Dropping to 0.96 with 512 batched
tokens left enough runtime headroom and is the working profile. Ollama uses
the same MiST GGUF, 4096 context, 512 reserved output tokens, temperature 0,
seed 42, thinking disabled and the `case-investigation-v4` prompt. Measure
one backend at a time; they must not compete for the GPU.

```sh
.venv-vllm/bin/vllm serve ~/models/vllm/mist-8b.gguf \
  --served-model-name mist-8b --host 127.0.0.1 --port 8002 \
  --max-model-len 4096 --max-num-batched-tokens 512 \
  --max-num-seqs 1 --gpu-memory-utilization 0.96 --enforce-eager
```

An earlier experimental 4096 command used `max-num-batched-tokens 512`,
`max-num-seqs 2` and `gpu-memory-utilization 0.95`; that near-capacity run
stopped on CPU heat, so sustained operation was unverified. The later completed
batch2 ablation used `max-num-seqs 2`, `gpu-memory-utilization 0.96` and CUDA
graphs with client concurrency 2; it completed without skipped requests but was
not beneficial (see [Phase 3.4 inference optimization](phase-3.4-inference-optimization.md)).
Keep concurrency and batching ablations as separate profiles and verify cooling
before load.

Select the profile in **Inference** (`/serving`) as an admin, or set the
startup/reset default in root `.env`:

```sh
NOXALYT_SERVING_PROFILE=experiments/inference/profiles/mist-ollama-4096.json
```

This connects the existing console job and enables the stateful workflow.
The workflow route fills omitted model, prompt and serving IDs from the
active profile and rejects conflicts. In this profile-wired mode the stateful
runner creates the deterministic `sandbox_noop` proposal in `proposed` status
alongside the response finding; approval and execution remain separate
analyst/admin actions. An explicitly injected workflow runner retains control.
Use **Reset to .env default** in the console (or `POST /api/serving/reset`) to
return to the configured startup profile. An explicitly unset
`NOXALYT_SERVING_PROFILE` retains legacy behavior. Resume requires the original
profile fingerprint and prompt.

## Evidence and validation

The investigation node receives the verified case projection through
`evidence.search`. It groups facts by event kind independently of the model.
Only the case packet is sent to the frozen prompt. Subsequent retrieval
nodes keep their separate knowledge citations. No retrieved text, previous
verdict, raw logs or gold labels are added to this prompt.

The model returns the existing decision schema. Python validates types,
verdict, risk and case-local citation IDs against event kinds. An omitted kind
generates a limitation. Unsupported free-text claims still require review
in the benchmark worksheet. Checkpoints retain derived facts, validated
decision codes, IDs and selected numeric metrics. Model prose cannot become
a verified workflow fact or an executable action. If inference fails, the
workflow reports a limitation and keeps verified observations.

## Measurement

The vLLM client checks the deployed context and uses `/tokenize` on the
same chat messages and thinking setting as generation. JSON schema is passed
as a decoding constraint. Excess context fails before generation. The
stream must contain a normal finish, usage consistent with preflight, and
a completion marker. To measure a verified packet without generation call
`create_client(load_profile(path)).backend.preflight(packet)` for vLLM.

Measured on the local MiST 3072 server with `case-investigation-v4` and
the pilot manifest. These are tokenizer measurements only.

| Case | Input tokens | With 512 reserved |
| --- | ---: | ---: |
| ssh-routine | 384 | 896 |
| ssh-repeated-failures | 890 | 1402 |
| ssh-missing-failure | 790 | 1302 |
| web-routine | 509 | 1021 |
| web-client-change | 737 | 1249 |

Keep 3072 experiments separate from 4096 runs. The live 4096 preflight reports
are `data/local/phase-3.4/preflight/enpcs-benchmark-04-4096.json` (MiST, 11
cases, max required 3266), `data/local/phase-3.4/preflight/market-benchmark-02-4096.json`
(MiST, 45 cases, max required 3684), and
`data/local/phase-3.4/preflight/enpcs-benchmark-04-base-4096.json` (base, 11
cases, max required 3266); all report `all_fit: true` with the artifact
SHA-256 verified. The historical v2 investigation has a different prompt.
Match input hashes, templates, settings, cache state and model weights before
comparing engines. The profile records declared
prefix caching, chunked prefill, KV dtype, attention backend, eager mode,
sequence and batch limits. Null values mean unspecified. Verify effective
settings in the external server before attributing performance differences.

- `results.jsonl` stores per-case outcomes and metrics. Compare
  `inference_first_visible_s` from HTTP request to first nonempty text,
  `inference_s` for the stream and `investigation_s` for the adapter call
  including setup and validation. Packet building and later workflow nodes
  are outside that interval. Visible TPOT estimates inter-token time from
  chunks. Effective tokens/s includes prefill.
- `summary.json` includes batch wall time, client concurrency, throughput,
  resource peaks and optional vLLM counters. Client concurrency sets worker
  count. The external scheduler decides actual overlap. Server counters
  include other clients and GPU samples include other processes. Isolate
  experiments and report cache hits. Short peaks can escape sampling.
- For optional GPU 0 memory, utilization, power and temperature in the
  benchmark process install `requirements-telemetry.txt` into its environment.
  Existing machine-wide RAM and nvidia-smi sampling remains available.
  Missing samples mean unavailable. Monitoring does not enforce thermal limits.
- Run `.venv/bin/python -m unittest discover -s tests` and
  `.venv/bin/python -m unittest discover -s apps/api/tests` for regression checks.

## Phase 3.4 results and recommended profile

The matched baselines and optimization ablations are recorded in
[Phase 3.4 inference optimization](phase-3.4-inference-optimization.md).
The executed optimization arms were ENPCS-only and used local profiles under
`data/local/phase-3.4/profiles/`; the tracked primary profiles above remain
the matched baseline protocol.

Best measured vLLM configuration for this 6 GiB host and workload: prefix
caching ON + CUDA graphs ON (`enforce_eager=false`) + `max_num_seqs=1` +
`max_num_batched_tokens=512` + `gpu_memory_utilization=0.96`, optionally with
explicit `--attention-backend FLASH_ATTN` for a declared backend. Prefix
caching ON reduced wall time by about 12% and prefill time by about 23% versus
prefix OFF; CUDA graphs reduced decode time by about 19% versus eager. Batch2 /
concurrency 2 nearly doubled median latency and halved effective tokens/s, so
do not use it for this workload. One ENPCS case changed verdict between arms;
that is recorded as one-case sensitivity, not a quality improvement. True
KV-cache-off is unsupported by vLLM 0.20; prefix-caching OFF is not equivalent
to KV-cache-off. Quantization variants, FP8 KV cache, and a Market-lab
optimized rerun were not executed. The matched vLLM base-vs-adapted arm was
executed on both dev/replay corpora: ENPCS tied at 63.6% accuracy with the same
per-case verdicts, while Market-lab adapted MiST scored 37.8% vs base 13.3%
(84.4% vs 80.0% coverage); see the Phase 3.4 report for caveats.

## A healthy endpoint with stalled generation

The supplied matched vLLM profiles use the same 120-second total request
limit as Ollama and do not set a shorter first-token deadline. For a
stall-handling experiment, set `first_token_timeout` to a value within the
request timeout. A connection refusal or first-token timeout stops new
submissions for that model in the current batch. Already running requests
can finish. The report keeps skipped cases as failures, labels them
`skipped_stalled_engine` and excludes them from submission throughput.
Discard interrupted batches from speed comparisons. A fresh run needs a
new output directory. A successful health check alone cannot verify decode.
