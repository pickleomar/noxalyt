# Local SLM investigation and evaluation

Open a saved case in the analyst console and choose **Run AI investigation**.
The existing finding stays visible. AI results are stored against that case
and can be reopened. Shadow mode remains read-only.

The investigator verifies cited raw lines against the evidence index. Its
input contains selected event facts and case-local aliases for account,
session, IP, network and request identifiers. It excludes raw log text,
paths, tokens, cookies and passwords. It defaults to local Ollama. [Serving profiles](serving-profiles.md)
can select local vLLM or an offline fake. It validates the verdict, next step and cited IDs against the
packet. A valid citation still needs analyst review for semantic support.
The model cannot call tools or execute actions.

## Verdict policy

The investigation prompt uses one shared policy for the three verdicts:

- `routine`: an ordinary observed event with no signal that warrants analyst attention.
- `review`: behavior that warrants analyst attention, even when exploit success or
  compromise is not confirmed.
- `insufficient_evidence`: key evidence is missing or unavailable, or the supplied
  facts cannot support a verdict. It is not a default for “no compromise confirmed”
  or for events that merely have a possible benign explanation.

A web client change by itself may still be insufficient when it is the only signal
under review, but the model must consider the full packet and must not let a possible
benign explanation override other observed behavior that warrants attention.

## Versioned serving configuration

`src/noxalyt/serving/` adds a compatibility layer around the existing
`OllamaClient`. It leaves the prompt text, output schema, validation rules,
digest pins, benchmark splits, and evidence projections unchanged while making
the model, prompt, and serving configuration IDs explicit for every run:

| Alias | Ollama tag | Model config ID | Digest pin |
|---|---|---|---|
| `mist` | `hf.co/mradermacher/MiST-8B-GGUF:Q4_K_M` | `model:mist:v1` | `7d3861529b46` |
| `qwen3-base` | `hf.co/mradermacher/Qwen3-8B-Base-GGUF:Q4_K_M` | `model:qwen3-base:v1` | not pinned |
| `qwen-modified` | `huihui_ai/qwen3-abliterated:8b` | `model:qwen-modified:v1` | `543f9deff86d` |
| `qwen` | `qwen3:8b` | `model:qwen:v1` | not pinned |
| `phi` | `phi4-mini:3.8b-q4_K_M` | `model:phi:v1` | not pinned |
| `qwen-small` | `qwen3.5:4b` | `model:qwen-small:v1` | not pinned |

`qwen-modified` is the abliterated no-guardrail comparator, not a stock
Qwen3-8B-Base checkpoint. `qwen3-base` is the Qwen3-8B-Base checkpoint used for
the executed MiST base-vs-adapted vLLM arm; the vLLM profile pins its GGUF
artifact SHA-256, while the default Ollama tag is not digest-pinned and is not
exposed in the dashboard. The base arm tied MiST on ENPCS dev/replay (63.6%
accuracy, same valid-case verdicts) but scored 13.3% vs 37.8% on Market-lab
dev/replay with all valid responses `routine`; see
[Phase 3.4 inference optimization](phase-3.4-inference-optimization.md). The
comparison is base versus fully adapted MiST-8B-DPO, not a single-stage
ablation, and does not establish held-out generalization.
The existing alias names are preserved for the frozen benchmark runs; `qwen`
and `phi` remain available for stock-alias experiments. The adapter also
accepts an exact Ollama tag and resolves it to its canonical alias.

- **Prompt config:** `prompt:case-investigation-v4` (`prompt_version:
  case-investigation-v4`) with the SHA-256 of the prompt template. The prompt
  text itself is not copied into run metrics.
- **Serving config:** `serving:ollama:<alias>:<prompt-version>:ctx<context>:out<output-tokens>:temp0:seed42:thinkfalse:v1`.
  Registry schema version: `serving-registry-v1`.
- **Per-run metrics:** `model_alias`, `model`, `model_config_id`,
  `model_family`, `model_digest_pin`, `prompt_version`, `prompt_config_id`,
  `prompt_template_sha256`, `serving_config_id`, `serving_registry_version`,
  `runtime_backend`, `model_digest`, `quantization`, `runtime`, `settings`, and
  `runtime_details`. Live Ollama metadata supplies the digest, quantization,
  server version, port, placement, load duration, done reason, and sampled
  resident/VRAM bytes. Unknown runtime fields are recorded as `null` rather
  than inferred. Only `input_sha256` is stored for the packet; raw packets,
  model outputs, and response bodies are not stored in metrics.
- **Benchmark report:** `summary.json` adds `serving_registry_version`,
  `serving_configs`, and a per-model `serving_config`; every row in
  `results.jsonl` carries the same versioned metadata, including failed rows.
  Existing Phase 0 splits and the immutable `web-audit-v1` projection remain
  unchanged; versioned `web-audit-v2` manifests are opt-in, and the benchmark
  rejects the `rules` baseline for both web-audit projections.

The adapter can be used directly for model-backed work:

```python
from noxalyt.serving import VersionedServingAdapter
from noxalyt.slm.investigate import InferenceSettings, OllamaClient

adapter = VersionedServingAdapter(
    OllamaClient(InferenceSettings(context=4096, output_tokens=1024))
)
result = adapter.investigate("qwen", packet)
print(adapter.describe("phi"))
```

The analyst API uses the adapter when running saved-case investigations and
can select Ollama, local vLLM or the offline fake through a serving profile.
The matched Phase 3.4 protocol uses the same MiST Q4_K_M GGUF artifact with a
4096-token context and 512 output tokens on both engines; 3072 is diagnostic
because frozen benchmark packets exceed that budget. Matched baselines,
optimization ablations, unrun scope decisions, and limitations are recorded in
[Phase 3.4 inference optimization](phase-3.4-inference-optimization.md).

## Open the dashboard

Start Ollama locally with a cached model, then build and launch the dashboard
from the repository root:

```sh
ollama serve
```

In a second terminal:

```sh
cp .env.example .env
# optionally edit NOXALYT_SERVING_PROFILE / NOXALYT_DATA_ROOT / auth in .env
npm --prefix apps/web ci
npm --prefix apps/web run build
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

Root `.env` is the single configuration source; the launcher loads it and
runs from the repository root. The default `.env.example` uses
`NOXALYT_SERVING_PROFILE=experiments/inference/profiles/mist-ollama-4096.json`
and discovers the multi-lab sources under `NOXALYT_DATA_ROOT=data`, saving
state in `data/local/cases.sqlite3`. Open a case in the console and choose
**Run AI investigation**; the SLM job snapshots the active profile and records
its serving config ID/fingerprint in LLMOps. Use **Inference** (`/serving`) to
switch to another allow-listed profile such as a vLLM profile or offline
`fake` profile, or reset to the `.env` default. To use a legacy single bundle,
set `NOXALYT_DATA_DIR` in `.env`; for a saved web case you may also point
`NOXALYT_CASE_DB` at its existing database. Use one dashboard worker per case
database.

## Reproduce the pilot

```sh
PYTHONPATH=src python3 -m noxalyt.slm.benchmark \
  --manifest experiments/cases/slm-pilot/manifest.json \
  --labels experiments/cases/slm-pilot/labels.json \
  --models rules mist qwen-modified \
  --output-dir data/local/slm-pilot/my-run
```

Choose a new output directory on each run. Both 8B models use the same
case packets, temperature zero, a 4,096-token context, and a 1,024-token output
cap by default. Pass `--output-tokens 512` to reproduce the earlier comparison
setting; keep it fixed across models within one run. Use `--context 2048` only
as a separate matched experiment. For a controlled run use a dedicated Ollama
instance with one model loaded at a time. The report records whether a model was
already resident, generation placement and timing, and sampled machine-wide RAM
and VRAM when available. Machine-wide usage includes other processes.

The benchmark writes individual decisions and failures in `results.jsonl`,
verdict metrics in `summary.json`, and a worksheet in `claim-review.csv`.
The app derives the advisory next step from the verdict and records risk as
unknown for insufficient evidence. The summary reports validation failures
separately from exact verdict agreement, both across all cases and among
accepted responses. It also reports coverage and abstention:

- `coverage`: share of cases with a committed verdict (`routine` or `review`).
- `abstention_rate`: share of cases predicted `insufficient_evidence`.
- `failure_rate`: share of cases with a runtime or validation failure.
- `validation_failure_rate`: share of cases that failed schema/citation validation.

`per_label` and `confusion` show class-level precision, recall, F1 and the
expected-vs-predicted matrix. When labels include `family`, `by_family` repeats
the classification metrics for each family. Coverage, abstention and failure
rates add up to 100% of cases; validation failures are a subset of failures.
Failures record a safe `failure_reason` (`truncated_json`, `invalid_json`, or
`schema_validation`) when available, plus `done_reason` and
`hit_output_limit` in row metrics; raw model responses are not stored. The
summary also records the inference context/output settings. Fill the
worksheet's support column after reading the cited raw evidence.
Schema and citation-ID validation alone cannot establish that a claim is true.
The gold labels never enter the model request.

This pilot contains five cases from two capture groups. It checks the
evaluation plumbing and surfaces model errors; its scores should not be
treated as a held-out quality benchmark. The stock Qwen and Phi aliases
are available via `--models qwen phi` once cached. Comparisons across a
larger reviewed corpus, retrieval, fine-tuning, agent configurations, and
inference settings are separate experiments.

The [web vulnerability triage corpus](../experiments/cases/slm-web-corpus/README.md)
expands lab replay to nine scenario families. It has its own evidence
projection and answer key because the original pilot focused on login
patterns and session changes.

## Verify versioned serving integration

```sh
python3 -m unittest tests.test_serving -v
# 7 tests OK

python3 -m unittest discover -s tests
# 140 tests OK, 2 optional skipped (current suite after Phase 3.5)

.venv/bin/python -m unittest discover -s apps/api/tests
# 15 tests OK
```

The serving tests cover registry coverage for all model aliases, deterministic
versioned IDs, prompt template hashing, compact metadata, successful/guard/
failure Ollama metrics, adapter enrichment for arbitrary backends and errors,
benchmark report/row metadata, and preserved split/projection rules.
