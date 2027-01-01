# Web black-box benchmark (development replay)

This record covers two separate local web-lab tracks on fresh captures made
with the current semantic instrumentation:

| Lab | Attack | Benign control | Detection labels | SLM cases |
|---|---|---|---|---:|
| Market | `20270101T194027Z-ClIP77` (443 events) | `20270101T203525Z-hBcMo4` (31 events) | 56 alerts, 10 observations | 15 |
| ENPCS | `enpcs-20270101T194119Z-blackbox` (836 events) | `enpcs-20270101T191401Z-benign` (61 events) | 34 alerts, 5 observations | 13 |

The Market benign control was produced by the reproducible
`labs/web/benign-campaign.py` script against a reset local Market volume. It
performs ordinary public, storefront, fast-search, owner-order, challenge, and
support activity without printing credentials, bodies, or payloads. Existing
archived raw captures and `web-audit-v1` baselines were not modified.

## Detection track

Reviewed labels live under `experiments/cases/web-detection-blackbox/`, one
file per lab. Counts and rationales were derived from raw application and proxy
conditions, with reviewed line references, rather than copied from detector
output. The reusable evaluator is `src/noxalyt/detection/evaluation.py`.

Before scoring, the evaluator verifies normalized input hashes in the detection
report and confirms every alert and observation cites normalized hidden
evidence with matching raw hashes. It scores exact per-rule counts, separating
alerts from observations and reporting benign false alarms.

| Lab | Alerts TP/FP/FN | Precision / recall / F1 | Observations TP/FP/FN | Benign false alarms |
|---|---|---:|---|---:|
| Market | 56/0/0 | 1.00 / 1.00 / 1.00 | 10/0/0 | 0 |
| ENPCS | 34/0/0 | 1.00 / 1.00 / 1.00 | 5/0/0 | 0 |

Per-lab reports are written under
`data/local/benchmarks/market/detection-blackbox.json` and
`data/local/benchmarks/enpcs/detection-blackbox.json`. Results are replay
checks on captures used during rule and label development, not held-out
performance. Market and ENPCS scores are not comparable because their rules,
telemetry, and case mixes differ.

## SLM triage track

Fresh corpus builders and reviewed annotations live under
`experiments/cases/slm-market-blackbox/` and
`experiments/cases/slm-enpcs-blackbox/`. Both build `web-audit-v2` manifests
and labels with hash-verified raw records, proxy joins, bounded packets, and
no omitted or unavailable evidence. Labels have `review`, `routine`, and
deliberately partial `insufficient_evidence` cases; gold labels never enter
inference.

The serving choice was the tracked matched profile
`experiments/inference/profiles/mist-ollama-4096.json` serving pinned
MiST-8B-GGUF Q4_K_M on loopback Ollama. The vLLM endpoint was not serving, and
Qwen3-8B-Base was not available locally, so no cross-model or matched-protocol
v2 recalculation is claimed here.

| Lab | Cases (review / insufficient / routine) | Valid / failed | Accuracy | Coverage | Review recall |
|---|---|---:|---:|---:|---:|
| Market | 15 (9 / 2 / 4) | 10 / 5 | 53.3% | 66.7% | 55.6% |
| ENPCS | 13 (5 / 1 / 7) | 10 / 3 | 69.2% | 76.9% | 60.0% |

Validation failures were mostly schema-validation failures (model claims cited
missing, repeated, or incompatible evidence) plus one truncated JSON response
per lab. The model also predicted routine on the ENPCS accepted prototype-key
override window and review on both deliberately partial Market windows. These
are observed replay outcomes, reported without changing the fixed labels or
hiding failures.

Per-lab result directories are separate:
`data/local/benchmarks/market/slm-mist-ollama-4096-01/` and
`data/local/benchmarks/enpcs/slm-mist-ollama-4096-01/`. As with detection,
these are development/replay numbers and must not be compared directly across
labs or treated as held-out benchmark conclusions. Formal held-out evaluation
requires freezing these traces or making fresh post-freeze captures.

## Reproduce

```sh
# Fresh Market benign control (after `labs/reset.sh web && labs/start.sh web`)
.venv/bin/python labs/web/benign-campaign.py \
  --report /tmp/opencode/market-benign-report.json

# Detection evaluation, one lab at a time
PYTHONPATH=src .venv/bin/python -m noxalyt.detection.evaluation \
  --labels experiments/cases/web-detection-blackbox/market.json \
  --runs-dir data/local/web/runs \
  --output data/local/benchmarks/market/detection-blackbox.json
PYTHONPATH=src .venv/bin/python -m noxalyt.detection.evaluation \
  --labels experiments/cases/web-detection-blackbox/enpcs.json \
  --runs-dir data/local/web/runs \
  --output data/local/benchmarks/enpcs/detection-blackbox.json

# Fresh SLM corpora
PYTHONPATH=src .venv/bin/python experiments/cases/slm-market-blackbox/build.py \
  --output-dir data/local/slm-market-blackbox-v2
PYTHONPATH=src .venv/bin/python experiments/cases/slm-enpcs-blackbox/build.py \
  --output-dir data/local/slm-enpcs-blackbox-v2

# SLM benchmark, one lab at a time, with local Ollama serving MiST
PYTHONPATH=src .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest data/local/slm-market-blackbox-v2/manifest.json \
  --labels data/local/slm-market-blackbox-v2/labels.json \
  --split market-blackbox-replay \
  --profile experiments/inference/profiles/mist-ollama-4096.json \
  --output-dir data/local/benchmarks/market/slm-mist-ollama-4096-01
PYTHONPATH=src .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest data/local/slm-enpcs-blackbox-v2/manifest.json \
  --labels data/local/slm-enpcs-blackbox-v2/labels.json \
  --split enpcs-blackbox-replay \
  --profile experiments/inference/profiles/mist-ollama-4096.json \
  --output-dir data/local/benchmarks/enpcs/slm-mist-ollama-4096-01
```

The benchmark keeps graph surfaces read-only, proposals non-automatic, SQLite
state, and raw payloads, credentials, tokens, query text, SQL, file contents,
flags, and `served_model` paths out of model packets and safe report summaries.
