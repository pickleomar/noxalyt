# ENPCS black-box SLM triage corpus

This corpus turns the fresh ENPCS attack and benign captures into reviewed
`web-audit-v2` triage windows. ENPCS results remain separate from Market and
SSH results and must not be compared or aggregated with them.

| Capture | Run | Role |
|---|---|---|
| Attack | `enpcs-20270101T194119Z-blackbox` | black-box attack campaign |
| Benign | `enpcs-20270101T191401Z-benign` | ordinary application control |

There are 13 cases: 5 `review` attack windows, 1 deliberately partial
`insufficient_evidence` window, and 7 `routine` benign controls. Attack families
cover prototype-key overrides, overlapping purchase races, mixed SQL-statement
bursts, correlated outfile writes, rejected algorithm-mismatch token probes,
and an isolated file-write partial window. Routine controls cover home,
registration, purchase, feed, validation success and rejection, and
unauthenticated lesson rejection.

`annotations.json` records reviewed raw application line numbers, expected
event types, verdicts, families, and rationales. `build.py` verifies raw records
against normalized evidence hashes, attaches matching proxy records, enforces
the `MAX_VIEW_BYTES=6000` limit, and refuses unavailable or omitted evidence.

```sh
PYTHONPATH=src .venv/bin/python experiments/cases/slm-enpcs-blackbox/build.py \
  --output-dir data/local/slm-enpcs-blackbox-v2

PYTHONPATH=src .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest data/local/slm-enpcs-blackbox-v2/manifest.json \
  --labels data/local/slm-enpcs-blackbox-v2/labels.json \
  --split enpcs-blackbox-replay \
  --profile experiments/inference/profiles/mist-ollama-4096.json \
  --output-dir data/local/benchmarks/enpcs/slm-mist-ollama-4096-01
```

The matching local serving choice was the tracked `mist-ollama-4096.json`
profile serving pinned MiST-8B-GGUF Q4_K_M on loopback Ollama. Qwen3-8B-Base was
not available from the local serving endpoints; only pseudonymized packets were
sent to the model.

Observed development/replay result for MiST: 13 cases, 10 valid responses and 3
validation failures (2 schema-validation failures, 1 truncated JSON), 69.2%
accuracy, 76.9% coverage, and 60.0% review recall. The prototype-override case
was predicted routine. These numbers are descriptive replay results, not
held-out performance; do not compare them directly with Market results. Keep
results under `data/local/benchmarks/` local and include only summarized, safe
metrics in reports.
