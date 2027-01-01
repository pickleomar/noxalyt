# Market black-box SLM triage corpus

This corpus turns the fresh Market attack and benign captures into reviewed
`web-audit-v2` triage windows. It is kept separate from the ENPCS corpus and
from the archived Market corpus.

| Capture | Run | Role |
|---|---|---|
| Attack | `20270101T194027Z-ClIP77` | black-box attack campaign |
| Benign | `20270101T203525Z-hBcMo4` | ordinary storefront and support control |

There are 15 cases: 9 `review` attack windows, 2 deliberately partial
`insufficient_evidence` windows, and 4 `routine` benign controls. Families cover
session fixation, broken object authorization, token validation, reset-token
abuse, SSRF, path traversal, CSRF state change, stored XSS, search timing, and
ordinary authentication/search/order/support activity.

`annotations.json` records reviewed raw application line numbers, expected
event types, verdicts, families, and rationales. `build.py` verifies each raw
line against its evidence hash, attaches matching proxy records, enforces the
`MAX_VIEW_BYTES=6000` limit, and refuses unavailable or omitted evidence so
reviewed windows cannot silently shrink.

```sh
PYTHONPATH=src .venv/bin/python experiments/cases/slm-market-blackbox/build.py \
  --output-dir data/local/slm-market-blackbox-v2

PYTHONPATH=src .venv/bin/python -m noxalyt.slm.benchmark \
  --manifest data/local/slm-market-blackbox-v2/manifest.json \
  --labels data/local/slm-market-blackbox-v2/labels.json \
  --split market-blackbox-replay \
  --profile experiments/inference/profiles/mist-ollama-4096.json \
  --output-dir data/local/benchmarks/market/slm-mist-ollama-4096-01
```

The matching local serving choice was the tracked `mist-ollama-4096.json`
profile serving pinned MiST-8B-GGUF Q4_K_M on loopback Ollama. Gold labels never
reach inference; only the pseudonymized packet is sent to the model.

Observed development/replay result for MiST: 15 cases, 10 valid responses and 5
validation failures (4 schema-validation failures, 1 truncated JSON), 53.3%
accuracy, 66.7% coverage, and 55.6% review recall. The model predicted review
on both deliberately partial windows that were labeled insufficient evidence;
several other review or routine windows failed validation. These numbers are
descriptive replay results, not held-out performance; do not compare them
directly with ENPCS results. Keep results under `data/local/benchmarks/` local
and include only summarized, safe metrics in reports.
