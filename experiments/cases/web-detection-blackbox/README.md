# Web black-box detection benchmark

This directory holds reviewed per-rule count labels for the fresh local web
captures. The two lab tracks are evaluated and reported separately; Market and
ENPCS scores must never be combined or compared directly.

| Lab | Attack capture | Benign control | Reviewed alerts | Reviewed observations |
|---|---|---|---:|---:|
| Market | `20270101T194027Z-ClIP77` | `20270101T203525Z-hBcMo4` | 56 | 10 |
| ENPCS | `enpcs-20270101T194119Z-blackbox` | `enpcs-20270101T191401Z-benign` | 34 | 5 |

The labels were reviewed from raw application and proxy records, not copied
from detector output. Each expected row records the rule, disposition, count,
review stage, raw line references, and rationale. The benign controls expect
zero alerts and zero observations; capture coverage is pinned so a run cannot
silently lose semantic instrumentation.

The Market attack capture covers session fixation, cross-owner object reads,
accepted token algorithm mismatches, internal fetches, path escapes, unsafe
state changes, stored-script chains, search timing, password-reset client
changes and bursts, and HTTP status bursts. The ENPCS attack capture covers
prototype-key overrides, overlapping purchase races, SQL-statement bursts,
correlated outfile writes, rejected algorithm-mismatch probes, and HTTP status
bursts. The fresh benign controls contain ordinary public, sign-in, browsing,
search, order, support, purchase, feed, validation, and authorization traffic.

Run each lab separately:

```sh
PYTHONPATH=src .venv/bin/python -m noxalyt.detection.evaluation \
  --labels experiments/cases/web-detection-blackbox/market.json \
  --runs-dir data/local/web/runs \
  --output data/local/benchmarks/market/detection-blackbox.json

PYTHONPATH=src .venv/bin/python -m noxalyt.detection.evaluation \
  --labels experiments/cases/web-detection-blackbox/enpcs.json \
  --runs-dir data/local/web/runs \
  --output data/local/benchmarks/enpcs/detection-blackbox.json
```

The evaluator verifies the detection report's normalized input hashes and
checks that every alert and observation cites normalized hidden evidence with
matching raw hashes before scoring exact per-rule counts. It reports per-rule
and aggregate TP/FP/FN, precision, recall, and F1 for alerts and observations,
plus benign false alarms. Output contains only safe counts, rule IDs, coverage,
and caveats.

Observed replay results at the time of writing: Market 56/56 alert TP and
10/10 observation TP with zero false positives and zero benign false alarms;
ENPCS 34/34 alert TP and 5/5 observation TP with zero false positives and zero
benign false alarms. These are development/replay checks on captures available
during rule and corpus construction, not a formal held-out benchmark. Freeze
the runs or make fresh post-freeze captures before reporting unbiased held-out
metrics.
