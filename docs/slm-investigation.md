# Local SLM investigation and evaluation

Open a saved case in the analyst console and choose **Run AI investigation**.
The existing finding stays visible. AI results are stored against that case
and can be reopened. Shadow mode remains read-only.

The investigator verifies cited raw lines against the evidence index. Its
input contains selected event facts and case-local aliases for account,
session, IP, network and request identifiers. It excludes raw log text,
paths, tokens, cookies and passwords. It sends the packet only to the local
Ollama socket. It validates the verdict, next step and cited IDs against the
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

## Open the dashboard

Start Ollama locally with a cached model, then build and launch the dashboard
from the repository root:

```sh
ollama serve
```

In a second terminal:

```sh
npm --prefix apps/web ci
npm --prefix apps/web run build
NOXALYT_SHADOW_DIR= NOXALYT_SLM_MODEL=mist \
  .venv/bin/python -m uvicorn apps.api.main:create_app \
  --factory --host 127.0.0.1 --port 8001
```

Use the existing run's `NOXALYT_DATA_DIR` and `NOXALYT_CASE_DB` if reviewing a
saved web case. The defaults use the bundled SSH review and
`data/local/cases.sqlite3`. Open the SSH alert as a case, then choose
**Run AI investigation**. Use `NOXALYT_SLM_MODEL=qwen-small` to select the
smaller standard Qwen if MiST fails or is too slow on the laptop. The
modified Qwen is available through the offline benchmark only.
Use one dashboard worker per case database.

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
