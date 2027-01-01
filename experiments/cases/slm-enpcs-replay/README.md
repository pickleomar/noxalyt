# ENPCS replay corpus

This corpus contains 11 evidence windows. The default `web-audit-v1` build
uses two archived ENPCS captures made after adding the first semantic audit
events to the Noxalyt overlay:

| Capture | Run |
|---|---|
| Benign | `enpcs-20261222T010130Z-benign` |
| Attacked | `enpcs-20261222T010245Z-attacked` |

Each capture started from a reset database volume. The attacked capture uses
the lab driver to walk the intended chain from the writeup: a preset config
override, a successful validation, ten overlapping apple/drink purchase pairs,
feeds to reach the architect rank, SQL lesson probes, the `SELECT ... INTO
OUTFILE 'flag.txt'` overwrite, a second preset override, and a final successful
validation. The driver checks that the final validation returns a different
flag value, but flag values and request/response payloads are never written to
the capture.

| Case type | Count |
|---|---:|
| Routine controls | 7 |
| Review windows | 4 |
| Insufficient evidence | 0 |

## What the new telemetry establishes

The review windows now have semantic events rather than only generic HTTP
records:

- `enpcs-prototype-pollution-config-override` records an accepted client
  config override with a prototype-related key and a later successful
  validation. The server still cannot observe browser `Object.prototype` state,
  so the expected verdict is `review`, not confirmed exploitation.
- `enpcs-overlapping-purchase-timing` shows two delayed purchases starting from
  balance 65 with item costs 6 and 3, completing about 12 ms apart, and both
  reporting balance 59. The expected balance would be 56 if both charges
  applied.
- `enpcs-architect-lesson-probing-burst` shows four failed SQL statement
  attempts paired with application errors/HTTP 500 and three later successful
  `SELECT` statements within about 100 ms.
- `enpcs-sql-outfile-flag-write` shows a successful `SELECT` statement, a
  stored file-write event for an 8-character filename, a second prototype-key
  config override, and a successful validation in sequence. The SQL text,
  written content, and returned flag value remain absent from the model packet.

The routine controls cover ordinary registration, a single delayed purchase,
feeding, successful and rejected validation, an unauthorized lesson read, and
a home-page request. The single-purchase control isolates the same delayed
purchase behavior without overlapping requests.

## Build the version 1 baseline (default)

From the repository root:

```sh
PYTHONPATH=src python3 experiments/cases/slm-enpcs-replay/build.py \
  --output-dir data/local/slm-web-enpcs-replay
```

The default projection is `web-audit-v1` and uses the archived legacy run IDs
listed above. The builder verifies every selected application record against
its raw line digest, joins matching proxy records by request ID, and validates
every packet against the `web-audit-v1` record and byte limits. Existing v1
manifests and results remain unchanged.

## Build the version 2 replay corpus

Fresh captures made with the current overlay include the new same-request
`jwt_accepted` / `jwt_rejected` metadata events alongside the existing
`method` and route-template `route` fields:

| Capture | Run |
|---|---|
| Benign | `enpcs-20270101T183945Z-benign` |
| Attacked | `enpcs-20270101T183945Z-attacked` |

Build from those captures into a new output directory:

```sh
PYTHONPATH=src python3 experiments/cases/slm-enpcs-replay/build.py \
  --output-dir data/local/slm-enpcs-replay-v2 \
  --projection web-audit-v2 \
  --benign enpcs-20270101T183945Z-benign \
  --attacked enpcs-20270101T183945Z-attacked
```

The reviewed line numbers in `CASES` describe the legacy capture layout.
Newer instrumentation appends `jwt_accepted` and `jwt_rejected` application
events; the builder excludes those instrumentation events when mapping legacy
line numbers and, for `web-audit-v2` only, attaches same-request JWT metadata
events to the packet. Archived raw logs are never edited. Version 2 keeps the
32-record and 6,000-byte limits, fails on unavailable evidence, and reports
verified-but-omitted records separately through `omitted_evidence_count`. The
fresh 11-case build has 83 events, 0 unavailable citations, 4 omitted records
on the probing burst, and a maximum packet size of 5,875 bytes.

## Recapture

The driver lives at `labs/enpcs/drive.py`. Use a fresh database volume for each
capture and a new run ID:

```sh
app="$HOME/Desktop/codes/CTF/northsec-ctf-2026/WEB/enpcs"
labs/enpcs/compose.sh "$app" enpcs-cleanup down -v
benign="enpcs-$(date -u +%Y%m%dT%H%M%SZ)-benign"
labs/enpcs/compose.sh "$app" "$benign" up --build -d
python3 labs/enpcs/drive.py benign --port 8090
python3 pipeline.py web --run "$benign"
python3 pipeline.py detect-web --run "$benign" --adapter enpcs
python3 pipeline.py investigate-web --run "$benign"

labs/enpcs/compose.sh "$app" enpcs-cleanup down -v
attacked="enpcs-$(date -u +%Y%m%dT%H%M%SZ)-attacked"
labs/enpcs/compose.sh "$app" "$attacked" up --build -d
python3 labs/enpcs/drive.py attack --port 8090
python3 pipeline.py web --run "$attacked"
python3 pipeline.py detect-web --run "$attacked" --adapter enpcs
python3 pipeline.py investigate-web --run "$attacked"
```

Then pass the new run IDs with `--benign` and `--attacked` to `build.py`,
select `--projection web-audit-v2`, and write to a new `--output-dir`. Do not
reuse an attacked container for a benign capture, reuse the same database
volume for both, or edit archived raw logs. Use `--adapter enpcs` when
detecting or replaying ENPCS so proxy request IDs are preserved and Market
session-risk rules are not fabricated.

## Evaluation status

The first real model run (`benchmark-02`) used the legacy `web-audit-v1`
labels with prompt version `case-investigation-v3` and produced almost
entirely `insufficient_evidence` verdicts; treat it as diagnostic rather than
a final held-out score. The fresh `web-audit-v2` corpus above has been built
and packet-verified, but matched-protocol model results still require a
separately started serving endpoint. Preflight and benchmark read the
projection from the manifest, reject the `rules` baseline for both web-audit
projections, and fail on unavailable evidence; keep new results in a new
directory rather than overwriting old baselines. Do not compare aggregate
ENPCS scores directly with the 45-case Market-lab corpus, and keep SSH
evaluations separate: the scenario distributions and telemetry surfaces
differ.
