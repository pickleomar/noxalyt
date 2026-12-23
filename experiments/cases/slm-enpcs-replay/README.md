# ENPCS replay corpus

This corpus contains 11 evidence windows from two fresh ENPCS captures made
after adding semantic audit events to the Noxalyt overlay:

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

## Build from the normalized captures

From the repository root:

```sh
PYTHONPATH=src python3 experiments/cases/slm-enpcs-replay/build.py
```

The builder verifies every selected application record against its raw line
digest, joins matching proxy records by request ID, and validates every packet
against the `web-audit-v1` record and byte limits. Output goes to
`data/local/slm-web-enpcs-replay/`.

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

labs/enpcs/compose.sh "$app" enpcs-cleanup down -v
attacked="enpcs-$(date -u +%Y%m%dT%H%M%SZ)-attacked"
labs/enpcs/compose.sh "$app" "$attacked" up --build -d
python3 labs/enpcs/drive.py attack --port 8090
python3 pipeline.py web --run "$attacked"
```

Then update the two run IDs in `build.py` and rebuild the manifest and labels.
Do not reuse an attacked container for a benign capture or reuse the same
database volume for both.

## Evaluation status

The first real model run (`benchmark-02`) used the initial labels with prompt
version `case-investigation-v3` and produced almost entirely
`insufficient_evidence` verdicts; treat it as diagnostic rather than a final
held-out score. After the verdict-policy change in `case-investigation-v4`,
obtain another independent fresh capture before using ENPCS as a held-out
check. Use the `enpcs-replay` split and `web-audit-v1` projection; the rules
baseline remains rejected. Do not compare aggregate ENPCS scores directly with
the 45-case Market-lab corpus: the scenario distributions and telemetry
surfaces differ.
