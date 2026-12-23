# Phase 0 baseline freeze

Recorded: 2026-12-23

This note freezes the reproducible development baseline for the SLM
investigation slice before Phase 1 work begins. It records code changes,
provenance, evidence-integrity checks, benchmark metrics, and the claim
support review. The numbers here are **dev/replay diagnostics**, not a
held-out evaluation.

## Code and provenance state

- Base revision: `ea9a99e8251082e90689a201da24424a8eaf693f`
- Working tree at benchmark time: **dirty** (`git_worktree_dirty: true`).
  Phase 0 code and documentation changes were applied on top of `ea9a99e`
  and left uncommitted for the repository owner to commit. After committing,
  rerun the baselines or update the provenance record before describing these
  scores as a clean-tree result.
- External ENPCS checkout was preserved unchanged.
- No raw model responses, payloads, credentials, request/response bodies, SQL
  text, file contents, or flag values were added to logs, results, or reports.

### Phase 0 implementation changes

- Aligned `schema()` and `validate_decision()` with the prompt's limit of at
  most three claims per investigation.
- Added CLI `--output-tokens` to the benchmark and changed the default
  `InferenceSettings.output_tokens` to `1024` so the 22-event probing-burst
  packet no longer truncates. `--output-tokens 512` remains available to
  reproduce the earlier setting.
- Added safe failure diagnostics: `done_reason`, `hit_output_limit`,
  `failure_reason` (`truncated_json`, `invalid_json`, or `schema_validation`),
  per-row `failure_reason`, and summary `failure_reasons`. Raw response text is
  never stored.
- Added `inference_settings` to benchmark `summary.json` so context and output
  limits are frozen with the run.

### Verification

- Core suite: `python3 -m unittest discover -s tests` — **54 tests passed**.
- API suite: `.venv/bin/python -m unittest discover -s apps/api/tests` —
  **7 tests passed**. The system Python lacks `fastapi`; use the project
  virtualenv for API tests.

## Truncation diagnosis

The previous failure on `enpcs-architect-lesson-probing-burst` (22 events,
5,052 serialized bytes, `unavailable_evidence_count == 0`) was caused by the
512-token output cap, not by missing evidence:

| Model | `--output-tokens` | Output tokens | `done_reason` | Parse result |
|---|---:|---:|---|---|
| `mist` | 512 | 512 | `length` | Unterminated JSON string |
| `mist` | 1024 | 570 | `stop` | Valid, 3 claims |
| `qwen-modified` | 512 | 512 | `length` | Unterminated JSON string |
| `qwen-modified` | 1024 | 643 | `stop` | Valid, 3 claims |

In the fresh ENPCS run the same case completed with 570 tokens (`mist`) and
643 tokens (`qwen-modified`), both with `done_reason: stop` and
`hit_output_limit: false`.

## Evidence integrity

Both corpora use `web-audit-v1` and were checked against the packet limits.
Every case packet had `unavailable_evidence_count == 0`.

| Corpus | Split | Cases | Captures | Max records (limit 32) | Max packet bytes (limit 6000) | Unavailable total |
|---|---|---:|---|---:|---:|---:|
| ENPCS replay | `enpcs-replay` | 11 | benign + attacked ENPCS captures (`enpcs-20261222T010130Z-benign`, `enpcs-20261222T010245Z-attacked`) | 22 | 5,052 | 0 |
| Market-lab replay | `lab-replay` | 45 | `20261217T015201Z-4ozjW1`, `20261220T180746Z-r1uJbX`, `20261220T211028Z-cLXd8S` | 24 | 5,701 | 0 |

ENPCS labels: 7 `routine`, 4 `review`, 0 `insufficient_evidence`.
Market-lab labels: 9 `routine`, 21 `review`, 15 `insufficient_evidence`.
Do **not** compare ENPCS aggregate scores directly with Market-lab scores;
telemetry parity and capture independence have not been established.

## Frozen runs and hashes

Both runs used `mist` and `qwen-modified`, context `4096`, output cap `1024`,
temperature `0`, seed `42`, and `think: false`.

### ENPCS baseline — `data/local/slm-web-enpcs-replay/benchmark-04`

| Artifact | SHA-256 |
|---|---|
| `manifest.json` | `173b42399b1e21b286f01cbf6d75eae9e3239f2caddae35c13510d5b13675c5c` |
| `labels.json` | `c727ac0e5734e5f27d5031077d940851f412d197b4cd9cc305e3e00b45a1a126` |
| `benchmark-04/summary.json` | `5520ec1f93bdf05f12bcb6bae7850c3d6374778f57ae95e0eab00bc49a1d66d1` |
| `benchmark-04/results.jsonl` | `c9823adf5a59fda07d9c6af16bcb5615b3b6c42cd0dbebae8da21eacd91adfc9` |
| `benchmark-04/claim-review.csv` | `b3467df045cbce0fb5daf02a48f90db6f5771c4412425f94d1ed17530edcf02e` |

| Model | Accuracy | Coverage | Failures (validation) | Abstention | Routine recall | Review recall / precision | Macro F1 | Median latency |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| `mist` | 81.8% (9/11) | 100% | 0 (0) | 0% | 100% (7/7) | 50.0% / 100% | 0.7708 | 6.06 s |
| `qwen-modified` | 72.7% (8/11) | 100% | 0 (0) | 0% | 100% (7/7) | 25.0% / 100% | 0.6118 | 7.69 s |

`mist` missed `prototype-pollution-config-override` and
`overlapping-purchase-timing` (predicted `routine`). `qwen-modified` also
missed `sql-outfile-flag-write` (predicted `routine`). Both detection models
recovered the probing-burst case as `review`.

### Market-lab baseline — `data/local/slm-web-corpus/benchmark-02`

| Artifact | SHA-256 |
|---|---|
| `manifest.json` | `a4a4d43592fef096ef51638af36a8e99797f5902834af8763d711590c77b64f1` |
| `labels.json` | `3f8b2b0bdbd4404b4a5adfb0b653bc4cf766f4b4ead219d951123f804bd57c1d` |
| `benchmark-02/summary.json` | `56bb565df9790af929239e39e018428d3322e1a0609515c2da5b2991ee603a00` |
| `benchmark-02/results.jsonl` | `0febd76b524b443f711c6fec7bfd1e5afbbe14d34c26eae4a6f296e0ec10ccd2` |
| `benchmark-02/claim-review.csv` | `a086398272dacf1621a1f8186e3a306a830534f889c024edf85d217e38fd1581` |

| Model | Accuracy | Coverage | Failures (validation) | Abstention | Routine recall | Review recall / precision | Macro F1 | Median latency |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| `mist` | 40.0% (18/45) | 84.4% | 7 (7) | 0% | 66.7% (6/9) | 57.1% / 60.0% | 0.3433 | 6.54 s |
| `qwen-modified` | 8.9% (4/45) | 93.3% | 3 (3) | 0% | 44.4% (4/9) | 0.0% / 0% | 0.0593 | 7.03 s |

All 10 Market-lab failures were `schema_validation` failures (invalid,
missing, repeated, or incompatible claim citations), not output truncation.
`mist` failures were `idor-receipt` (3), `time-blind` (3), and one
`routine-sign-in`; `qwen-modified` failures were `reset-token` (1) and
`normal-search` (2). Both models predicted no `insufficient_evidence` cases;
the 15 `insufficient_evidence` cases are currently always answered, which is a
major abstention gap for Phase 1.

## Claim support review

`claim-review.csv` rows were checked against the cited event fields in the
projected packet. Values: `yes` (cited facts support the claim), `partial`
(core fact supported but temporal/causal attribution, count, range, or an
unobserved field is overclaimed), `no` (contradicted or fabricated).

| Run / model | Total | Yes | Partial | No |
|---|---:|---:|---:|---:|
| ENPCS `mist` | 33 | 29 | 4 | 0 |
| ENPCS `qwen-modified` | 32 | 30 | 1 | 1 |
| **ENPCS total** | **65** | **59** | **5** | **1** |
| Market-lab `mist` | 102 | 91 | 6 | 5 |
| Market-lab `qwen-modified` | 117 | 105 | 12 | 0 |
| **Market-lab total** | **219** | **196** | **18** | **5** |

Examples of review findings:

- ENPCS partial claims attribute events to a source IP/network endpoint or POST
  method not present in the cited event; one claim calls request-3 a SQL
  `SELECT` when the cited event is an `UPDATE`. The ENPCS `no` claim says an
  application error occurred on request-5, but no such error exists in the
  packet.
- Market-lab `no` claims include three fabricated user-agent and request-path
  values not present in `web-audit-v1`, and two reversed client-change claims
  (`client-2` to `client-1` when the event says `client-1` to `client-2`).
- Market-lab partial claims include request ranges such as
  “requests-1 through request-12” citing fewer requests, temporal/causal
  wording (“after token acceptance”, “shortly after client change”,
  “subsequent”) while citing only the later event, session attribution on
  `http_request` events that have no session field, and a web-search timestamp
  claim citing only HTTP request events.

This is evidence-support review of projected fields, not a substitute for
analyst validation against raw captures. The review worksheet is intentionally
kept as a local artifact; the summary here and the hashes are the freeze
record.

## Decisions and remaining Phase 0 caveats

- `benchmark-03` remains a historical diagnostic and is superseded by ENPCS
  `benchmark-04`; `docs/benchmark-03-enpcs-report.md` carries a status note.
- Current dev baselines are ENPCS `benchmark-04` and Market-lab `benchmark-02`.
- Clean-provenance rerun is still needed after the owner commits the Phase 0
  changes. Until then all fresh summaries accurately say
  `git_worktree_dirty: true`.
- Held-out ENPCS evaluation still requires a fresh independent capture; the
  11-case ENPCS replay is not held-out.
- Generic/full-telemetry capture design remains future work only.
- RAG/KG, workflow/tool gateway, controlled response, RBAC, LLMOps audit store,
  and dashboard approval/graph views remain for the SOW phases.
