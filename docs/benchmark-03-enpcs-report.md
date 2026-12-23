# Benchmark 03 Report: ENPCS Replay with Verdict Policy v4

**Date:** 2026-12-23  
**Split:** `enpcs-replay`  
**Projection:** `web-audit-v1`  
**Prompt version:** `case-investigation-v4`  
**Status:** Historical diagnostic/dev benchmark — generated before the Phase 0
checkpoint commit (`git_worktree_dirty: true`), and superseded by benchmark 04
after the output-cap and safe-failure changes. Do not treat it as a final
held-out score.

## 1. Executive Summary

Benchmark 03 evaluated `mist` and `qwen-modified` on the 11-case ENPCS replay
corpus after updating the investigation verdict policy and adding coverage and
per-family reporting.

Both models improved substantially over benchmark 02 in coverage and stopped
abstaining entirely:

- `mist`: **72.7% accuracy**, **90.9% coverage**, **0% abstention**, **25% review recall**.
- `qwen-modified`: **63.6% accuracy**, **90.9% coverage**, **0% abstention**, **0% review recall**.

The improvement is real but incomplete. All seven routine controls were
classified correctly, but both models missed the prototype-pollution and
race-condition review cases, and both failed validation on the SQL probing
burst. `mist` caught the SQL outfile case; `qwen-modified` did not.

Because the v4 verdict policy was informed by benchmark 02, this ENPCS run is a
diagnostic/dev result. A fresh ENPCS capture is still needed for final held-out
evaluation.

## 2. Setup

| Item | Value |
|---|---|
| Manifest | `data/local/slm-web-enpcs-replay/manifest.json` |
| Labels | `data/local/slm-web-enpcs-replay/labels.json` |
| Manifest SHA-256 | `173b42399b1e21b286f01cbf6d75eae9e3239f2caddae35c13510d5b13675c5c` |
| Labels SHA-256 | `c727ac0e5734e5f27d5031077d940851f412d197b4cd9cc305e3e00b45a1a126` |
| Capture groups | `enpcs-20261222T010130Z-benign`, `enpcs-20261222T010245Z-attacked` |
| Cases | 11 total: 7 `routine`, 4 `review`, 0 `insufficient_evidence` |
| Evidence integrity | All packets had `unavailable_evidence_count == 0`; max 22 records / 5,052 bytes |
| Model settings | `num_ctx=4096`, `num_predict=512`, `temperature=0`, `seed=42`, `think=false` |

Models:

- `mist`: `hf.co/mradermacher/MiST-8B-GGUF:Q4_K_M`
- `qwen-modified`: `huihui_ai/qwen3-abliterated:8b`

## 3. Aggregate Results

| Metric | `mist` | `qwen-modified` |
|---|---:|---:|
| Cases | 11 | 11 |
| Valid responses | 10 | 10 |
| Answered verdicts | 10 | 10 |
| Abstentions | 0 | 0 |
| Failures | 1 | 1 |
| Validation failures | 1 | 1 |
| Coverage | 90.9% | 90.9% |
| Abstention rate | 0.0% | 0.0% |
| Failure rate | 9.1% | 9.1% |
| Validation failure rate | 9.1% | 9.1% |
| Accuracy | 72.7% | 63.6% |
| Accuracy on valid responses | 80.0% | 70.0% |
| Macro F1 (supported labels) | 0.6375 | 0.4118 |

Definitions:

- **Coverage:** share of cases with a committed verdict (`routine` or `review`).
- **Abstention rate:** share predicted `insufficient_evidence`.
- **Failure rate:** share with a runtime or validation failure. Validation
  failures are a subset of failures.
- **Accuracy:** exact verdict match across all cases, including failures as
  incorrect.

## 4. Per-Case Results

| Case | Expected | `mist` | `qwen-modified` |
|---|---|---|---|
| `enpcs-routine-home-page` | routine | routine | routine |
| `enpcs-routine-account-registration` | routine | routine | routine |
| `enpcs-routine-store-purchase` | routine | routine | routine |
| `enpcs-routine-feed-action` | routine | routine | routine |
| `enpcs-routine-validation-request` | routine | routine | routine |
| `enpcs-routine-rejected-validation` | routine | routine | routine |
| `enpcs-routine-unauthorized-lesson-read` | routine | routine | routine |
| `enpcs-prototype-pollution-config-override` | review | routine | routine |
| `enpcs-overlapping-purchase-timing` | review | routine | routine |
| `enpcs-architect-lesson-probing-burst` | review | failed (validation) | failed (validation) |
| `enpcs-sql-outfile-flag-write` | review | review | routine |

## 5. Class-Level and Family-Level Results

### Per-label metrics

| Model | Label | Support | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|
| `mist` | routine | 7 | 0.778 | 1.000 | 0.875 |
| `mist` | review | 4 | 1.000 | 0.250 | 0.400 |
| `qwen-modified` | routine | 7 | 0.700 | 1.000 | 0.824 |
| `qwen-modified` | review | 4 | 0.000 | 0.000 | 0.000 |

`mist` precision for `review` is based on a single predicted review case and
should not be over-interpreted.

### Confusion summary

| Model | Expected routine → predicted routine | Expected review → predicted review | Expected review → predicted routine | Expected review → failed |
|---|---:|---:|---:|---:|
| `mist` | 7 | 1 | 2 | 1 |
| `qwen-modified` | 7 | 0 | 3 | 1 |

### Family results

- All seven routine-control families: both models 1.0 accuracy.
- `prototype_pollution`: both 0.0.
- `race_condition_purchase`: both 0.0.
- `sql_outfile_flag_overwrite`: `mist` 1.0; `qwen-modified` 0.0.
- `sql_statement_probing`: both failed validation.

## 6. Comparison with Benchmark 02

Benchmark 02 used `case-investigation-v3` and almost entirely abstained.
Coverage/abstention values below are recomputed from its `results.jsonl` using
the new metrics.

| Model | Version | Accuracy | Coverage | Abstention | Review recall | Validation failures |
|---|---|---:|---:|---:|---:|---:|
| `mist` | benchmark-02 / v3 | 0.0% | 0.0% | 100.0% | 0.0% | 0 |
| `mist` | benchmark-03 / v4 | 72.7% | 90.9% | 0.0% | 25.0% | 1 |
| `qwen-modified` | benchmark-02 / v3 | 9.1% | 9.1% | 81.8% | 0.0% | 1 |
| `qwen-modified` | benchmark-03 / v4 | 63.6% | 90.9% | 0.0% | 0.0% | 1 |

The policy change fixed the over-abstention problem. However, the models now
show a stronger default-to-`routine` bias, so lower abstention did not translate
into strong review detection.

## 7. Failure and Error Analysis

### Validation failures on the SQL probing burst

Both models failed on `enpcs-architect-lesson-probing-burst`:

- Error: `The model did not return a valid investigation object.`
- Packet size: 22 events / 5,052 bytes — the largest case in the corpus.
- Both runs reached `output_tokens: 512`, exactly the configured `num_predict`
  limit (`input_tokens`: 2,750 for `mist`, 2,756 for `qwen-modified`).
- Raw model responses are not stored, so the exact validation failure reason is
  unknown, but truncation or malformed output at the output cap is the leading
  suspect.

### Review misses

- **Prototype pollution:** both models cited
  `web_client_config_override` with prototype keys, but still returned
  `routine`. The policy says review can be warranted without confirmed exploit
  success, but the models did not apply that to this signal.
- **Race condition:** `qwen-modified` cited two successful purchases and total
  cost 9, but did not flag the balance inconsistency: both purchases started at
  balance 65 and ended at 59, while the expected balance after costs 6 and 3
  would be 56. `mist` cited mostly generic HTTP/auth/response events.
- **SQL outfile:** `mist` returned `review` but cited mostly generic HTTP/auth
  and the client config override, not the `web_sql_statement` or
  `web_file_write` events. `qwen-modified` returned `routine`.
- **No false `review` calls** occurred on routine controls.

### Evidence and claim review

All valid responses were schema/citation-valid, and no model packet had
unavailable evidence. The `claim-review.csv` worksheet contains 59 claim rows,
but the `supported_by_evidence` column has not yet been manually reviewed.
Verdict accuracy alone does not establish that the cited claims support the
verdict semantically.

## 8. Performance and Resource Observations

| Metric | `mist` | `qwen-modified` |
|---|---:|---:|
| Median latency | 6.39 s | 7.61 s |
| P95 latency | 18.01 s | 17.49 s |
| Median tokens/second | 37.96 | 39.03 |
| Peak sampled host RAM | 11.32 GB | 8.19 GB |
| Peak sampled GPU memory | 4,916 MiB | 4,916 MiB |

Host memory is machine-wide and includes other processes.

## 9. Limitations

- **Small corpus:** 11 cases, one capture pair, one run per model; no confidence
  intervals or repeated-run variance.
- **Diagnostic, not held-out:** the v4 prompt was revised after benchmark 02, so
  benchmark 03 is a dev/diagnostic result.
- **Privacy-safe telemetry:** captures omit browser-side `Object.prototype`
  state, raw SQL text, file contents, flag values, credentials, tokens and raw
  request/response bodies. Prototype pollution and SQL outfile therefore remain
  `review` cases rather than confirmed-exploit labels.
- **Manual claim support:** semantic claim grounding remains a human review
  step.
- **Output cap:** both models hit the 512-token cap on the largest packet; this
  confounds the probing-burst result.

## 10. Recommendations

1. **Fix the validation failure path:** increase the output cap or tighten the
   output format for complex packets, and record the validation failure reason
   in debug output without exposing raw sensitive data.
2. **Investigate review calibration on a dev set:** test why models cite
   prototype-key and purchase evidence but still return `routine`. Do not tune
   directly against ENPCS labels.
3. **Run Market-lab next:** use the same v4 prompt on the 45-case
   `lab-replay` corpus to check whether the policy generalizes.
4. **Review claims manually:** fill `claim-review.csv` and consider reporting
   whether key review-signal events were cited.
5. **Keep ENPCS separate:** use benchmark 03 as diagnostic evidence and obtain a
   fresh benign/attacked capture for the final held-out ENPCS evaluation.

## 11. Artifacts

- `data/local/slm-web-enpcs-replay/benchmark-03/summary.json`
- `data/local/slm-web-enpcs-replay/benchmark-03/results.jsonl`
- `data/local/slm-web-enpcs-replay/benchmark-03/claim-review.csv`
- `data/local/slm-web-enpcs-replay/manifest.json`
- `data/local/slm-web-enpcs-replay/labels.json`
