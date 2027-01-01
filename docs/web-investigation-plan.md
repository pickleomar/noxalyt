# Web lab investigation plan

Noxalyt Market is the monitored web application. Nginx records request
metadata and assigns request IDs. Flask records application observations, such
as sessions, authentication outcomes and access decisions. The analyst console
will consume their evidence through the same stages as SSH. PostgreSQL stores
market application state.

| Phase | Deliverable | Acceptance |
|---|---|---|
| 1. Capture and normalize | Generate ordinary localhost traffic or replay a saved run. Normalize proxy and app logs into opaque event IDs and a raw evidence index. | The storefront request appears in both streams under one request ID. Every event resolves to its original line and hash. Replay keeps the same IDs and leaves raw logs unchanged. |
| 2. Detect | Define an alert interface with stable IDs and evidence references. Evaluate candidate detection approaches against reviewed offline cases and benign comparisons. | Report which reviewed cases and benign controls each approach flags. Preserve the evidence and configuration associated with each alert. |
| 3. Investigate | Build a deterministic finding and timeline for a web alert. Join proxy and application observations by request ID and verify cited raw records. Report missing and unverified evidence. | The finding states verified observations and limits. Removing or altering a cited record changes the verified counts and reports a gap. An HTTP status alone cannot establish authorization or compromise. |
| 4. Review in the console | Feed web alerts and findings into the analyst application alongside SSH using the existing alerts, cases and evidence workflow. | An analyst can find a web alert, save and reopen a case, and inspect verified proxy and application citations. SSH case flows still pass. |

## Portable detection baseline

Run `python3 pipeline.py detect-web --run RUN_ID --adapter market` against a
normalized run. Detection writes alerts, lower-confidence observations, a
combined CSV review sheet, and a report with the policy, input hashes, and
observed telemetry. ENPCS replays use `--adapter enpcs`, which preserves proxy
request IDs and intentionally does not translate ENPCS events into Market
session-risk signals; its session coverage is reported as insufficient
observed telemetry rather than fabricated. Other sources can map their records
into the canonical contract and use `--adapter canonical --input-dir
DIRECTORY`. Each record has an opaque `event_id`, a UTC `timestamp`, a
`raw_sha256` linked to the evidence index, and a `kind`. Supply an explicit
`scope` that isolates each tenant and deployment and a `host` that identifies
the service. Supported kinds are:

| Kind | Required correlation fields |
|---|---|
| `session_sign_in` | Authenticated `actor`, logical `session`, optional `request_id`. Emit only for successful browser sign-ins. |
| `session_client_change` | Authenticated `actor`, logical `session`, `previous_client`, `current_client`, and `request_id` when available. Use comparable fingerprints from the same source. |
| `http_request` | `request_id` and observed `source_ip`. Use a request ID unique within the source scope. |

The local Market adapter assumes one deployment per batch. A canonical adapter
must preserve session continuity across rotation when its source establishes
that link. If logs cannot provide a logical session, report missing telemetry
instead of inferring one from an IP address.

A fingerprint change after sign-in contributes one point. An observed source
network change contributes one point, using local IPv4 /24 or IPv6 /64 comparison
as an explicit policy choice. A prior linked client change on a distinct
request contributes two. The default threshold of four requires all three
signals. `--window-seconds` and `--alert-threshold` are explicit policy settings.
The score is a reproducible evidence tally. It has no calibrated probability
interpretation. The coverage report distinguishes unobserved session events
from a candidate with no usable network comparison.

Use reviewed cases and ordinary traffic from each supported source to tune
the policy and report precision and recall before deploying it. The existing
SSH replay remains a documented deterministic lab baseline. Historical web
v1 cases remain reviewable. Burst alert raw verification supports the
`market`, `enpcs`, and `canonical` adapters; session-risk rule verification
supports Market v2 and legacy v1, while ENPCS session-rule investigation is
refused rather than supplied with synthetic session events.

Semantic rules run after the session and rate rules for version 2 detection.
Market and ENPCS adapters map explicit safe telemetry fields into canonical
observations; shared rules then evaluate session fixation, cross-owner object
access, token algorithm mismatch, internal target fetch, path escape, unsafe
state-changing GET grants, stored-script review/report/exfiltration chains,
slow-search bursts, password-reset client change, prototype-key overrides,
overlapping purchase balances, SQL statement bursts, and SQL-correlated file
writes. Explicit accepted or corroborated signals become alerts; single
ambiguous signals such as a rejected prototype override, failed internal
fetch, escaped-but-missing path, or script review without a leak chain are
observations with lower scores. The policy, thresholds, windows, and rule
version are recorded in every alert and in `web-detection-report.json`;
`SemanticPolicy` exposes them for tuning. Investigation re-derives the
semantic rule from hash-verified cited raw records rather than trusting alert
text. Semantic verification supports Market and ENPCS adapters and refuses
unsupported adapters. Legacy `--session-version 1` replay intentionally skips
semantic rules so archived classification stays unchanged.

Semantic rules intentionally keep scope distinct: ENPCS events are never
synthesized into Market session lifecycle signals, and scores from Market,
ENPCS, and SSH are never compared directly. New rule evidence depends on fresh
captures for newly instrumented fields (`owner_matches_actor`,
`target_scope`, `path_scope`, `state_change`, `csrf_token_supplied`,
`html_markup`, `script_markup`, and reset client hashes); archived raw logs and
`web-audit-v1` baselines remain immutable.

## Version 2 evidence projection and safe instrumentation

`web-audit-v1` remains the immutable default for existing benchmark baselines
and archived captures. The additive `web-audit-v2` projection keeps the
32-record and 6,000-byte limits, prioritizes explicit alert anchors/triggers
and high-signal events, and reports verified-but-omitted records separately
from unavailable citations. Its allow-list adds request `method`, Flask route
template `route`, validated token metadata (`token_role`, `token_alg`,
`expected_alg`, `alg_mismatch`), `section`/`adoption_source`, allow-listed JWT
rejection outcomes, the explicit `error` search outcome, and bounded
semantic booleans/categories
(`owner_matches_actor`, `html_markup`, `script_markup`, `state_change`,
`csrf_token_supplied`, `target_scope`, `path_scope`); raw paths, queries,
tokens, bodies, SQL, file contents, and flags remain excluded. Live web reviews
and live shadow batches use the versioned projection, while archived raw logs
are never edited. Fresh captures are required to evaluate newly instrumented
fields: the Market overlay records `method`/`route` and semantic metadata, and
both overlays emit session adoption/JWT metadata events as appropriate. Shadow
discovery auto-detects the ENPCS adapter from provenance, exposes read-only
sources, and refuses case opening, investigation start, and workflow
start/resume for shadow cases.

## Fresh black-box benchmark replay

[Web black-box benchmark](web-blackbox-benchmark.md) records separate
Market and ENPCS detection and SLM replay results on fresh captures with
reviewed labels, including the Market benign control, per-lab evaluator
commands, serving choice, observed failures, and held-out limitations.
Market, ENPCS, and SSH results remain separate and are not compared directly.
