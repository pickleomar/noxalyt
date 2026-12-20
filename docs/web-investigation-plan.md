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

Run `python3 pipeline.py detect-web --run RUN_ID` against a normalized run.
Detection writes alerts, lower-confidence observations, a combined CSV review
sheet, and a report with the policy, input hashes, and observed telemetry.

Market is one adapter. Other sources can map their records into the canonical
contract and use `--adapter canonical --input-dir DIRECTORY`. Each record has
an opaque `event_id`, a UTC `timestamp`, a `raw_sha256` linked to the evidence
index, and a `kind`. Supply an explicit `scope` that isolates each tenant and
deployment and a `host` that identifies the service. Supported kinds are:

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
v1 cases remain reviewable. Raw verification of new web alerts presently
supports the Market adapter.
