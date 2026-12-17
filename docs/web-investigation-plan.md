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

## Detection baseline

Run `python3 pipeline.py detect-web --run RUN_ID` against a normalized run.
Detection reads the event batch and its evidence index. It writes the review
alerts, CSV sheet and input/rule manifest under the run's `detection/` directory.

The first rule flags an authenticated user-agent fingerprint change within
five minutes of a successful browser sign-in on the same host, account and
session. It cites the two application events and any unambiguous proxy matches
by request ID. The window is configurable with `--window-seconds`. The alert
describes a behavior to review without assigning an attack label or a
probability of compromise. These artifacts can serve as a repeatable baseline
when comparing later detection or investigation approaches.

A request ID joins observations of a request. It does not identify a user,
and some application events have no request ID. Preserve the original captures
referenced by any dataset or investigation.
