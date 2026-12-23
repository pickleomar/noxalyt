# Web vulnerability triage corpus

The corpus contains 45 evidence windows from three archived Market lab
captures. All three captures exercise the same application and orchestrator.
Treat them as lab replay, and keep them out of a future independent test set
if they are used for model or prompt development.

| Case type | Count |
|---|---:|
| Windows for lab scenarios | 27 |
| Routine controls | 9 |
| Partial windows from lab scenarios | 9 |

The nine scenario families are session fixation, broken object authorization
(IDOR), timing-based SQL injection, token validation, password-reset abuse,
SSRF, path traversal, CSRF, and stored XSS. Controls cover a sign-in, fast
searches, and an authorization denial. Partial windows isolate a reset
request, server fetch, or content submission and moderation.

## Build from the archived evidence

From the repository root:

```sh
PYTHONPATH=src python3 experiments/cases/slm-web-corpus/build.py
```

The build requires the normalized evidence indexes and original logs in
`data/local/web/runs/` for the three runs listed in `annotations.json`.
It checks the reviewed event types and verifies every selected record
against its indexed raw-line digest. Application events are joined to
proxy records using recorded request IDs inside the same capture.
Output goes to `data/local/slm-web-corpus/`.

The manifest supplies observation IDs and the labels file holds the
expected verdict, the scenario family, and, where present, the lab
adjudication. Eighteen scenario windows have a new lab award. Nine have
an already-solved receipt, which records prior challenge state. Each
window is still grounded in the audit events from its own capture.
The model sees only the typed observations and case-local aliases.
Challenge outcomes, payloads, request bodies, file paths, URLs, secrets,
and free-text audit fields are excluded from prompts.

Triage and exploit confirmation answer different questions. The expected
triage distribution is 21 review, 15 insufficient evidence, and 9 routine.
The path-traversal windows record a file read, but the available path
metadata cannot establish traversal or local file inclusion. The CSRF
windows show a permission grant and lack the origin evidence needed to
identify CSRF. Both get insufficient evidence even when the lab records an
award. A search timing pattern warrants review, and the delay alone cannot
identify SQL injection. There is no separate verified LFI case in these
captures.

## Compare the models

```sh
PYTHONPATH=src python3 -m noxalyt.slm.benchmark \
  --manifest data/local/slm-web-corpus/manifest.json \
  --labels data/local/slm-web-corpus/labels.json \
  --split lab-replay --models mist qwen-modified \
  --output-dir data/local/slm-web-corpus/benchmark-01
```

The report records verdict agreement overall and by scenario family. It
evaluates triage given a prepared evidence window. Family attribution and
end-to-end detection on an unlabeled event stream require separate
evaluation. The earlier pilot's rules cover SSH and web session changes,
so the benchmark rejects that baseline for this projection. Inspect the
claim worksheet to verify whether the cited records support each claim.
