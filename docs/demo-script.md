# 5-minute Noxalyt demo script

**Goal:** show the complete controlled path

```text
alert -> case -> investigation -> RAG/KG context -> explanation/risk
  -> proposed action -> human approval -> sandbox execution -> audit
```

Use only the approved `sandbox_noop` action on `stub-sandbox`. Do not display
raw payloads, credentials, tokens, secrets, or file contents during the demo.
Use the normal root `.env` configuration and local SQLite case database; no
inline environment exports, temporary database, or `python -c` wrapper is
needed.

## 0. Pre-demo setup

Run from `noxalyt/`:

```sh
# once per checkout; .env is ignored and is the single configuration source
cp .env.example .env
npm --prefix apps/web run build
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

Open <http://127.0.0.1:8001> in one browser tab.

- `.env` defaults to auth disabled for localhost development and the
  `mist-ollama-4096` serving profile. For the role-gated demo, put an opaque
  token map under `NOXALYT_AUTH_TOKENS` in `.env`, set
  `NOXALYT_AUTH_MODE=required`, and restart the launcher. For example, map
  `demo-viewer-token`, `demo-analyst-token`, and `demo-admin-token` to
  `viewer-demo`/`viewer`, `analyst-demo`/`analyst`, and `admin-demo`/`admin`.
  Those are local demo credentials, not real secrets.
- Noxalyt does not start model servers. For a live model demo, ensure Ollama
  and the pinned MiST model are running. For an offline deterministic workflow
  demo, open **Inference** as admin (paste the admin token first if auth is
  enabled), switch to the allow-listed `fake` profile, then continue with the
  viewer/analyst walkthrough and reset to the `.env` default afterward. The
  fake profile runs the real six-node workflow deterministically without a live
  model server and reports an honest `insufficient_evidence` advisory.
- Knowledge Graph and Graph Intelligence require Neo4j at the configured
  endpoint. If the local graph volume is fresh, project the sample SSH graph
  once (CLI-only):

  ```sh
  PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.projection \
    --case-id capture:ssh-samples --json \
    data/samples/ssh/normalized/ssh-events.jsonl
  ```

  If Neo4j is unavailable, the graph workspaces show a `503` notice; skip the
  graph segment and stay within the case/LLMOps path.
- To demo local no-auth mode instead, set `NOXALYT_AUTH_MODE=disabled` in
  `.env` and enter the console directly as `local-admin`; the role-gating
  segment is then skipped.

## 1. 0:00–0:30 — Orientation and session

1. Open `/` (auth gate). Explain: the console requires an authenticated local
   session when tokens are configured; the bearer token is stored only in this
   browser tab and sent as an `Authorization` header.
2. Paste `demo-viewer-token` and select **Sign in**.
3. Point out:
   - top navigation: **Cases**, **Knowledge Graph**, **Graph Intelligence**,
     **LLMOps & Audit**, **Inference**;
   - session badge: `viewer-demo` / `viewer` / `auth on`;
   - viewer has read-only controls (no open-case, workflow, approve, or
     execute buttons).

Narration: “Noxalyt keeps the model advisory, evidence grounded, and response
actions human-controlled. I'll start read-only, then show the analyst and admin
steps.”

## 2. 0:30–1:15 — Alert, case, and verified evidence

1. On the Cases queue, point out the **Lab / source** selector and source
   metadata. Select the SSH sample source and an SSH alert; show the alert
   detail: rule, username, host, source IP, triggered time, and evidence IDs.
   If time allows, select a reviewed ENPCS source to show its
   `insufficient observed telemetry` coverage warning and explain that a
   zero-alert count from incomplete telemetry is not evidence of benign traffic.
2. Switch to **analyst** access: open the session badge, paste
   `demo-analyst-token`, select **Use token**.
3. Click **Open case**. The case view opens.
4. In the evidence timeline, click one event and show the verified raw-log
   drawer. Point out that this is the only place raw evidence is shown, tied to
   its verified evidence ID/hash; the model and audit records never receive the
   raw line.

Narration: “Every finding stays tied to real evidence IDs. The analyst can
verify the source record, while the AI path sees only an allow-listed,
pseudonymized packet with `unavailable_evidence_count` tracked.”

## 3. 1:15–2:05 — Investigation, explanation, risk, and proposal

1. Click **Run AI investigation** only if a local model is available (optional
   for the offline demo); keep the existing deterministic finding visible.
2. Click **Run workflow** with the default configuration. Open the completed
   run:
   - show the six-node/checkpoint progression and tool/retrieval traces;
   - show separation between observed facts, reference findings, and model
     recommendation/risk (the fake profile honestly reports
     `insufficient_evidence`/`unknown`);
   - show the deterministic proposal card: action `sandbox_noop`, target
     `stub-sandbox`, `proposed` status, canonical proposal hash, evidence IDs,
     and rationale.
3. State clearly: “The model cannot call tools, cannot choose an action, and
   approval does not execute anything. This is the only allow-listed action; it
   changes no lab state.”

## 4. 2:05–2:55 — Knowledge Graph and Graph Intelligence

1. Open **Knowledge Graph**. In the global search/filter panel choose scope
   `observed` and search for the sample account (for the bundled SSH projection,
   try `reg-user` or select a connected entity).
2. Show:
   - the Cytoscape.js canvas selection and/or **Table** / **Adjacency**
     fallback;
   - an entity or relationship inspector with stable IDs
     (`observed:...` / `rel_...`), evidence IDs, source refs, timestamps, and
     incident relationships;
   - expand one hop with direction/type filters or use **Connected entities**.
3. Open **Graph Intelligence**. Show default scope `observed`, the versioned
   rule catalog, and a rule result:
   - status `matched` with reasoning/counts/relationships for a structural
     finding, or `no_match`/`insufficient_data` with explicit data gaps for a
     security rule;
   - open a finding and click a relationship deep link back into
     `/knowledge?scope=...&relationship=...`.

Narration: “The graph explorer is read-only and cannot run arbitrary Cypher.
Graph Intelligence is deterministic, evidence-backed, and never generates
detections with an LLM or takes actions. Missing telemetry is reported as a
data gap, not guessed.”

## 5. 2:55–3:50 — Approval, separate execution, receipt, audit

1. Return to the case’s proposal card (use the browser Back button or
   **Cases → Saved cases** and reopen the case). As **analyst-demo**, click
   **Record approved**. Point out that the proposal becomes `approved`; no
   execution receipt exists yet.
2. Try to execute as analyst: the **Admin role required to execute** pill is
   shown instead of an execute button (the API also enforces `403`). Switch to
   **admin-demo** via the session panel and paste `demo-admin-token`.
3. Click **Execute allow-listed sandbox no-op** (admin). Show:
   - status `executed` and the idempotent receipt with verification reference
     `sandbox:noop` and matching proposal hash;
   - case audit events for proposal creation, approval decision, and execution
     (and failed path if demonstrated);
   - refreshing the page preserves the receipt and audit history.
4. Mention rejected proposals never execute, content changes invalidate prior
   approvals, and duplicate execution replays the same receipt.

## 6. 3:50–4:35 — LLMOps, Audit, and Inference

1. Open **LLMOps & Audit**.
2. On the **Runs & investigation traces** tab, open the workflow run just
   created:
   - show structured sections: findings with evidence/citations, retrieval
     context/provenance (or the honest notice that none was recorded), tool
     traces, checkpoints, limitations, linked proposal/approval/receipt, and
     redacted run metadata JSON;
   - show that run metadata is linked to a canonical configuration version.
3. Open **Configuration versions** and inspect a version; open **Global audit
   events** and filter by case/run/event type, including
   `serving-profile` switches.
4. Note that benchmark summaries are ingested only by an operator CLI and only
   aggregate metrics/config hashes are stored; no raw prompts or per-case
   decisions are in the registry.
5. Open **Inference** and show:
   - the active profile, `.env` default, serving config ID, profile fingerprint,
     and metadata-only health status;
   - the allow-listed profiles and that only JSON files in the configured
     directory are selectable;
   - for an admin, switching/resetting profiles and the resulting audit event.
     State that Noxalyt never starts or stops Ollama/vLLM, new runs snapshot
     the active profile, and paused checkpoints resume only with their original
     profile fingerprint.

Narration: “This is the audit and experiment record: what ran, with which
versioned configuration, what it produced, and who decided or executed what.”

## 7. 4:35–5:00 — Boundaries and close

Summarize the honest boundaries:

- The prototype is verified on dev/replay data; ENPCS and Market-lab aggregate
  scores are not comparable and no held-out generalization claim is made.
- Security tests prove containment/fail-closed controls with hostile fixtures;
  live-model jailbreak attack-success rate was not measured.
- Only `sandbox_noop` is enabled; there is no real lab mutation or post-action
  lab telemetry verification yet.
- Graph security rules requiring role/privilege-change, DNS, process, or
  multi-host telemetry honestly report `insufficient_data` on the bundled
  sample.
- The source catalog lists raw/normalized-only runs as unprocessed, marks
  detection-only outputs, and shows coverage gaps instead of claiming a
  zero-alert source is benign.
- The security matrix and final report record all unrun/deferred comparisons
  and residual risks.

Close on the case audit/LLMOps view: “Alert to evidence, grounded analysis,
proposed action, human approval, controlled no-op execution, and a reviewable
audit trail — with the model kept inside a bounded advisory role.”

## Fallbacks and delivery notes

- **No Neo4j:** skip section 4; point to the `503` notice and explain the
  read-only lazy dependency, then continue with LLMOps & Audit.
- **No live model:** switch to the allow-listed `fake` profile in **Inference**
  as admin (or select it before the dry run) and reset to the `.env` default
  afterward; do not claim a live-model quality result during the demo.
- **Restore local state:** if you switched profiles, use **Reset to .env
  default**; stop the normal launcher with Ctrl-C. Restore `.env` auth values
  to your preferred local setting afterward if you changed them for the demo.
- **UI fallback:** use the Knowledge Graph Table/Adjacency tabs if the canvas
  is unavailable.
- Rehearse once end-to-end with the exact browser and network profile used for
  delivery; keep total time near five minutes.
