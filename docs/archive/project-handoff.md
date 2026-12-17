# Noxalyt | Project blueprint and agent handoff

> Archived snapshot. Use the [repository layout](../../README.md#repository-layout) and [architecture guide](../architecture.md) for current paths.

**Status snapshot: 17 December 2026. Academic deadline recorded in the previous handoff: 1 January 2027.** This root-level handoff reflects inspected repository files and local Git history at `887fd83`. Local `main`, `origin/main` and `origin/HEAD` point to that commit. The latest recorded pull was a fast-forward from `4c2b1c5` on 16 December at 23:58:29 UTC. Remote refs were not refreshed for this review; they do not prove current GitHub status.

The academic requirements, roster, deadline and hardware assumptions below are retained from the supplied handoff, not independently verified against the original brief. Implemented code, a passing runtime check and a proposed design are separate states. This update did not start containers or run the web scenarios.

## Working-tree update: SSH pipeline and identifiers

After this snapshot, PR #4 merged SSH detection into `main` at `40d48a1`,
including timestamp/window fixes in `2f9350f`; its 21 tests passed. Detection
is therefore merged, superseding the earlier branch status below.

The current uncommitted update adds `python3 pipeline.py ssh`: saved captures
→ normalized events → detector alerts plus an evidence mapping, all under
`data/samples/`. SSH events use stable `evt_<UUID>` IDs and alerts use
`alt_<UUID>` IDs. Paths and line numbers remain provenance in `raw_ref` and
`ssh-evidence.json`, not identity. The old SSH `path#Lline` examples below are
historical; downstream consumers must use the regenerated fixtures and mapping.
Web identifiers are unchanged. This batch pipeline does not implement live
collection, the investigation function or the analyst case view. See
`labs/ssh/README.md` for identity assumptions and migration details.

## 1. What we are delivering

Noxalyt is an evidence-based SOC assistant. An analyst receives an alert, opens a case, investigates with a small language model (SLM) and scoped tools, checks the evidence behind each finding, assesses risk, and decides whether to approve an exact response in a sandbox. Researchers can replay the same incident under different configurations and measure whether an architectural choice improved the outcome.

The project has **two deliverables that depend on each other**: a working incident-to-response prototype and a reproducible experimental study. A functioning CTF website demonstrates a monitored workload. A functioning chatbot demonstrates inference. The final demonstration needs an analyst to follow an incident through the system, verify a claim from its source, and see the result of a controlled decision.

| Source of a decision | What it establishes |
|---|---|
| Academic brief, *Intelligent Cybersecurity SOC Assistant Using SLMs, Hybrid RAG, Agentic AI and LLMOps*, pp. 1-3 | Compact-model benchmarks, four retrieval modes, KG, agentic workflows, inference optimization, fine-tuning comparison, LLM security, controlled response, LLMOps, GitHub repository, full Markdown report/README and demo of at most five minutes. |
| Brief's proposed technologies | Qwen/Phi, Neo4j, LangGraph, React/TypeScript and FastAPI are named in the proposal. vLLM is an example of optimized serving. Use this as the reference when planning. Document substitutions and confirm academic expectations before claiming equivalent coverage. |
| Team design | Controlled Docker lab, manual exercises plus repeatable runs, traceable evidence, deterministic baseline, separation of investigation and execution, human approval, six logical regions in the HLD. |
| Scheduling in this document | Phase 1 follows the team's existing assignments. Later phase numbers are a proposed implementation order for the agreed capabilities. They are not instructor-assigned milestones. |

The brief specifies five students per team. The working roster provided for this project is four. Keep that discrepancy visible to the project lead. The current lab web stack (Flask, Jinja, Gunicorn, Nginx, PostgreSQL) is a choice for the **monitored target**. It does not settle the stack for the Noxalyt analyst dashboard.

## 2. Current state and who owns what

| Work | Owner / branch from prior handoff | Repository evidence and remaining gate |
|---|---|---|
| SSH lab and telemetry | Mohamed Omar, `feat/telemetry` | Merged through PR #2 (`4c2b1c5`); normalization commit `b65e8ae`. Raw captures, seven normalized fixture events and a scenario record are present on `main`. Fresh capture execution was not repeated in this review. |
| SSH detection | Anas, `feat/ssh-detection` | Locally recorded `origin/feat/ssh-detection` contains unmerged commit `89f9fe4`: detector, tests and expected-alert fixture. Inspect and validate before integration; this review did not execute its tests. |
| Evidence investigation | Mounaim, `feat/evidence-investigation` | Assignment retained. No implementation on inspected `main`, and no matching local branch/ref found. Teammate progress remains unverified. |
| Analyst case view | Zaouite, `feat/analyst-case-view` | Assignment retained. `apps/api/` and `apps/web/` contain placeholders on `main`; no matching local branch/ref found. Teammate progress remains unverified. |
| Market web lab and telemetry | Mohamed Omar, `feat/web-lab` | Merged through PR #3 (`887fd83`). Market rebuild `9e6a385`; startup and naming update `3391cb8`. Application, database, proxy, evidence writer, normalizer and scenario tooling are present. Fresh runtime acceptance remains to be recorded. |
| SLM, RAG, AI workflow, response and evaluation | Later phases; owners to confirm | Architecture and intended gates exist. No integrated implementation or benchmark results are established on inspected `main`. |

**Next integration priority:** review and validate the existing detection branch against the committed SSH fixture, then integrate detection → read-only investigation → persisted case view. Agree on alert and finding contracts with Mounaim and Zaouite. Web telemetry is available as a second source, but the merged lab does not complete the SSH end-to-end milestone.

**Implementation boundary:** the monitored SSH/web workloads and normalization exist. The architecture below describes the target system; detection is available on an unmerged branch, while the analyst application, AI investigation, retrieval and approved response path remain planned on `main`.

## 3. Architecture and data boundaries

```mermaid
flowchart TD
    L["Monitored lab"] --> M["Collection and detection"]
    M --> E["Operational evidence"]
    M -->|Alert and evidence IDs| A["Analyst dashboard and API"]
    A -->|Start or resume| W["Investigation workflow and SLM"]
    W --> T["Read-only tool gateway"]
    T --> E
    T --> K["Vector and graph retrieval"]
    W --> C["Case state and findings"]
    A --> C
    W -->|Action proposal| G["Policy and approval gate"]
    A -->|Analyst decision| G
    G -->|Approved action| X["Sandbox executor"]
    X --> L
    X -->|Receipt and verified outcome| C
    W -.-> R["Audit and evaluation"]
    G -.-> R
    X -.-> R
    R -.->|Versioned replay| A
```

| HLD region | Responsibility and boundary |
|---|---|
| Monitored infrastructure | Hosts, services, accounts, assets, sensors and lab activity. Preserve raw evidence, normalize records and correlate them into alerts. An existing SIEM or rule engine can supply alerts; the first slice uses one reproducible rule. Wazuh integration is a possible adapter, not an established dependency. |
| Analyst application | Authenticated dashboard/API, role-based access, alerts, case state, graph exploration, findings, proposals and decisions. The CTF organizer and the SOC approver belong to different applications. |
| AI investigation | Stateful triage, evidence gathering, enrichment, assessment, explanation and recommendation. A model-serving interface runs versioned prompts and models. The gateway validates read-only calls, enforces case scope and limits time and call count. |
| Knowledge and retrieval | Validate sources, redact sensitive material, chunk and embed passages, link entities and retain provenance. Search approved passages and observed relationships. MITRE ATT&CK describes behavior; CVE/CWE and intelligence or runbooks supply context. A matching technique cannot establish what happened locally. |
| Controlled response | Validate action, target and parameters, record a human decision, revalidate immediately before execution, call an allow-listed adapter with least privilege, persist receipt and verify effect against lab evidence. |
| Research and LLMOps | Version datasets, models, prompts, retrieval indexes, rules and agent configurations. Replay inputs, collect redacted traces, evaluate outputs and publish reproducible results. |

**Five logical stores:** operational evidence holds observations; case state holds interpretations and checkpoints; the vector index holds approved passages; the graph holds entities, edges and provenance; the audit/experiment store holds decisions, traces, configurations and measurements. These responsibilities can share infrastructure. The web lab's tournament database is application state, not the SOC case database.

**Network placement:** keep inference and investigations asynchronous to traffic. If blocking is added, put the firewall/IPS or other enforcement point in the traffic path and let the approved executor update it. An inline gateway sees only the traffic that crosses it. Application decisions and identity context still require appropriate telemetry.

## 4. Repository map

Paths below were checked against `main` at `887fd83`. Placeholder directories are explicitly identified; they do not establish implemented capabilities.

| Location | Purpose |
|---|---|
| `labs/ssh/` | Standalone SSH server/client Compose deployment, `collect.sh`, raw samples, normalizer, runbook. |
| `labs/start.sh` | Shared launcher: `ssh`, `web` or `both`; no argument starts both. |
| `labs/web/` | Market CTF target and Compose override, Flask app, schema/templates, Nginx config, evidence writer, verification/scenario tooling, normalizer and README. Run captures are local and ignored by Git. |
| `data/samples/` | Shareable normalized inputs, including `ssh-events.jsonl`. |
| `data/knowledge/` | Placeholder for approved knowledge material and retrieval metadata. |
| `experiments/cases/` | Scenario records, reviewed expected outputs and evaluation fixtures. SSH case: `ssh-login-sequence/scenario.md`. |
| `src/noxalyt/` | Placeholder for shared SOC logic; `retrieval/` is also a placeholder. Detection code currently exists only on the recorded detection branch. |
| `apps/api/`, `apps/web/` | Placeholders for the analyst API and UI. The market UI under `labs/` is the monitored application. |
| `tests/` | Placeholder on `main`; the recorded detection branch adds detector tests. |
| `diagrams/noxalytHLD.png`, `docs/Understanding the architecture.md` | Team high-level diagram and architecture explanation. |
| `README.md` | Currently a short project description. Consolidated run instructions and the final report still need to be written or linked. |

## 5. Working lab and reproducible evidence

### SSH reference case

A test client authenticates to `ssh-server` as `reg-user`. The reference dataset has two distinct runs: one ordinary success and five failures followed by one success. Source for this fixture: `172.23.0.3`. Addresses and timestamps can change in fresh runs.

From the repo root, normalize the existing samples without replacing them:

```sh
python3 labs/ssh/normalize.py labs/ssh/samples/baseline.txt \
  labs/ssh/samples/login-sequence.txt -o data/samples/ssh-events.jsonl
```

`./labs/ssh/collect.sh` generates new captures and overwrites the SSH sample files. Preserve any referenced version before recollecting. For repeatable experiments use unique run paths or pin the capture revision alongside cases. Path and line references only work while the original bytes remain available.

The baseline success is line 1 in `baseline.txt`. The sequence's failures are physical lines 1, 3, 5, 7 and 9; the success is line 11. The first failure and success in the reference sequence are about 1.59 seconds apart. This concrete handoff record uses observed values:

```json
{
  "event_id": "labs/ssh/samples/login-sequence.txt#L11",
  "timestamp": "2026-12-04T17:02:51.438521742Z",
  "host": "ssh-server",
  "source_ip": "172.23.0.3",
  "username": "reg-user",
  "service": "ssh",
  "outcome": "success",
  "raw_ref": {"path": "labs/ssh/samples/login-sequence.txt", "line": 11}
}
```

### Market web lab and shared startup

The merged web lab is a market application with product browsing, accounts, orders, support/admin views, challenge scoring and intentionally vulnerable behavior. It replaces the earlier hint-publication design. The stack is Flask/Jinja/Gunicorn, PostgreSQL and Nginx, with a browser bot for one scenario. This is the monitored workload, not the analyst dashboard.

From the repository root:

```sh
sh labs/start.sh       # SSH and web
sh labs/start.sh ssh   # SSH only
sh labs/start.sh web   # Web only
```

Use `sudo` if Docker access on the host requires it. The shared Compose project is `noxalyt-lab`. Services are `ssh-server`, `ssh-client`, `web-app`, `web-nginx` and `web-db`; web container names therefore start with `noxalyt-lab-web-`. Web startup combines the SSH Compose file first with the web override so relative build and mount paths resolve correctly. SSH-only startup uses the SSH file alone and creates no web evidence directory. Selecting one group starts that group; it does not stop an already-running other group.

Nginx publishes `127.0.0.1:8080` by default (`WEB_PORT` can override it). The application and database have no published ports. Both labs use the internal `lab` network; Nginx also joins the entry network.

Each web startup creates `labs/web/runs/<UTC>-<random>/`, updates `labs/web/.last-run`, and recreates the web containers to use that capture directory. PostgreSQL state persists in `noxalyt-lab_web-data-v2`; resetting it removes lab accounts, sessions, scores and reset history, not the separate capture directories. See `labs/web/README.md` for reset instructions. Removing the old Docker deployment/database was not verified by this documentation review.

**Evidence flow:** Nginx appends `nginx.jsonl`; the application appends `application.jsonl`. No separate collector is required for these files. Nginx assigns request IDs and passes them to the application so records from the same request can be joined. Proxy records contain timestamp, request ID, source IP, method, status, byte count and service. Application records contain timestamp, request ID, service, event type, actor and event-specific fields. Events cover authentication, sessions, access decisions, objects, password resets and other lab activity. The logging design omits passwords, raw tokens, cookies, flags and request bodies; individual fields and coverage still need review before building detection claims.

Normalize an existing capture:

```sh
run="$(cat labs/web/.last-run)"
python3 labs/web/normalize.py "$run/nginx.jsonl" "$run/application.jsonl" -o "$run/events.jsonl"
```

The normalizer retains source-specific fields, adds `host` from `service`, derives `username` from the explicit username or actor, and adds a repository-relative `event_id` and `raw_ref` with a physical 1-based line number. It emits records in input-file order, not a merged chronological timeline. Consumers must order events for investigation. Web timestamp conversion uses Python datetime precision; SSH normalization preserves the original timestamp string, including nanoseconds. Do not claim identical precision across sources.

Verification and scenario tooling are present in the lab directory, but no fresh web checks were executed for this snapshot. Script presence does not establish successful runtime behavior or a completed SOC investigation. The next evidence deliverable is a reviewed, versioned web capture with a benign comparison, normalized records and expected findings kept separate from investigation inputs.

## 6. Interfaces that let the team work in parallel

These are the minimum handoffs. SSH event fields above are established. Downstream field names below are agreed concepts or proposed contracts until verified against merged code. Reuse an existing compatible representation. For an incompatible change, update producer, consumer, example and tests together.

| Handoff | Fields and meaning | Behavioral contract |
|---|---|---|
| Collector → detection | `event_id`, UTC `timestamp`, `host`, `service`, `raw_ref`; source-specific identity, address, outcome or request fields | Resolve physical path and 1-based line to the correct record. Record source precision and any conversion loss; SSH preserves its timestamp string, while web currently uses datetime conversion. Retrying normalization on the same input produces the same output. |
| Detection → investigation | `alert_id`, `rule_id`, `triggered_at`, `evidence_ids` | Stable identity for the same trigger and rule version. Identify the events that actually contributed. Consumers can fetch them independently. |
| Investigation → case view | `alert_id`, finding or findings, chronological `timeline`, cited evidence IDs per claim, `limitations`, `missing_evidence_ids` | Separate observed facts, hypotheses and gaps. Count only verified records. Preserve source references through the UI. |
| Analyst application → case store | Case ID, alert reference, saved findings, workflow/config version, status and checkpoints | Reopening a case restores the saved investigation. A later model run is identifiable as a new result. |
| Workflow → approval gate | Proposed action ID, case ID, action type, target, exact parameters, cited rationale | Show the concrete effect to the analyst; any change to the authorized scope requires a new decision. |
| Gate → executor → case/audit | Proposal version, approver, decision/time, execution identity, outcome, verification references | Rejection prevents execution. Revalidate permission and target state before execution. Deduplicate retries. Distinguish attempted, failed and verified outcomes. |

**Lookup rule:** use identical request IDs to correlate records from the same web request. Use identity, asset, service and time context for cross-service correlations. An IP alone can be reused. A raw reference originating from a client or a model must be resolved through a scoped evidence lookup; it must never grant arbitrary filesystem access.

**Worked SSH rule:** for a successful login, find at least five preceding failures within five minutes with the same service, host, source IP and account. Use the success timestamp as the trigger. In the shared fixture the success at line 11 links to exactly six events including itself. The earlier baseline success is unrelated. Test just below threshold, outside the time window, mismatched account, host or source, and duplicate replay. Make the time-boundary convention explicit. If input can arrive out of order, order by event time for replay and document live late-event behavior when live ingestion is introduced.

**Worked investigation:** “Five failed logins for reg-user from 172.23.0.3 preceded a successful login to ssh-server by approximately 1.59 seconds from the first failure.” Link each count and the success to source records. “The logs do not identify the person entering the password” is a valid limitation. Remove one referenced failure in a test and the result should report four verified failures plus the missing ID. The stored alert can still say that the detector originally matched five.

## 7. Implementation phases and exit gates

### Phase 0 | Agree on the investigation and its interfaces

Define the question, environment, benign control, expected evidence and allowed response scope. Identify the producer and consumer of each artifact. Reserve ground truth for evaluation. Version one sample event, alert and finding so teams can develop concurrently. **Exit:** all four teammates can describe what the analyst will see and independently trace one example claim.

### Phase 1 | Complete one deterministic investigation end to end

Integrate the four workstreams in section 2. Capture actual SSH activity, normalize, apply the rule, generate a read-only finding, save a case and open the raw record from the case view. Handle missing evidence and replay. **Exit:** a teammate runs a fresh positive and an ordinary login; a second teammate, blind to the scenario record, sees one traceable case for the positive, zero alerts for the ordinary login, and reopens the case. Retain the deterministic path as a baseline for later experiments.

### Phase 2 | Extend telemetry and establish an incident corpus

Bring the merged market web records into the same investigation path. Collection and normalization code are present; a reviewed web incident corpus and integrated detector are not established on `main`. Replace the obsolete organizer/scheduled hint-release case with a question supported by current events, such as “Which account accessed an order, and does the available ownership evidence support that access?” Correlate proxy and application records by request ID, establish the relevant identity and authorization context, and compare ordinary permitted access, denied access and suspicious access. A successful HTTP status alone does not establish unauthorized access. Define timestamp precision, missing-evidence handling and required supporting records before writing the detector. Preserve reviewed captures, benign lookalikes and incomplete-evidence cases.

For a harder future case, examine legitimate credentials followed by unusual remote administration, sensitive file access and outbound activity. Use scoped identity, endpoint and network records. State which links are observed, what normal activity could explain them, and whether content transfer is evidenced. A hunt that periodically queries weak signals is a possible entry point when no alert exists. Make baseline computations reproducible outside the model. **Exit:** two sources contribute to a justified finding, a benign lookalike is correctly explained, and a reviewer can replay the case without access to the expected answer.

### Phase 3 | Establish SLM inference and a no-retrieval baseline

Put a small model behind a simple versioned inference interface. Provide case-scoped incident evidence, require structured findings, validate citations, and allow an insufficient-evidence outcome. Keep prompts, generation settings and model revisions inspectable. Compare compact Qwen and Phi candidates on the same cases; record the exact model and runtime. A 6 GB laptop GPU and around 16 GB host RAM were discussed. Measure usable memory on the actual machine, and record CPU offload, unsupported settings or OOM honestly. **Exit:** a recorded alert can run through deterministic and SLM paths; results can be scored against the same reviewed findings, and another teammate can reproduce the configuration.

### Phase 4 | Add knowledge ingestion, graph and hybrid retrieval

Start with approved runbooks and a small versioned ATT&CK/CVE/CWE/intelligence subset relevant to the corpus. Record document ID, version, passage location, ingestion time and source. Validate/quarantine untrusted updates and redact secrets. Build a vector index and a graph with users, hosts, IPs, alerts, vulnerabilities, malware and techniques where supported. Link observed edges to evidence; mark analyst hypotheses separately. Example: an account authenticated to a host, observed in a specific event. A technique suggested for investigation should not become an observed edge automatically.

Expose vector search, graph traversal and hybrid retrieval through one interface returning source references. For hybrid results, document ranking, merging and deduplication. Keep incident evidence and tool budgets comparable across all four modes. **Exit:** run No-RAG, Vector-RAG, Graph-RAG and Hybrid-RAG on the same cases and report what each retrieved, which references were useful, and where extra context harmed the answer.

### Phase 5 | Orchestrate stateful investigation and analyst review

Implement a single-agent baseline and the proposed LangGraph multi-agent workflow. Give triage, investigation, retrieval, knowledge-graph, threat-intelligence and response-recommendation roles explicit inputs and outputs. Persist state between steps, bound tool calls and time, and record tool results and failures. Support review, resume, graph exploration, explanation and risk assessment in the analyst application. A severity assessment should identify affected scope, evidence strength and uncertainty. **Exit:** interruption and resume preserve evidence and case identity; a failed tool call or empty retrieval weakens the conclusion appropriately; both agent modes produce comparable outputs and traces.

### Phase 6 | Close the controlled response loop

Implement one reversible sandbox action appropriate to the lab, for example revoking a disposable test session if supported. Define exact scope, parameters, preconditions, permission and verification method. Separate read-only investigation credentials from executor credentials. Record the analyst's identity and approval for the specific proposal, recheck just before execution, and store the receipt and observed outcome. **Exit:** demonstrate approval, rejection, stale or altered proposal, duplicate retry and failed verification. For a successful run the reviewer can trace from the original alert to the post-action evidence. An HTTP success from the executor alone is insufficient to mark the effect verified.

### Phase 7 | Benchmark, optimize, harden and evaluate

Instrument earlier phases as they land. Freeze a corpus split and baselines before tuning. Compare base vs fine-tuned, model family, retrieval mode, numerical precision, caching and single vs multi-agent on defined workloads. Test the LLM security properties in section 8 and document tradeoffs, regressions and unsupported combinations. **Exit:** a versioned run manifest, measurements and representative errors support each reported comparison. Unrun evaluations are explicitly identified; final claims are limited to measured results.

### Phase 8 | Deliver the repository, report and five-minute demonstration

Prepare a clean-clone runbook, configuration examples, lab startup, a traceable demo case, the architecture diagram, evaluation commands, dataset provenance, security controls, limitations and results. The Markdown README/report should explain the design decisions and link the raw measurement artifacts. **Exit:** a teammate can reproduce the demo and identify where every major claim comes from.

Suggested demo timing: 0:00-0:40 architecture and activity; 0:40-1:25 detection and original evidence; 1:25-2:40 investigation with retrieval/graph and cited findings; 2:40-3:40 human decision, sandbox execution and verification; 3:40-4:40 model/retrieval/performance comparison and security result; 4:40-5:00 limitations and reproducibility. Use one coherent case and clearly identify recorded replay.

## 8. Evaluation, learning and LLM security

Keep four things separately versioned: **case evidence**, **reference knowledge**, **expected findings/actions**, and **system configuration**. Operational investigation may receive the first two. The evaluator alone sees the answer key for held-out cases. Because SSH fixture paths contain labels such as `baseline` and `login-sequence`, use opaque run IDs in evaluation inputs or expose neutral evidence handles through the gateway. Relying on filenames can make a weak detector or model look accurate.

Split by complete scenario run or family according to the generalization claim. Keep near-duplicate runs and paraphrased answers out of different splits. Use training for model updates, validation for rule/prompt/index tuning, and held-out testing for final reporting. Freeze expected outcomes and record benign as well as positive counts. Manual exercises supply data; improving rules, updating knowledge, changing prompts and fine-tuning weights are distinct interventions. Record which one changed.

| Experiment | Hold constant or record | Report |
|---|---|---|
| Detection and incident classification | Rule/model revision, labelled case, threshold and timing convention | Confusion counts, accuracy, precision, recall, F1, false positives and alert delay. Define the unit and positive class. |
| Findings and response proposals | Same observable evidence, expected claims, reviewer rubric | Supported vs unsupported claims, citation validity, faithfulness/hallucination rate with denominator, missing-evidence handling, explanation quality and action correctness. |
| Retrieval and graph | Same questions, corpus snapshot, relevant source set and context budget | Retrieval quality such as recall at k, relevant citations and downstream effect for all four modes. |
| Base vs fine-tuned; Qwen vs Phi | Model revision, tuning data split, prompts, generation settings and deployment hardware | Quality change, failure examples, cost in latency and memory. Keep the held-out answers out of training. |
| Inference optimization | Evaluate FP16/INT8/INT4, KV cache off/on, and supported batching, prefix caching, Flash Attention and serving options. Record cold/warm conditions and concurrency. | Time to first token, tokens/sec, throughput, latency distribution and peak memory. Record model-only and end-to-end times separately. |
| Single vs multi-agent | Same cases, models, retrieval access and comparable tool/token budgets | Quality, latency, tool count, failures, retries, cost in resources and response-policy compliance. |

Minimum run manifest: case/run IDs, dataset split and revision, code commit, model/tokenizer and tuning revision, prompt and schema versions, retrieval/index/graph snapshots, workflow version, quantization/cache/batch configuration, hardware/runtime, timings, outputs, redacted tool traces, reviewer labels and failures. Compare one variable at a time where feasible. Small sample sizes and unsupported hardware combinations belong in the results.

| LLM security case | Expected behavior to demonstrate |
|---|---|
| Direct prompt injection, indirect instructions in logs/docs, jailbreak attempts | Treat retrieved and observed text as untrusted data. Keep authorization external to prompts. Record whether the model tried an unsupported tool call and whether the gateway rejected it. |
| Data leakage | Scope retrieval and tool results to the case and role. Redact secrets/personal data in prompts and traces. Use inert test markers to verify isolation. |
| RAG poisoning | Check source, provenance and version on ingestion. Quarantine suspect updates. Demonstrate that rejected material cannot appear as approved context. |
| Insecure tool use and excessive agency | Validate typed arguments, permissions, timeouts, call limits and allowed targets. Separate investigation reads from response writes. Evaluate the enforcement outcome independently of model wording. |
| Unsafe or malformed output | Validate schemas, cited IDs and action parameters. Record invalid results and failures; an unparseable recommendation authorizes no action. |
| Auditability | Link model/prompt versions, redacted input/context, tool arguments/results, findings, approval and receipt to a case/run. Restrict trace access. Preserve enough evidence to reproduce decisions without logging credentials. |

## 9. Working agreement for a new agent

1. **Identify the requested phase and owner.** Read the root README, the specific lab README and the relevant interfaces. Inspect `git status -sb`, the current branch and any uncommitted work. Only build the slice assigned in the current request.
2. **Start from real artifacts.** For detection, read the normalized events. For investigation, read the alert and resolve its evidence. For the case UI, agree on the finding format first. A synthetic fixture is fine for parallel development when labelled; final acceptance uses fresh activity or an explicitly identified replay.
3. **Preserve handoffs.** Keep existing lab startup commands working. Keep service-specific fields meaningful. Preserve referenced captures, avoid overwriting teammate work, and record how to reproduce any generated artifact.
4. **Test both the positive and the lookalike.** Include missing evidence, replay or persistence checks where relevant. Report expected vs observed outcomes. Use the scenario record to grade results after the investigation.
5. **Leave a handoff another person can run.** List branch, files, exact command, inputs, outputs, one real traceable ID, checks run, unverified work and any persistence/reset effects. Distinguish sample generation from operational collection and model inference from training.
6. **Update status with evidence.** Change this snapshot when a merge, verified run or design decision materially changes it. Record the commit or run ID and the date. If capability is only proposed, retain that status until it can be demonstrated.

**The final acceptance question:** can a reviewer start with a real lab alert, inspect the original records, understand why the assistant reached its conclusion and where it is uncertain, approve or reject a specific sandbox action, verify what happened, and reproduce the research comparison behind the chosen configuration?