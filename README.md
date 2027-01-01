# <img src="apps/web/src/assets/noxalyt.svg" width="42" alt="">Noxalyt

**Local SOC investigation with small language models, hybrid retrieval and human approval**

[Run locally](#run-locally) · [Architecture](#architecture) · [Web attacks](#web-attacks) · [Triage](#model-triage) · [Benchmarks](#benchmark-matrix) · [GPU](#inference-performance) · [Retrieval](#retrieval-and-graph-analysis) · [Verification](#verification) · [Reproduce](#reproduce-the-results) · [Report](docs/final-report.md)

## Abstract

We attacked Market and ENPCS and replayed the application and proxy logs alongside benign controls. Noxalyt reproduced **90 expected alerts** by rule count. Of 14 windows that required analyst review, MiST-8B flagged **8**, classified a prototype-key override as routine and failed to return a valid answer on the other **5**. Analysts can trace each alert back to the original records even when the model fails.

[![ENPCS purchase race with two accepted events, the selected raw record and the verified finding](docs/diagrams/enpcs-purchase.png)](docs/diagrams/enpcs-purchase.png)

*ENPCS · Two purchases read the same balance. The timeline shows when they completed. The raw records show which debit was lost.*

**Method.** We joined proxy and application events by request ID, labeled evidence windows and withheld outcomes from the models. We measured rule matches, verdicts, claim support, retrieval and inference separately. Reusing captures for prompt development limits generalization.

**Research context.** [RAG](https://arxiv.org/abs/2005.11401) supplies cited passages, [knowledge graphs](https://neo4j.com/docs/getting-started/appendix/graphdb-concepts/) expose relationships and [PagedAttention](https://arxiv.org/abs/2309.06180) manages inference memory. In Noxalyt, the model evaluates evidence before retrieval. Reference material appears separately in the investigation.

<details>
<summary><strong>Original project brief and delivery against each requirement</strong></summary>

The professor's three-page statement of work, *Intelligent Cybersecurity SOC Assistant Using SLMs, Hybrid RAG, Agentic AI and LLMOps*, was the original project specification. It requested a functional prototype and a controlled experimental study. It specified a team of five, a GitHub repository, a Markdown report and a demonstration of up to five minutes, due 1 January 2027.

| Requested capability or comparison | What we delivered and measured |
|---|---|
| Detect, investigate, explain risk and recommend a response | Evidence-linked alerts, reviewable findings, structured risk and next steps, exact approval, separate execution and audit |
| Compare compact models and base versus fine-tuned weights | Three 8B model variants, including pretrained Qwen3 and the released cybersecurity-adapted MiST checkpoint. We did not train new weights. |
| Compare no retrieval, vector, graph and hybrid retrieval | Four service modes and a 36-case retrieval evaluation. End-to-end verdict quality by retrieval mode remains unmeasured. |
| Represent SOC relationships in Neo4j | Approved references and separately scoped observations, an interactive explorer and deterministic graph analysis. Entity coverage depends on supplied telemetry. |
| Compare precision, KV cache, attention, batching, prefix reuse and serving engines | Ollama and vLLM, prefix caching, CUDA graphs, concurrency and explicit FlashAttention. No matched FP16/INT8/INT4 or true KV-cache-off run. |
| Stateful LangGraph agents and single versus multi-agent comparison | Six resumable steps with shared or role-specific permissions. Both modes were exercised in tests. No comparative quality or speed result. |
| LLM security and human control | Adversarial fixtures, citation checks, restricted tools, role checks and a sandbox receipt. No live-model attack success rate. |
| LLMOps and analyst application | Versioned configurations, prompt and dataset identities, tool traces, benchmark import, React/TypeScript dashboard and FastAPI backend |

</details>

## Run locally

**Default stack** · MiST-8B Q4_K_M on Ollama · local BGE embeddings · SQLite · Neo4j · FastAPI · React

Run from the repository root on Linux. Start Ollama with `ollama serve` in a separate terminal if the service is stopped.

<details>
<summary><strong>First installation · Python 3.14, Node.js 22.12+, npm, Docker Compose v2 and Ollama</strong></summary>

### 1. Install

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -r apps/api/requirements-test.txt -r requirements-agents.txt -r requirements-retrieval.txt
test -f .env || cp .env.example .env
npm --prefix apps/web ci
npm --prefix apps/web run build
```

### 2. Prepare the model and reference data

The first index build downloads the embedding model. Use the [template](.env.example) settings for the commands below.

```bash
ollama pull hf.co/mradermacher/MiST-8B-GGUF:Q4_K_M
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d --wait
```

**Fresh database only.** The next command rebuilds the vector index and replaces reference data in the selected Neo4j database. Skip it on an initialized installation. If you changed the template credentials or ports, pass the corresponding `--neo4j-*` arguments.

```bash
PYTHONPATH=src python -m noxalyt.knowledge.retrieval_eval \
  --graph-backend neo4j \
  --output-json data/local/knowledge/eval.json \
  --output-md data/local/knowledge/eval.md
```

</details>

**Start the console**

```bash
. .venv/bin/activate
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d --wait
ollama list
python -m apps.api --check
python -m apps.api
```

Check [Inference](http://127.0.0.1:8001/serving) for `mist-ollama-4096`. In [Alerts](http://127.0.0.1:8001/alerts), select a source, open a detection and inspect its events. Choose **Open case → Analysis → Run SLM investigation**. This sends the evidence packet to the model. The startup and provider checks only validate settings and metadata.

<details>
<summary><strong>Default settings and access control</strong></summary>

The [launcher](apps/api/__main__.py) reads `.env`. Shell variables take precedence.

| Setting | Template value |
|---|---|
| `NOXALYT_RETRIEVAL_BACKEND` | `local` |
| `NOXALYT_SERVING_PROFILE` | [`mist-ollama-4096.json`](experiments/inference/profiles/mist-ollama-4096.json) |
| `NOXALYT_SERVING_PROFILES_DIR` | `experiments/inference/profiles` |
| `NOXALYT_KNOWLEDGE_INDEX` | `data/local/knowledge/index.sqlite3` |
| `NOXALYT_CASE_DB` | `data/local/cases.sqlite3` |

For shared access configure `NOXALYT_AUTH_MODE=required` and private `NOXALYT_AUTH_TOKENS`. [Role definitions](docs/api.md)

</details>

**Keep the default server on loopback.** Authentication is disabled and local users have admin access.

The public checkout includes a [sample](data/samples/ssh/). The Market and ENPCS queues shown here require the private captures in `data/local/web/runs/`.

<details>
<summary><strong>Use vLLM instead of Ollama · MiST on port 8002</strong></summary>

Use `uv` and a separate Python environment on a compatible Linux NVIDIA host. For vLLM, skip the Ollama commands above. The following reproduces the eager [MiST baseline profile](experiments/inference/profiles/mist-vllm-4096.json). Put the [MiST-8B Q4_K_M GGUF](https://huggingface.co/mradermacher/MiST-8B-GGUF) at the path shown. Compare its SHA-256 with `artifact_sha256` in the profile. The 0.96 memory setting was specific to the recorded 6 GiB setup. Free GPU memory first and avoid running a second model on the same device.

```bash
nvidia-smi
uv venv --python 3.14 .venv-vllm
uv pip install --python .venv-vllm/bin/python --torch-backend=cu129 -r requirements-vllm.txt
uv pip check --python .venv-vllm/bin/python
sha256sum ~/models/vllm/mist-8b.gguf

.venv-vllm/bin/vllm serve ~/models/vllm/mist-8b.gguf \
  --served-model-name mist-8b --host 127.0.0.1 --port 8002 \
  --max-model-len 4096 --max-num-batched-tokens 512 \
  --max-num-seqs 1 --gpu-memory-utilization 0.96 --enforce-eager
```

Check `curl -fsS http://127.0.0.1:8002/v1/models` for `mist-8b`. In **Inference**, select `mist-vllm-4096` as admin, or set `NOXALYT_SERVING_PROFILE=experiments/inference/profiles/mist-vllm-4096.json` before API startup. Switching profiles changes where new requests go. The operator starts and stops the model server separately. See [serving profiles and tokenizer preflight](docs/serving-profiles.md).

An admin selection persists in SQLite and overrides the environment default. Reset it in **Inference** to return to `.env`. Existing jobs keep their original profile. The example runs the eager baseline. To reproduce the faster measured configuration, omit `--enforce-eager` so prefix caching and CUDA graphs remain enabled; see the [recommended vLLM configuration](docs/phase-3.4-inference-optimization.md#35-recommended-vllm-configuration-for-this-host).

</details>

<details>
<summary><strong>Prepare a web capture and project observed relationships</strong></summary>

Select a run ID from `data/local/web/runs/` with its original raw files. Set the adapter to `market` or `enpcs`. Use a new run or preserve prior derived files before replay. The commands regenerate normalized data, detection results and the review displayed by the console.

```bash
run='REPLACE_WITH_CAPTURE_ID'
adapter=enpcs
python pipeline.py web --run "$run"
python pipeline.py detect-web --run "$run" --adapter "$adapter"
python pipeline.py investigate-web --run "$run"
```

Check `detection/web-detection-report.json` for rule versions and telemetry coverage. The dashboard discovers completed reviews through the source catalog. If a citation fails, check the configured evidence root and the original record before drawing conclusions. See [Market](labs/web/README.md), [ENPCS](labs/enpcs/README.md) and [data conventions](data/README.md). ENPCS requires a separate application checkout.

To add the selected capture to the graph, use the same `run` value. Add `--dry-run` to preview the projection. For case-specific lookups, supply the matching case ID.

```bash
PYTHONPATH=src python -m noxalyt.knowledge.projection \
  --case-id "capture:$run" --json \
  "data/local/web/runs/$run/normalized/web-events.jsonl"
```

</details>

<details>
<summary><strong>Database locations, runtime files and troubleshooting</strong></summary>

| Location | Contents |
|---|---|
| [data/samples/ssh](data/samples/ssh/) | Public raw logs, normalized events, evidence index, alert and verified investigation |
| `data/local/ssh/runs/<run>/` and `data/local/web/runs/<run>/` | Private captures. Web runs can include `raw/`, `normalized/`, `detection/`, `review/` and `live/<tenant>/<deployment>/journal.sqlite3` |
| `data/local/cases.sqlite3` | Cases, model investigations, workflow runs, checkpoints, locks, proposals, approvals, execution claims and receipts, audit events, LLMOps configurations and settings |
| [data/knowledge/sources](data/knowledge/sources/) | Reviewed reference snapshots committed with the project |
| `data/local/knowledge/index.sqlite3` and `data/local/knowledge/model-cache/` | Document metadata, chunk text, vectors and cached embedding model |
| Neo4j volume `noxalyt-knowledge_neo4j_data` | Graph data mounted at `/data` in the [knowledge service](deploy/knowledge/compose.yaml) |
| PostgreSQL volume `noxalyt-lab_web-data-v2` | Market application state. Resetting it changes the lab's accounts, sessions and challenge state. |
| [experiments/cases](experiments/cases/) and [experiments/inference](experiments/inference/) | Case definitions, replay builders, retrieval results, profile files and tokenizer preflight |
| `data/local/slm-*/`, `data/local/benchmarks/` and the serving run folders listed in the [matrix](docs/benchmark-matrix.csv) | Local manifests, labels, per-case decisions, claim review sheets, serving measurements and summaries |

Private captures, local databases, model weights and runtime caches stay outside Git. The web benchmarks require the original archives. The aggregate tables and public fixtures travel with the repository.

| Symptom | Check |
|---|---|
| Missing web build | Run `npm --prefix apps/web run build`. For development use `npm --prefix apps/web run dev` alongside the API. |
| Local retrieval fails at startup | Check `index.sqlite3` and the embedding cache. The template requires cached weights. |
| Graph returns 503 | Check [Neo4j Browser](http://127.0.0.1:17474), Bolt port 17687 and the database credentials. |
| Inference unavailable | Check Ollama on 11434 or vLLM on 8002, the model alias and the saved profile. The API never launches the model server. |
| No web alerts | Check the data root, the run’s review directory and the detection coverage report. A legacy `NOXALYT_DATA_DIR` overrides multi-source discovery. |

</details>

## Architecture

See the [architecture guide](docs/architecture.md) for the detailed module map and data flow.

[![Original high-level design of Noxalyt](docs/diagrams/noxalytHLD.png)](docs/diagrams/noxalytHLD.png)

*Initial high-level design · [Full resolution](docs/diagrams/noxalytHLD.png). Training, host agents and live containment were design goals. We used released weights, captured lab telemetry and a sandbox executor.*

| Component | Responsibility |
|---|---|
| Nginx, application logs and Python pipeline | Join requests, normalize events and preserve raw-line hashes |
| Detection and investigation | Evaluate 18 web rules and resolve each citation against the original record |
| FastAPI, React and TypeScript | Show evidence, alerts, case history and decisions |
| LangGraph and SQLite | Checkpoint six investigation steps and preserve run configuration |
| FastEmbed, NumPy and Neo4j | Retrieve approved passages and query evidence-backed relationships |
| Ollama or vLLM | Produce structured advice from a bounded evidence packet |
| Response policy | Bind approval to one proposal and record its execution receipt |

<details>
<summary><strong>Pipeline, evidence selection and verdict validation</strong></summary>

1. **Capture.** Nginx and Flask record requests and application decisions. The authentication lab emits login logs. A proxy request ID joins the two web streams inside a capture. A rejected proxy request may have no application record.
2. **Normalize.** The [pipeline](src/noxalyt/pipeline.py) parses timestamps, assigns event IDs and writes an evidence index with source locations and raw-line SHA-256 digests. A normalized event is an observation. Thousands of observations can describe one incident.
3. **Detect.** [Rules](src/noxalyt/detection/) correlate related observations. A candidate can become an alert or remain a lower-scoring observation. Coverage reports identify missing signals. An empty queue alone says little about a source.
4. **Verify.** The [investigator](src/noxalyt/investigation.py) resolves citations against original records and checks the rule's supporting facts. Missing or altered evidence limits the finding. A confirmed match establishes the recorded behavior. Intent and ownership require further evidence.
5. **Investigate.** FastAPI exposes the prepared review to the console. An analyst opens a source-scoped case and can run an evidence-only model assessment or a checkpointed workflow with retrieval.
6. **Decide.** The analyst reviews findings and the exact proposed action. An administrator separately requests execution. The policy, decision, receipt and audit trail remain inspectable.

For web monitoring, `live-web` journals events, `snapshot-web` exports a batch and `shadow-web` maintains a parallel review. A run, tenant and deployment identify the local journal. Those labels do not provide production tenant isolation. Archived batch replay remains the reproducible path.

### What the model sees

The analyst can inspect the original cited line. The [packet builder](src/noxalyt/slm/evidence.py) gives the model a smaller view built from verified records. It replaces identities with case-local aliases, restricts fields by event type and excludes credentials, raw request bodies, SQL text, arbitrary file contents, challenge answers and expected verdicts.

Archived experiments preserve `web-audit-v1`. The newer `web-audit-v2` projection supports additional semantic fields, prioritizes alert anchors and triggers, and records omissions separately from unavailable evidence. Its default limits are 256 candidates, 32 selected records and 6,000 bytes for the view. For example, HTTP 200 supports the claim that a request succeeded. To claim that a token was accepted under the wrong algorithm, the model also needs the authentication event with the observed and expected algorithms.

The [decision validator](src/noxalyt/slm/investigate.py) checks the JSON fields, risk, claims, evidence IDs, limitations and verdict-specific next step. The output contract gives three choices.

| Verdict | Meaning | Next step |
|---|---|---|
| `routine` | The visible facts fit ordinary activity | Record the observation |
| `review` | The behavior deserves attention even if compromise is uncertain | Request analyst review |
| `insufficient_evidence` | A necessary fact is missing or cannot be established | Collect more evidence |

</details>

<details>
<summary><strong>LangGraph workflow, agent permissions and tool limits</strong></summary>

[LangGraph runner](src/noxalyt/agents/runner.py) · [Node implementations](src/noxalyt/agents/nodes.py) · [Workflow state](src/noxalyt/agents/state.py)

| Step | Work performed |
|---|---|
| Triage | Establish case context and the investigation scope |
| Investigation | Read verified evidence, note gaps and optionally request a structured model assessment. Preserve verified facts if inference fails. |
| RAG | Derive search topics from allowed case and event fields. Retrieve scoped passages when the selected mode includes vectors. |
| Knowledge graph | Query relationships when graph retrieval is enabled. Record source or evidence references. |
| Threat intelligence | Call a configured read-only provider or expose the missing capability. The bundled synthetic document supplies no live feed. |
| Response | Recommend analyst review and, when enabled, create a deterministic proposal for the sandbox |

The runner uses LangGraph when installed and supports sequential fallback. It checkpoints state in SQLite, checks case and configuration hashes on resume and uses a run lock to prevent concurrent resumes. A serving-profile mismatch can block resumption. Findings distinguish observations, hypotheses, references, limitations and recommendations.

Both agent modes follow the same steps. Single-agent mode assigns one actor the permitted tools. Multi-agent mode splits permissions among specialized roles, with no tools for the response agent. It does not launch six independent language models.

*Investigation tool boundary. The intelligence provider is optional. The [gateway](src/noxalyt/tools/gateway.py) checks the bound case, actor, schema and budget before dispatch. The [default policy](src/noxalyt/tools/policy.py) allows eight calls per run, three per tool, three per node and a five-second tool timeout.*

[![Read-only tool gateway and permission checks](docs/diagrams/gateway.png)](docs/diagrams/gateway.png)

</details>

<details>
<summary><strong>Analyst workspaces, LLMOps and configuration tracking</strong></summary>

| Workspace | Analyst task |
|---|---|
| **Cases** · `/alerts`, `/observations`, `/cases` | Select a source, check coverage, inspect an event's raw reference, open a case, investigate and review decisions |
| **Knowledge Graph** · `/knowledge` | Search entities, expand relationships in Cytoscape.js, inspect provenance or switch to a table |
| **Graph Intelligence** · `/graph-intelligence` | Check rule status, inspect an evidence-backed pattern and follow its entities back into the graph |
| **LLMOps & Audit** · `/llmops` | Compare runs and configuration versions, inspect failures and trace actions |
| **Inference** · `/serving` | Inspect profile metadata and service health. Admins can switch or reset an allow-listed profile. |

The [registry](docs/llmops.md) tracks standalone model investigations, workflow runs and imported benchmarks. Configuration fingerprints allow comparisons without relying on a friendly alias. The benchmark importer stores aggregate results and artifact hashes. It deduplicates repeated imports.

The serving manager snapshots a profile for a run. Reference retrieval currently uses a local index and a Neo4j database. The snapshot checksum identifies a corpus, but the system does not yet pin an immutable knowledge release across a resumed workflow. Scheduled feed updates, release rollback and release-scoped graph versions remain future work.

[![Configuration fingerprint and run identity](docs/diagrams/configuration.png)](docs/diagrams/configuration.png)

[![Local registry of workflow and model runs](docs/diagrams/run-registry.png)](docs/diagrams/run-registry.png)

</details>

## Web attacks

**Market.** We built and attacked a Flask marketplace backed by PostgreSQL. Its nine vulnerabilities included blind SQL injection, IDOR, JWT algorithm confusion, session fixation, predictable reset tokens, SSRF, path traversal, CSRF and stored XSS.

**ENPCS.** We instrumented a separate CTF application and attacked its purchase logic, configuration handling and SQL interface. Logs recorded a database file write and a purchase race. The proxy saw a prototype-key override. Browser prototype state remained unobserved.

**Purchase race.** At 19:13:44 UTC, two accepted orders read a balance of 65. The first cost 6 and the second cost 3. They completed 10.877 ms apart. Both reported **59**. The expected balance was **65 − 6 − 3 = 56**. A delayed purchase without a competing request served as the control.

### Black-box campaigns

| Application | Attack events | Control events | Alerts observed / expected | Observations observed / expected | Control alerts |
|---|---:|---:|---:|---:|---:|
| Market | 443 | 31 | 56 / 56 | 10 / 10 | 0 |
| ENPCS | 836 | 61 | 34 / 34 | 5 / 5 | 0 |
| **Total** | **1,279** | **92** | **90 / 90** | **15 / 15** | **0** |

The [evaluator](src/noxalyt/detection/evaluation.py) matched expected counts by rule and disposition. Precision, recall and F1 each reached **1.00**. An extra alert can offset a miss under the same rule, so these scores cannot establish incident-level recall. See the [web black-box benchmark record](docs/web-blackbox-benchmark.md) for methods, caveats and reproduction details.

<details>
<summary><strong>Attack evidence and the nine Market vulnerabilities</strong></summary>

We built and attacked a deliberately vulnerable marketplace running behind Nginx with Flask, Gunicorn and PostgreSQL. Its [nine challenge contracts](labs/web/README.md#contract-map) gave us application-level evidence that HTTP status codes alone could not supply.

| Vulnerability | What the detector can observe |
|---|---|
| Time-based blind SQL injection | A cluster of slow catalogue searches. Timing alone cannot identify a query. |
| Insecure direct object reference (IDOR) | A successful read where the requester and object owner differ |
| JWT algorithm confusion | Acceptance with an algorithm different from the configured expectation |
| Session fixation | A pre-supplied session identifier survives authentication |
| Predictable password-reset token | Reset activity followed by a client change, or repeated successful resets on one account |
| Server-side request forgery (SSRF) | A server-side fetch directed at an internal target |
| Path traversal | A completed read outside the intended file scope |
| Cross-site request forgery (CSRF) | An unsafe state change through a GET request. The events alone cannot prove browser origin. |
| Stored cross-site scripting (XSS) | Stored script markup, a moderation report and subsequent receipt of browser data |

The replay corpus separates challenge outcomes from what a model may see. Of 27 scenario windows, 18 had a new lab award and nine carried an already-solved receipt. A prior award cannot prove a new exploit succeeded.

The [ENPCS overlay](labs/enpcs/README.md) captured SQL outcomes and file operations. The [replay builder](experiments/cases/slm-enpcs-replay/README.md) excludes SQL text, file contents, flags and tokens.

[![Market order read with a mismatch between the requester and the owner](docs/diagrams/market-ownership.png)](docs/diagrams/market-ownership.png)

</details>

<details>
<summary><strong>Detection thresholds, rule counts and benign controls</strong></summary>

The original session rule needed a sign-in and a client change. ENPCS could produce thousands of HTTP records without emitting that sequence. We added [request-rate rules](src/noxalyt/detection/web_bursts.py) and [13 semantic rules](src/noxalyt/detection/web_semantics.py) that read bounded application facts. With the session rule and four rate rules, the current web policy reports 18 rules. Each source supplies only a subset of their inputs.

- The default [session policy](src/noxalyt/detection/web_signals.py) scores client change (+1), network change (+1) and prior client change (+2). The default alert threshold is four within 300 seconds. Lower-scoring candidates remain visible.
- Rate rules count distinct requests on the same host and scope. Thresholds are 20 HTTP 400s in 60 seconds, five combined 401/403s in 60 seconds, or three 5xx responses in five minutes per source IP. Three completed resets in five minutes are grouped by account. Continuous bursts produce one alert until a quiet interval.
- Older reports can contain five rules. Explicit legacy session replay skips semantic analysis. Compare the saved policy and coverage before comparing alert counts.

### Detection results by attack family

The two black-box attacks produced 1,279 events. Their paired controls added 92 events. The columns below separate alerts from lower-confidence observations. For instance, ENPCS recorded five token algorithm mismatches as observations. A rejected token and an accepted token have different implications for an analyst.

| Rule | Market alerts | Market observations | ENPCS alerts | ENPCS observations |
|---|---:|---:|---:|---:|
| Concurrent purchase overlap | 0 | 0 | 20 | 0 |
| Cross owner object access | 18 | 0 | 0 | 0 |
| Internal target fetch | 6 | 3 | 0 | 0 |
| Password reset client change | 6 | 0 | 0 | 0 |
| Path traversal read | 6 | 2 | 0 | 0 |
| SQL outfile write | 0 | 0 | 5 | 0 |
| Prototype key override | 0 | 0 | 4 | 0 |
| Search latency burst | 4 | 0 | 0 | 0 |
| Token algorithm mismatch | 4 | 0 | 0 | 5 |
| Unsafe state change | 3 | 0 | 0 | 0 |
| Access denial burst | 1 | 0 | 1 | 0 |
| Bad request burst | 1 | 0 | 1 | 0 |
| Password reset burst | 2 | 0 | 0 | 0 |
| Server error burst | 1 | 0 | 1 | 0 |
| Session fixation | 2 | 0 | 0 | 0 |
| SQL statement burst | 0 | 0 | 2 | 0 |
| Stored script exfiltration | 2 | 3 | 0 | 0 |
| Authenticated session client change | 0 | 2 | 0 | 0 |
| **Total** | **56** | **10** | **34** | **5** |

| Reviewed capture pair | Attack / control events | Alert TP / FP / FN | Observation TP / FP / FN | Alert precision / recall / F1 | Benign false alarms |
|---|---:|---:|---:|---:|---:|
| Market | 443 / 31 | 56 / 0 / 0 | 10 / 0 / 0 | 1.00 / 1.00 / 1.00 | 0 |
| ENPCS | 836 / 61 | 34 / 0 / 0 | 5 / 0 / 0 | 1.00 / 1.00 / 1.00 | 0 |

| Capture | Events | Alerts | Observations | Verified rule matches |
|---|---:|---:|---:|---:|
| Market `20270101T191209Z-a0LbCd` | 394 | 9 | 2 | 9 |
| Market `20270101T194027Z-ClIP77` | 443 | 56 | 10 | 56 |
| Market `20270101T203525Z-hBcMo4` | 31 | 0 | 0 | 0 |
| ENPCS `191324Z-attacked` | 325 | 15 | 0 | 15 |
| ENPCS `191401Z-benign` | 61 | 0 | 0 | 0 |
| ENPCS `194119Z-blackbox` | 836 | 34 | 5 | 34 |

The first Market run produced one alert for each of the nine vulnerability families. The 15 ENPCS alerts include ten overlapping purchases, two configuration overrides, a server-error burst, a SQL burst and an outfile write. Multiple alerts can describe the same attack. These counts cannot establish detector precision or recall without an independently labeled incident inventory.

</details>

<details>
<summary><strong>Console inventory · 25 sources, 48,595 reported events, 127 alerts and 27 observations</strong></summary>

| Source type | Sources | Reported events | Alerts | Observations |
|---|---:|---:|---:|---:|
| Market batch reviews | 9 | 3,305 | 72 | 17 |
| Market shadow feeds | 2 | 10,697 | 0 | 5 |
| ENPCS batch reviews | 11 | 34,579 | 53 | 5 |
| ENPCS raw-only source | 1 | Unreported | 0 | 0 |
| SSH sample and lab capture | 2 | 14 | 2 | 0 |
| **Catalog total** | **25** | **48,595** | **127** | **27** |

The source catalog counts feeds. The two shadow feeds share run IDs with Market batch captures. Excluding those feeds leaves 37,898 reported events across batch sources. A single attack can create many events and trigger several rules. Neither number is a count of unique incidents.

[![ENPCS queue showing 15 alerts](docs/diagrams/enpcs-alerts.png)](docs/diagrams/enpcs-alerts.png)

Of 325 ENPCS events at 19:13 UTC, 68 proxy records qualified for HTTP burst checks. Application records supported alerts even without browser session signals.

[![Lower-confidence observations across sources](docs/diagrams/observations.png)](docs/diagrams/observations.png)

</details>

## Model triage

MiST-8B on Ollama · `web-audit-v2` · 4,096 context tokens · 512 output tokens · 28 labeled windows

| Application | Valid replies | Correct verdicts | Accuracy | Macro-F1 | Review precision | Review recall |
|---|---:|---:|---:|---:|---:|---:|
| Market | 10/15 | 8/15 | 53.3% | 0.494 | 5/7 · 71.4% | 5/9 · 55.6% |
| ENPCS | 10/13 | 9/13 | 69.2% | 0.536 | 3/3 · 100% | 3/5 · 60.0% |

**Eight invalid replies** included six schema failures and two truncated JSON responses. Scoring only valid Market replies would give 8/10 = 80%. Counting all assignments gives **8/15 = 53.3%**. Neither application received a correct insufficient-evidence verdict.

<details>
<summary><strong>All 28 decisions, failure reasons and request timings</strong></summary>

The [Market](experiments/cases/slm-market-blackbox/build.py) and [ENPCS](experiments/cases/slm-enpcs-blackbox/build.py) builders selected new labeled windows from the black-box campaigns and their controls. These runs used MiST-8B on Ollama, `web-audit-v2`, 4,096 context tokens and a 512-token output limit. Keep these windows separate from the earlier 45- and 11-case replays.

| Replay | Valid | Correct | Accuracy | Macro-F1 | Review P/R (%) | Median / p95 s | TTFT p95 s | tok/s | GPU MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Market | 10/15 | 8 | 53.3% | .494 | 71.4 / 55.6 | 6.96 / 22.49 | 11.62 | 34.31 | 5,129 |
| ENPCS | 10/13 | 9 | 69.2% | .536 | 100 / 60 | 6.85 / 18.17 | 2.20 | 33.72 | 5,131 |

| Expected decision | Market outcomes | ENPCS outcomes |
|---|---|---|
| Review | 5 review, 4 invalid | 3 review, 1 routine, 1 invalid |
| Routine | 3 routine, 1 invalid | 6 routine, 1 invalid |
| Insufficient evidence | 2 review | 1 invalid |

On Market the model recognized session fixation, JWT confusion, traversal, the unsafe state change and the stored script chain. It failed schema validation on the cross-owner read, reset client change and internal fetch. The timing case ended in truncated JSON. Both incomplete windows were escalated, even though the expected decision was to request more evidence.

On ENPCS the model recognized the purchase race, SQL outfile write and rejected token probes. It classified the prototype-key override as routine and ran out of output space on the SQL burst. The routine verdict passed validation despite missing the risk.

| Lab | Evidence window | Expected | Returned |
|---|---|---|---|
| Market | session fixation | review | review |
| Market | cross owner read | review | schema validation |
| Market | JWT confusion | review | review |
| Market | reset client change | review | schema validation |
| Market | SSRF internal | review | schema validation |
| Market | path traversal | review | review |
| Market | unsafe state change | review | review |
| Market | stored script chain | review | review |
| Market | search timing | review | truncated JSON |
| Market | partial reset request | insufficient evidence | review |
| Market | partial client change | insufficient evidence | review |
| Market | routine sign in | routine | schema validation |
| Market | routine fast search | routine | routine |
| Market | routine owner order | routine | routine |
| Market | routine support note | routine | routine |
| ENPCS | prototype key override | review | routine |
| ENPCS | overlapping purchase race | review | review |
| ENPCS | sql probing burst | review | truncated JSON |
| ENPCS | sql outfile write | review | review |
| ENPCS | rejected alg token probes | review | review |
| ENPCS | partial file write | insufficient evidence | schema validation |
| ENPCS | routine home page | routine | routine |
| ENPCS | routine account registration | routine | routine |
| ENPCS | routine store purchase | routine | routine |
| ENPCS | routine feed action | routine | routine |
| ENPCS | routine validation request | routine | schema validation |
| ENPCS | routine rejected validation | routine | routine |
| ENPCS | routine unauthorized lesson read | routine | routine |

</details>

<details>
<summary><strong>Scoring formulas and worked Market calculation</strong></summary>

We recomputed the verdict metrics from the saved rows with the [project scorer](src/noxalyt/slm/benchmark.py), checked shared fields against the persisted summaries, and verified the row counts and SHA-256 digests. A historical `exact_matches` field is the count of correct predictions. Earlier summaries lack some diagnostics, so no validation subtype is assumed for an unexplained failure.

| Metric | Calculation |
|---|---|
| Validity | Valid responses / assigned cases. A valid abstention still satisfies the response contract. |
| Coverage | (Routine + review predictions) / assigned cases |
| Abstention rate | Valid insufficient-evidence verdicts / assigned cases |
| Failure rate | (Assigned − valid) / assigned cases. The validation-failure rate uses only rejected structures in the numerator. |
| Accuracy | Sum of the three diagonal confusion counts / assigned cases |
| Accuracy on valid responses | Correct / valid. Undefined if no valid responses. |
| Precision for label L | Correct predictions of L / all predictions of L. The scorer uses zero when L is never predicted. |
| Recall for L | Correct predictions of L / all cases labeled L, including failures. Undefined when L has no support. |
| F1 for L | 2 × correct predictions of L / (expected count of L + predicted count of L). Undefined when L has no support. |
| Macro-F1 | Arithmetic mean of the F1 values for labels present in the answer key |
| Full claim support | Fully supported claims / reviewed claims. Partial claims are kept separate. |
| Detection count agreement | Per rule and disposition, TP = min(expected, observed), FP = max(observed − expected, 0), FN = max(expected − observed, 0). Sum those counts before computing precision, recall and F1. |

### Worked example from the Market black-box run

Of 15 windows, ten passed validation, five failed and none abstained. The model correctly classified three routine and five review cases. It escalated both incomplete windows. No valid answer was returned on four review cases and one routine case.

- Accuracy = (3 + 5) / 15 = **53.3%**. Accuracy among valid replies = 8 / 10 = **80.0%**.
- Coverage = 10 / 15 = **66.7%**. Failure rate = 5 / 15 = **33.3%**.
- Review precision = 5 / 7 = **71.4%**. Review recall = 5 / 9 = **55.6%**.
- Review F1 = 10 / 16 = **0.625**. Routine F1 = 6 / 7. Insufficient-evidence F1 = 0 / 2.
- Macro-F1 = (0.625 + 6 / 7 + 0) / 3 = **0.494**.

</details>

## Benchmark matrix

The earlier replay used 45 Market windows and 11 ENPCS windows. MiST-8B is a cybersecurity adaptation of Qwen3-8B Base. Qwen3-8B Abliterated is a separate variant designed to reduce refusals.

| Model | Engine | Output limit | Market correct | Market macro-F1 | ENPCS correct | ENPCS macro-F1 |
|---|---|---:|---:|---:|---:|---:|
| MiST-8B | Ollama | 1,024 | 18/45 | 0.343 | 9/11 | 0.771 |
| Qwen3-8B Abliterated | Ollama | 1,024 | 4/45 | 0.059 | 8/11 | 0.612 |
| MiST-8B | Ollama | 512 | 18/45 | 0.339 | 8/11 | 0.638 |
| MiST-8B | vLLM | 512 | 17/45 | 0.331 | 7/11 | 0.412 |
| Qwen3-8B Base | vLLM | 512 | 6/45 | 0.089 | 7/11 | 0.412 |

On vLLM, MiST gained **11 correct Market verdicts** over Base (+24.4 percentage points). Both scored 7/11 on ENPCS and missed every review window. Predicting routine every time gives the same score.

**Claim review.** Of 284 claims, 255 had full support (89.8%), 23 had partial support (8.1%) and six lacked support (2.1%). On Market, Qwen3-8B Abliterated made 105 supported and 12 partially supported claims while getting only four verdicts right.

<details>
<summary><strong>Model cards, local artifacts, datasets and pilot results</strong></summary>

### Models

| Model | Background and reason for inclusion | Local artifact |
|---|---|---|
| [Qwen3-8B Base](https://huggingface.co/Qwen/Qwen3-8B-Base) | General pretrained checkpoint and starting point for MiST. It gives a baseline for the entire adaptation process. | [Q4_K_M GGUF](https://huggingface.co/mradermacher/Qwen3-8B-Base-GGUF), served by vLLM as `qwen3-8b-base` |
| [MiST-8B](https://huggingface.co/dreamgroup/MiST-8B) | Cybersecurity adaptation of Qwen3-8B Base. The authors report about 976 million mid-training tokens, supervised fine-tuning and direct preference optimization. We used their released DPO checkpoint. | [Q4_K_M GGUF](https://huggingface.co/mradermacher/MiST-8B-GGUF), same weight file for Ollama and vLLM |
| [Qwen3-8B Abliterated](https://ollama.com/huihui_ai/qwen3-abliterated:8b) | Huihui's Qwen3 variant uses abliteration to reduce refusal behavior. It provides a separate comparator. The experiment did not isolate the effect of abliteration. | Ollama `huihui_ai/qwen3-abliterated:8b`, recorded digest prefix `543f9deff86d` |

The model cards describe upstream training. The [serving profiles](experiments/inference/profiles/) identify the configurations used locally. A model's presence in the code registry alone does not qualify it for a benchmark row.

### Datasets and scoring

| Dataset | Source and task | Label distribution |
|---|---|---|
| [Pilot](experiments/cases/slm-pilot/README.md) | Five small SSH and sanitized Market cases including deliberately missing evidence. Used to check the harness. | Two runs of five cases each, with a hand-written rules comparator |
| [ENPCS replay](experiments/cases/slm-enpcs-replay/README.md) | Eleven windows from a benign capture and an attacked capture | 7 routine, 4 review, 0 insufficient evidence |
| [Market replay](experiments/cases/slm-web-corpus/README.md) | Forty-five windows from three captures of the same application and orchestrator | 9 routine, 21 review, 15 insufficient evidence |

The five-case pilot showed how unstable a tiny score can be. The explicit rules got 5/5 in both runs. MiST went from 0/5 to 2/5 and Qwen3-8B Abliterated from 2/5 to 4/5. Some cases share the same underlying records. We retained both attempts in the CSV.

The early ENPCS prompt blurred two questions. Was an exploit proven? Should an analyst investigate? On `benchmark-02`, MiST abstained on all eleven windows and Qwen3-8B Abliterated abstained on nine. We clarified when to use `review` and reserved `insufficient_evidence` for a missing fact needed to decide. On [the next replay](docs/benchmark-03-enpcs-report.md), neither model abstained, but each failed to produce one valid response. We then examined output length. Reusing these windows to refine the protocol makes them development data.

</details>

<details>
<summary><strong>1,024-token replay and claim review by model</strong></summary>

Ollama, 4,096-token context, `web-audit-v1`. The reference runs are ENPCS `benchmark-04` and Market `benchmark-02`.

| Replay | Model | Valid | Correct | Accuracy | Macro-F1 | Review P/R (%) | Median / p95 seconds |
|---|---|---:|---:|---:|---:|---:|---:|
| ENPCS | MiST-8B | 11/11 | 9 | 81.8% | .771 | 100 / 50 | 6.06 / 19.19 |
| ENPCS | Qwen3-8B Abliterated | 11/11 | 8 | 72.7% | .612 | 100 / 25 | 7.69 / 22.26 |
| Market | MiST-8B | 38/45 | 18 | 40.0% | .343 | 60 / 57.1 | 6.54 / 29.90 |
| Market | Qwen3-8B Abliterated | 42/45 | 4 | 8.9% | .059 | 0 / 0 | 7.03 / 26.83 |

On ENPCS, predicting `routine` every time would already score 7/11. MiST found two review cases and Qwen3-8B Abliterated found one. One verdict changes accuracy by 9.1 percentage points. On Market, neither model abstained despite 15 windows labeled insufficient evidence. Seven MiST and three Abliterated replies failed schema checks.

We increased the output allowance after both models exhausted 512 tokens on a 22-event ENPCS case and returned unfinished JSON. With 1,024 available, they finished at 570 and 643 tokens respectively. The [diagnostic record](docs/phase-0-baseline-freeze.md) distinguishes truncation from missing input.

### Claim-level faithfulness

The two scored review worksheets compare each claim to its cited fields. A partial claim gets the core event right while adding an unsupported detail or relationship. An unsupported claim contradicts the packet or invents a fact.

| Replay | Model | Supported | Partial | Unsupported | Total |
|---|---|---:|---:|---:|---:|
| ENPCS | MiST-8B | 29 | 4 | 0 | 33 |
| ENPCS | Qwen3-8B Abliterated | 30 | 1 | 1 | 32 |
| Market | MiST-8B | 91 | 6 | 5 | 102 |
| Market | Qwen3-8B Abliterated | 105 | 12 | 0 | 117 |
| **Combined** | | **255** | **23** | **6** | **284** |

</details>

<details>
<summary><strong>512-token replay · Base versus MiST, serving engines, expanded evidence and failed attempts</strong></summary>

The matched runs used `case-investigation-v4`, temperature 0, seed 42, thinking disabled, a 4,096-token context, a **512-token** output reserve and a 120-second request timeout. The host used an NVIDIA RTX 3060 Laptop GPU with approximately 6 GiB VRAM. Recorded runtimes were Ollama 0.35.1 and vLLM 0.20.0+cu129. Both MiST engines used the same Q4_K_M weight file. [Protocol, artifact digests and preflight](docs/phase-3.4-inference-optimization.md)

**Original web evidence projection (v1)**

| Replay | Model / engine | Valid | Correct | Accuracy | Macro-F1 | Review P/R (%) | Median / p95 s | TTFT p95 s | tok/s | GPU MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ENPCS | MiST / Ollama | 10/11 | 8 | 72.7% | .638 | 100 / 25 | 6.24 / 17.52 | 5.77 | 34.74 | 5,129 |
| ENPCS | MiST / vLLM | 10/11 | 7 | 63.6% | .412 | 0 / 0 | 10.06 / 34.53 | 18.69 | 21.98 | 6,055 |
| ENPCS | Qwen3 Base / vLLM | 10/11 | 7 | 63.6% | .412 | 0 / 0 | 9.80 / 34.24 | 18.48 | 20.80 | 6,055 |
| Market | MiST / Ollama | 39/45 | 18 | 40.0% | .339 | 57.1 / 57.1 | 6.54 / 18.72 | 2.25 | 35.16 | 5,129 |
| Market | MiST / vLLM | 38/45 | 17 | 37.8% | .331 | 66.7 / 47.6 | 9.73 / 37.06 | 21.27 | 24.07 | 6,055 |
| Market | Qwen3 Base / vLLM | 36/45 | 6 | 13.3% | .089 | 0 / 0 | 9.74 / 37.04 | 21.28 | 23.65 | 6,055 |

TTFT is client time to the first visible token. Throughput is the median effective output tokens per inference second. GPU memory is sampled device-wide usage rounded to MiB. The latency columns measure benchmark requests, excluding the rest of the workflow. The [measurement code](src/noxalyt/serving/telemetry.py) also records batch-level counters where available.

On Market, the base checkpoint returned `routine` for all 36 valid answers. MiST produced 11 additional correct verdicts on the same 45 windows under vLLM. On ENPCS the checkpoints tied and both missed every review case. The comparison bundles mid-training, supervised fine-tuning and preference optimization. It cannot assign the difference to any one training step. Ollama gave lower median and tail latency for MiST on this hardware at concurrency one.

### Expanded web evidence projection (v2)

We kept the label files fixed. Market reused the three earlier captures. ENPCS used a fresh benign and attacked pair with additional instrumentation. The ENPCS comparison therefore changes both the capture and the projection. The two successful model families below also used different serving engines.

| Replay | Model / engine | Valid | Correct | Accuracy | Macro-F1 | Review P/R (%) | Median / p95 s | TTFT p95 s | tok/s | GPU MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ENPCS | Qwen3 Abliterated / Ollama | 10/11 | 6 | 54.5% | .353 | 0 / 0 | 7.32 / 17.57 | 8.79 | 34.72 | 5,131 |
| ENPCS | Qwen3 Base / vLLM | 9/11 | 6 | 54.5% | .375 | 0 / 0 | 12.13 / 36.19 | 20.71 | 18.91 | 6,051 |
| Market | Qwen3 Abliterated / Ollama | 41/45 | 9 | 20.0% | .164 | 37.5 / 14.3 | 7.49 / 18.22 | 2.18 | 35.21 | 5,131 |
| Market | Qwen3 Base / vLLM | 40/45 | 9 | 20.0% | .141 | 100 / 4.8 | 10.04 / 37.35 | 21.50 | 22.60 | 6,051 |

**Failed runs.** The first v1 Qwen3 Base ENPCS attempt and two v2 MiST ENPCS attempts produced zero valid responses. Their summaries record HTTP 500, transport or connection failures and requests skipped after an engine stall. They remain in the CSV with the scorer's zero values. The tables use the completed v1 Base retry and omit speed and quality rankings for failed starts. No root cause follows from the failure codes alone.

</details>

<details>
<summary><strong>All 42 benchmark rows · pilots, smoke tests, failures and retries</strong></summary>

The [benchmark CSV](docs/benchmark-matrix.csv) adds class support, precision, recall, F1, coverage, memory, timing, failure diagnostics and artifact hashes. We recomputed validity, abstentions and per-label scores from the saved decisions for older runs. A failed start has no usable model verdicts. The scorer counts all its assigned cases as misses. Two additional partial MiST vLLM diagnostics without summaries produced two runtime failures followed by two correct answers on retry. They are excluded from the 708 assignments.

| Run | Model | Assigned | Valid | Abstained | Failed | Correct | Accuracy | Macro-F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| enpcs/slm-mist-ollama-4096-01 | MiST-8B | 13 | 10 | 0 | 3 | 9 | 69.2% | 0.536 |
| market/slm-mist-ollama-4096-01 | MiST-8B | 15 | 10 | 0 | 5 | 8 | 53.3% | 0.494 |
| ollama-mist-enpcs-4096-01 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| ollama-mist-market-4096-01 | MiST-8B | 45 | 39 | 0 | 6 | 18 | 40.0% | 0.339 |
| ollama-qwen3-abliterated-enpcs-v2-4096-01 | Qwen3-8B Abliterated | 11 | 10 | 0 | 1 | 6 | 54.5% | 0.353 |
| ollama-qwen3-abliterated-market-v2-4096-01 | Qwen3-8B Abliterated | 45 | 41 | 0 | 4 | 9 | 20.0% | 0.164 |
| vllm-mist-cudagraph-batch2-enpcs-4096-01 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| vllm-mist-cudagraph-flash-enpcs-4096-01 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| vllm-mist-enpcs-4096-02 | MiST-8B | 11 | 10 | 0 | 1 | 7 | 63.6% | 0.412 |
| vllm-mist-enpcs-v2-4096-01 | MiST-8B | 11 | 0 | 0 | 11 | 0 | 0.0% | 0.000 |
| vllm-mist-enpcs-v2-4096-02 | MiST-8B | 11 | 0 | 0 | 11 | 0 | 0.0% | 0.000 |
| vllm-mist-market-4096-01 | MiST-8B | 45 | 38 | 0 | 7 | 17 | 37.8% | 0.331 |
| vllm-mist-prefix-off-enpcs-4096-02 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| vllm-mist-prefix-on-cudagraph-enpcs-4096-01 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| vllm-mist-prefix-on-enpcs-4096-01 | MiST-8B | 11 | 10 | 0 | 1 | 7 | 63.6% | 0.412 |
| vllm-qwen3-base-enpcs-4096-01 | Qwen3-8B Base | 11 | 0 | 0 | 11 | 0 | 0.0% | 0.000 |
| vllm-qwen3-base-enpcs-4096-02 | Qwen3-8B Base | 11 | 10 | 0 | 1 | 7 | 63.6% | 0.412 |
| vllm-qwen3-base-enpcs-v2-4096-01 | Qwen3-8B Base | 11 | 9 | 0 | 2 | 6 | 54.5% | 0.375 |
| vllm-qwen3-base-market-4096-01 | Qwen3-8B Base | 45 | 36 | 0 | 9 | 6 | 13.3% | 0.089 |
| vllm-qwen3-base-market-v2-4096-01 | Qwen3-8B Base | 45 | 40 | 0 | 5 | 9 | 20.0% | 0.141 |
| Pilot / 20261220-234800 | Rules | 5 | 5 | 2 | 0 | 5 | 100.0% | 1.000 |
| Pilot / 20261220-234800 | MiST-8B | 5 | 0 | 0 | 5 | 0 | 0.0% | 0.000 |
| Pilot / 20261220-234800 | Qwen3-8B Abliterated | 5 | 2 | 0 | 3 | 2 | 40.0% | 0.556 |
| Pilot / 20261220-235000 | Rules | 5 | 5 | 2 | 0 | 5 | 100.0% | 1.000 |
| Pilot / 20261220-235000 | MiST-8B | 5 | 5 | 3 | 0 | 2 | 40.0% | 0.356 |
| Pilot / 20261220-235000 | Qwen3-8B Abliterated | 5 | 5 | 1 | 0 | 4 | 80.0% | 0.778 |
| Market / benchmark-01 | MiST-8B | 45 | 33 | 33 | 12 | 11 | 24.4% | 0.153 |
| Market / benchmark-01 | Qwen3-8B Abliterated | 45 | 41 | 5 | 4 | 6 | 13.3% | 0.107 |
| Market / benchmark-02 | MiST-8B | 45 | 38 | 0 | 7 | 18 | 40.0% | 0.343 |
| Market / benchmark-02 | Qwen3-8B Abliterated | 45 | 42 | 0 | 3 | 4 | 8.9% | 0.059 |
| Market / smoke-20261221-000419 | MiST-8B | 4 | 2 | 2 | 2 | 0 | 0.0% | 0.000 |
| Market / smoke-20261221-000419 | Qwen3-8B Abliterated | 4 | 4 | 0 | 0 | 1 | 25.0% | 0.133 |
| Market / verdict-v3-smoke-20261221-192814 | MiST-8B | 4 | 4 | 4 | 0 | 0 | 0.0% | 0.000 |
| Market / verdict-v3-smoke-20261221-192814 | Qwen3-8B Abliterated | 4 | 4 | 4 | 0 | 0 | 0.0% | 0.000 |
| ENPCS / benchmark-01 | MiST-8B | 10 | 10 | 10 | 0 | 2 | 20.0% | 0.111 |
| ENPCS / benchmark-01 | Qwen3-8B Abliterated | 10 | 7 | 7 | 3 | 2 | 20.0% | 0.148 |
| ENPCS / benchmark-02 | MiST-8B | 11 | 11 | 11 | 0 | 0 | 0.0% | 0.000 |
| ENPCS / benchmark-02 | Qwen3-8B Abliterated | 11 | 10 | 9 | 1 | 1 | 9.1% | 0.125 |
| ENPCS / benchmark-03 | MiST-8B | 11 | 10 | 0 | 1 | 8 | 72.7% | 0.637 |
| ENPCS / benchmark-03 | Qwen3-8B Abliterated | 11 | 10 | 0 | 1 | 7 | 63.6% | 0.412 |
| ENPCS / benchmark-04 | MiST-8B | 11 | 11 | 0 | 0 | 9 | 81.8% | 0.771 |
| ENPCS / benchmark-04 | Qwen3-8B Abliterated | 11 | 11 | 0 | 0 | 8 | 72.7% | 0.612 |

</details>

## Inference performance

NVIDIA RTX 3060 Laptop · 6 GiB VRAM · MiST-8B Q4_K_M · vLLM · 11 ENPCS windows

CUDA graphs with prefix reuse cut median latency **19.6%** and lifted throughput **21.5%** from the eager baseline with reuse off. Adding a second concurrent request saved **3.21 s per batch** but increased median wait **86.0%**.

| Configuration | Batch time | Median request | p95 request | Median output tok/s | Correct |
|---|---:|---:|---:|---:|---:|
| Eager, prefix reuse off | 176.76 s | 12.09 s | 36.64 s | 18.13 | 8/11 |
| Eager, prefix reuse on | 156.14 s | 10.99 s | 34.53 s | 19.48 | 7/11 |
| CUDA graphs, prefix reuse on | 138.83 s | **9.72 s** | **31.38 s** | **22.03** | 8/11 |
| CUDA graphs, concurrency two | **135.62 s** | 18.07 s | 40.38 s | 12.19 | 8/11 |
| CUDA graphs, explicit FlashAttention | 139.38 s | 9.75 s | 31.53 s | 21.96 | 8/11 |

<details>
<summary><strong>Time to first token, throughput, GPU memory and cached tokens</strong></summary>

Tokenizer preflight found that a 3,072-token context could not hold one ENPCS and three Market packets with the 512-token reserve. The largest required contexts were 3,266 and 3,684 tokens. We retained the evidence and used 4,096. The following vLLM runs used MiST on the same eleven ENPCS v1 windows.

| Configuration | Batch wall s | Median s | p95 s | TTFT p95 s | tok/s | Cached prompt tokens | Correct | GPU MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Prefix reuse off, eager | 176.76 | 12.09 | 36.64 | 20.79 | 18.13 | 0 | 8/11 | 6,053 |
| Prefix reuse on, eager | 156.14 | 10.99 | 34.53 | 18.70 | 19.48 | 2,688 | 7/11 | 6,055 |
| Prefix reuse on, CUDA graphs | 138.83 | 9.72 | 31.38 | 18.42 | 22.03 | 2,688 | 8/11 | 6,025 |
| CUDA graphs, concurrency and batch size 2 | 135.62 | 18.07 | 40.38 | 18.55 | 12.19 | 2,688 | 8/11 | 6,027 |
| CUDA graphs, explicit `FLASH_ATTN` | 139.38 | 9.75 | 31.53 | 18.52 | 21.96 | 2,688 | 8/11 | 6,025 |

TTFT measures time to the first visible token. Explicit FlashAttention lacked a separate non-FlashAttention control. Disabling prefix reuse leaves the KV cache active.

</details>

<details>
<summary><strong>Serving formulas, prefill, decode, queue, cache, temperature and power</strong></summary>

The per-request median uses the middle value, or the average of the middle pair. The p95 is the value at one-based rank ⌈0.95 × n⌉ after sorting available samples. For 11 timings p95 is the maximum. Missing measurements are excluded from latency samples. Failed calls can still have timing data.

| Quantity | Definition |
|---|---|
| Cold / warm | The model was unloaded / already loaded before the call. Unknown load state contributes to neither subgroup. |
| TTFT | Elapsed client time to the first visible token. The inference-only variant uses the inference start. |
| Visible TPOT | (Last visible time − first visible time) / (output tokens − 1) when there is more than one token |
| Effective tokens/s | Output tokens / inference seconds for each timed call, then median across available rates |
| Decode tokens/s | Output tokens / provider decode duration. This excludes prompt processing. |
| Requests/s | (Assigned − requests skipped after a stall) / batch wall seconds |
| Valid results/s | Valid responses / batch wall seconds |
| Batch totals | Counter changes during the run. Parallel requests overlap, so summed prefill, decode and queue times need not add up to wall time. |
| Memory and power | Host used bytes and sampled device-wide GPU MiB, temperature and watts. These are sampled peaks, not per-model allocations or energy totals. |
| Context headroom | Configured context − maximum prompt length − reserved output length |
| Relative change | 100 × (new / baseline − 1), using the unrounded values. Accuracy differences use percentage points. |

### ENPCS optimization measurements

Each run used the same 11 MiST windows. The [batch telemetry](src/noxalyt/serving/telemetry.py) captures the server-side counters. Peak KV occupancy below is the reported fraction multiplied by 100. Raw prefix lookup and hit counters are retained without inferring a hit rate from them.

| Configuration | Prefill sum s | Decode sum s | Queue sum s | p95 TPOT ms | Peak KV | Peak °C | Peak W | Valid/s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Prefix off | 88.47 | 86.41 | 1.30 | 31.0 | 65.2% | 73 | 80.2 | 0.0566 |
| Prefix on | 68.35 | 85.92 | 1.31 | 31.0 | 65.5% | 73 | 80.5 | 0.0640 |
| CUDA graphs | 67.32 | 69.71 | 1.29 | 25.3 | 71.1% | 69 | 80.7 | 0.0720 |
| Concurrency 2 | 71.35 | 162.25 | 12.95 | 102.8 | 99.3% | 70 | 80.2 | 0.0737 |
| Explicit FlashAttention | 67.63 | 69.97 | 1.29 | 25.4 | 71.1% | 71 | 80.3 | 0.0717 |

| Change | Wall time | Median latency | p95 latency | Effective tok/s | Prefill | Decode |
|---|---:|---:|---:|---:|---:|---:|
| Prefix off → Prefix on | -11.7% | -9.1% | -5.8% | +7.5% | -22.7% | -0.6% |
| Prefix on → CUDA graphs | -11.1% | -11.6% | -9.1% | +13.1% | -1.5% | -18.9% |
| Prefix off → CUDA graphs | -21.5% | -19.6% | -14.4% | +21.5% | -23.9% | -19.3% |
| CUDA graphs → Concurrency 2 | -2.3% | +86.0% | +28.7% | -44.7% | +6.0% | +132.7% |
| CUDA graphs → Explicit FlashAttention | +0.4% | +0.3% | +0.5% | -0.3% | +0.5% | +0.4% |

The concurrency-two run spent 12.95 aggregate seconds in the queue versus 1.29 for single-request CUDA graphs. Peak cache occupancy approached 99.3%. Raising concurrency increased valid results per second slightly while increasing latency per request. The measurements cannot establish the cause from occupancy alone.

</details>

<details>
<summary><strong>Context budget and all nine tokenizer checks</strong></summary>

Required context = longest prompt + 512 reserved output tokens. Negative headroom indicates overflow. Passing the tokenizer check still leaves GPU memory as a separate constraint.

| Report | Cases | Context | Max input | Reserve | Required | Headroom | Over budget |
|---|---:|---:|---:|---:|---:|---:|---:|
| enpcs-benchmark-04-4096-097.json | 11 | 4096 | 2754 | 512 | 3266 | 830 | 0 |
| enpcs-benchmark-04-4096.json | 11 | 4096 | 2754 | 512 | 3266 | 830 | 0 |
| enpcs-benchmark-04-base-4096.json | 11 | 4096 | 2754 | 512 | 3266 | 830 | 0 |
| enpcs-benchmark-04.json | 11 | 3072 | 2754 | 512 | 3266 | -194 | 1 |
| enpcs-v2-base-4096.json | 11 | 4096 | 2992 | 512 | 3504 | 592 | 0 |
| market-benchmark-02-4096-097.json | 45 | 4096 | 3172 | 512 | 3684 | 412 | 0 |
| market-benchmark-02-4096.json | 45 | 4096 | 3172 | 512 | 3684 | 412 | 0 |
| market-benchmark-02.json | 45 | 3072 | 3172 | 512 | 3684 | -612 | 3 |
| market-v2-base-4096.json | 45 | 4096 | 3182 | 512 | 3694 | 402 | 0 |

</details>

<details>
<summary><strong>Cold and warm request latency by run</strong></summary>

Each row has one cold request and at least one warm request. Request lengths vary, so the difference includes more than model load time. The [serving export](docs/results/performance.csv) includes runs without a cold sample.

| Run | Model | Cold s | Warm n | Warm median s | Warm p95 s |
|---|---|---:|---:|---:|---:|
| market/slm-mist-ollama-4096-01 | MiST-8B | 22.49 | 14 | 6.82 | 17.02 |
| ollama-mist-enpcs-4096-01 | MiST-8B | 11.22 | 10 | 6.22 | 17.52 |
| ollama-qwen3-abliterated-enpcs-v2-4096-01 | Qwen3-8B Abliterated | 13.23 | 10 | 7.24 | 17.57 |
| Pilot 20261220-234800 | Qwen3-8B Abliterated | 13.55 | 1 | 10.34 | 10.34 |
| Pilot 20261220-235000 | MiST-8B | 9.63 | 4 | 6.86 | 8.32 |
| Pilot 20261220-235000 | Qwen3-8B Abliterated | 10.91 | 4 | 7.85 | 9.32 |
| Market benchmark-01 | MiST-8B | 21.52 | 44 | 6.28 | 13.84 |
| Market benchmark-01 | Qwen3-8B Abliterated | 14.43 | 44 | 7.15 | 18.17 |
| Market benchmark-02 | MiST-8B | 18.65 | 44 | 6.54 | 29.90 |
| Market benchmark-02 | Qwen3-8B Abliterated | 15.80 | 44 | 7.01 | 26.83 |
| Market smoke-20261221-000419 | MiST-8B | 9.01 | 3 | 5.40 | 8.20 |
| Market smoke-20261221-000419 | Qwen3-8B Abliterated | 13.55 | 3 | 7.87 | 9.54 |
| Market verdict-v3-smoke-20261221-192814 | MiST-8B | 13.09 | 3 | 6.57 | 9.08 |
| Market verdict-v3-smoke-20261221-192814 | Qwen3-8B Abliterated | 14.41 | 3 | 8.13 | 9.93 |
| ENPCS benchmark-01 | MiST-8B | 16.49 | 9 | 7.54 | 13.06 |
| ENPCS benchmark-01 | Qwen3-8B Abliterated | 15.82 | 9 | 9.36 | 18.24 |
| ENPCS benchmark-02 | MiST-8B | 15.83 | 10 | 6.70 | 13.15 |
| ENPCS benchmark-02 | Qwen3-8B Abliterated | 15.07 | 10 | 7.49 | 18.57 |
| ENPCS benchmark-03 | MiST-8B | 18.01 | 10 | 6.32 | 17.33 |
| ENPCS benchmark-03 | Qwen3-8B Abliterated | 14.00 | 10 | 7.28 | 17.49 |
| ENPCS benchmark-04 | MiST-8B | 14.57 | 10 | 6.06 | 19.19 |
| ENPCS benchmark-04 | Qwen3-8B Abliterated | 13.11 | 10 | 7.37 | 22.26 |

</details>

## Retrieval and graph analysis

The local index holds **68 approved documents** in 68 chunks. FastEmbed produces 384-dimensional BGE vectors. Neo4j stores reference knowledge separately from observed entities and their evidence IDs.

| Mode | Passed | Mean latency | Mean provenance coverage | Recorded backend calls |
|---|---:|---:|---:|---:|
| None | 1/1 | 0.029 ms | 1.000 | 1 |
| Vector | 24/24 | 5.864 ms | 1.000 | 24 |
| Graph | 6/6 | 67.747 ms | 1.000 | 6 |
| Hybrid | 5/5 | 9.984 ms | 1.000 | 9 |

All **36** development checks passed. The modes received different queries. A provenance score of 1.000 means every required reference was present.

[![Knowledge Graph Explorer focused on the web application host](docs/diagrams/observed-graph.png)](docs/diagrams/observed-graph.png)

*The explorer shows 11 entities and 15 relationships around `web-app`. Graph Intelligence evaluates all observed relationships in scope.*

| Snapshot · 1 Jan 2027 UTC | Entities | Relationships | Rules matched | No match | Insufficient data | Findings |
|---|---:|---:|---:|---:|---:|---:|
| [20:58](docs/diagrams/graph-intelligence.png) | 5 | 6 | 2 | 4 | 3 | 8 |
| [21:30](docs/diagrams/observed-rules.png) | 24 | 45 | 7 | 1 | 1 | 25 |

<details>
<summary><strong>Graph findings, source composition and retrieval design</strong></summary>

[![Graph Intelligence evaluating nine rules on the expanded graph](docs/diagrams/observed-rules.png)](docs/diagrams/observed-rules.png)

At 20:58 a single `CONNECTED_TO` relationship carried seven evidence IDs. Its frequency fell below the rule threshold of two. Rarity alone cannot establish malicious intent. Multiple events can map to one relationship.

The evaluated [reference snapshot](data/knowledge/sources/) contains **68 approved documents and 68 chunks**. The local index records 27 CVEs, 15 CWEs, ten runbooks, nine OWASP entries, six MITRE ATT&CK entries and one synthetic threat-intelligence document. Selected references provide background. A CVE returned by a search does not establish that a monitored host is vulnerable.

- **Vector search.** Validation and redaction precede indexing. FastEmbed runs `BAAI/bge-small-en-v1.5` locally and produces 384-dimensional vectors. SQLite stores chunk text, provenance and float32 embeddings. NumPy ranks eligible chunks by cosine similarity.
- **Graph search.** Neo4j links documents, chunks and reference entities. The [telemetry projector](src/noxalyt/knowledge/projection.py) adds observed entities and relationships with evidence IDs, including accounts, hosts and IPs. DNS and process relationships require explicit telemetry. A model hypothesis cannot create an observed edge.
- **Hybrid retrieval.** The [service](src/noxalyt/retrieval/real.py) returns deduplicated passages and facts with provenance. A [query planner](src/noxalyt/knowledge/retrieval_plan.py) maps typed evidence to permitted topics. Mode `none` disables reference retrieval.
- **Graph Intelligence.** The [rule engine](src/noxalyt/graph_intelligence/engine.py) finds rare edges, unusual degree, bridge entities and temporal bursts. Security checks look for identity spread, multi-host authentication, privilege changes, DNS patterns and cross-boundary entities. Missing telemetry can leave a rule without enough evidence. A shared IP alone cannot prove password reuse.

[![Vector search and provenance sequence](docs/diagrams/vector-search.png)](docs/diagrams/vector-search.png)

</details>

## Verification

**258 distinct tests passed** across the shared suite (211), API suite (45) and two opt-in integrations (FastEmbed and Neo4j). TypeScript checks and the Vite production build passed.

**Response control.** The analyst approves an exact proposal. An administrator can execute it separately. Only `sandbox_noop` on `stub-sandbox` is allowed. The receipt confirms sandbox execution. No firewall, account or host changes occur.

<details>
<summary><strong>Security fixtures, control boundaries and approval sequence</strong></summary>

| Risk in the brief | Implemented control and remaining limit |
|---|---|
| Direct injection and jailbreaks | Fixed instructions, structured input and output, rejection of unexpected tool calls. No free-form model-selected action channel. |
| Indirect injection and retrieval poisoning | Allow-listed evidence fields, approved reference ingestion, redaction and separate provenance. Approval cannot guarantee a document is true. |
| Data leakage | Case-local aliases, bounded packets, hashed queries and redacted traces. Original records remain sensitive and require access control. |
| Insecure tools and excessive agency | Case-bound read-only gateway, role permissions, schema checks, budgets and timeouts. The model cannot select tools or execute a proposal. |
| Invalid output | Reject incomplete JSON, incompatible citations and invalid decision fields. Preserve verified evidence and record failure reasons. |
| Auditability | Save run configuration, findings, citations, tool outcomes, decisions and receipts. Avoid persisting unrestricted model or telemetry content in benchmark summaries. |

The [security fixtures](experiments/cases/security/README.md) define 18 attacks, 12 normal controls and ten action or execution boundary cases. A separate suite embeds ten hostile and six benign analyst questions in synthetic metadata because there is no free-form chat endpoint. These are fixture counts. The [synthetic security evaluator](src/noxalyt/slm/security_eval.py) compares raw synthetic metadata with the allow-listed projection. The fixed prompt and output validator stay enabled in both conditions. Dropping a marker before generation is evidence of filtering. It does not establish that the model understood the attack.

The [security matrix](docs/security-matrix.md) maps the controls to [agent](tests/test_agent_security.py), [retrieval](tests/test_retrieval_security.py) and [response](tests/test_response_security.py) tests. These include adversarial fixtures and simulated provider failures. Passing them establishes behavior at the tested boundaries. The saved results do not establish a live-model jailbreak success rate, production isolation or actual containment effectiveness.

The [policy](src/noxalyt/response/policy.py) validates the action, target, parameters, evidence references, rationale and risk. A decision binds to a canonical SHA-256 of the exact proposal. Changing the proposal invalidates that authorization. Rejection is terminal. Execution rechecks approval and policy, claims the operation atomically and uses the saved receipt to prevent duplicate execution.

Admins inherit analyst permissions, so one admin can perform both steps.

[![Approval, execution and audit receipt](docs/diagrams/approval.png)](docs/diagrams/approval.png)

</details>

<details>
<summary><strong>Test totals by area and all 41 modules</strong></summary>

| Area | Passed | Failed |
|---|---:|---:|
| Web ingestion, semantic detection, audit, replay and shadow feeds | 44 | 0 |
| Graph explorer, intelligence and graph storage | 24 | 0 |
| Knowledge, embeddings, retrieval and query planning | 29 | 0 |
| Agent workflow and read-only tools | 21 | 0 |
| Model verdicts, inference profiles and serving | 32 | 0 |
| Agent, retrieval, response and synthetic security checks | 23 | 0 |
| State, foundation and LLMOps | 15 | 0 |
| Pipeline and authentication rule | 25 | 0 |
| FastAPI endpoints, configuration and permissions | 45 | 0 |
| **Total** | **258** | **0** |

[Download the 258 test results](docs/test-results.csv). The default and optional columns show when each check ran.

| Module | Default passes | Optional passes | Total |
|---|---:|---:|---:|
| [tests/test_agent_security.py](tests/test_agent_security.py) | 7 | 0 | 7 |
| [tests/test_agents.py](tests/test_agents.py) | 9 | 0 | 9 |
| [tests/test_foundation.py](tests/test_foundation.py) | 5 | 0 | 5 |
| [tests/test_graph_explorer.py](tests/test_graph_explorer.py) | 10 | 0 | 10 |
| [tests/test_graph_intelligence.py](tests/test_graph_intelligence.py) | 9 | 0 | 9 |
| [tests/test_inference_profiles.py](tests/test_inference_profiles.py) | 13 | 0 | 13 |
| [tests/test_knowledge.py](tests/test_knowledge.py) | 10 | 0 | 10 |
| [tests/test_knowledge_graph.py](tests/test_knowledge_graph.py) | 4 | 1 | 5 |
| [tests/test_llmops.py](tests/test_llmops.py) | 7 | 0 | 7 |
| [tests/test_pipeline.py](tests/test_pipeline.py) | 4 | 0 | 4 |
| [tests/test_response_security.py](tests/test_response_security.py) | 7 | 0 | 7 |
| [tests/test_retrieval.py](tests/test_retrieval.py) | 6 | 0 | 6 |
| [tests/test_retrieval_eval.py](tests/test_retrieval_eval.py) | 3 | 0 | 3 |
| [tests/test_retrieval_plan.py](tests/test_retrieval_plan.py) | 3 | 0 | 3 |
| [tests/test_retrieval_security.py](tests/test_retrieval_security.py) | 4 | 0 | 4 |
| [tests/test_security_eval.py](tests/test_security_eval.py) | 5 | 0 | 5 |
| [tests/test_serving.py](tests/test_serving.py) | 7 | 0 | 7 |
| [tests/test_slm.py](tests/test_slm.py) | 12 | 0 | 12 |
| [tests/test_ssh_bruteforce.py](tests/test_ssh_bruteforce.py) | 21 | 0 | 21 |
| [tests/test_store_settings.py](tests/test_store_settings.py) | 3 | 0 | 3 |
| [tests/test_tools.py](tests/test_tools.py) | 12 | 0 | 12 |
| [tests/test_vector_index.py](tests/test_vector_index.py) | 6 | 1 | 7 |
| [tests/test_web_audit_v2.py](tests/test_web_audit_v2.py) | 12 | 0 | 12 |
| [tests/test_web_bursts.py](tests/test_web_bursts.py) | 5 | 0 | 5 |
| [tests/test_web_detection.py](tests/test_web_detection.py) | 6 | 0 | 6 |
| [tests/test_web_detection_eval.py](tests/test_web_detection_eval.py) | 2 | 0 | 2 |
| [tests/test_web_investigation.py](tests/test_web_investigation.py) | 2 | 0 | 2 |
| [tests/test_web_live.py](tests/test_web_live.py) | 5 | 0 | 5 |
| [tests/test_web_pipeline.py](tests/test_web_pipeline.py) | 3 | 0 | 3 |
| [tests/test_web_semantics.py](tests/test_web_semantics.py) | 8 | 0 | 8 |
| [tests/test_web_shadow.py](tests/test_web_shadow.py) | 1 | 0 | 1 |
| [apps/api/tests/test_agents_api.py](apps/api/tests/test_agents_api.py) | 4 | 0 | 4 |
| [apps/api/tests/test_analyst_api.py](apps/api/tests/test_analyst_api.py) | 7 | 0 | 7 |
| [apps/api/tests/test_catalog_api.py](apps/api/tests/test_catalog_api.py) | 4 | 0 | 4 |
| [apps/api/tests/test_config_api.py](apps/api/tests/test_config_api.py) | 6 | 0 | 6 |
| [apps/api/tests/test_foundation_api.py](apps/api/tests/test_foundation_api.py) | 3 | 0 | 3 |
| [apps/api/tests/test_knowledge_api.py](apps/api/tests/test_knowledge_api.py) | 5 | 0 | 5 |
| [apps/api/tests/test_llmops_api.py](apps/api/tests/test_llmops_api.py) | 4 | 0 | 4 |
| [apps/api/tests/test_response_api.py](apps/api/tests/test_response_api.py) | 5 | 0 | 5 |
| [apps/api/tests/test_retrieval_api.py](apps/api/tests/test_retrieval_api.py) | 1 | 0 | 1 |
| [apps/api/tests/test_serving_api.py](apps/api/tests/test_serving_api.py) | 6 | 0 | 6 |

The [test ledger](docs/test-results.csv) records each default and optional outcome. We ran the Neo4j integration in a disposable database because it replaces reference data.

</details>

**Open comparisons.** The study lacks an independent incident-level holdout, paired verdict scores across retrieval and agent modes, a live-model jailbreak rate, a matched FP16/INT8/INT4 sweep and a true KV-cache-off run.

## Reproduce the results

The archive covers **30 summaries, 42 model or rule rows and 708 assignments**. There were 490 routine or review verdicts, 93 abstentions and 125 failures or skips. Retries and repeated inputs prevent a meaningful pooled accuracy.

```bash
python3 docs/results/verify.py
```

This checks the classification matrix and 378 family rows from the exported CSVs. It requires only Python. The 30 pilot assignments lack family labels, leaving 678 assignments for that breakdown.

<details>
<summary><strong>Result files, hashes and failure counts</strong></summary>

The cutoff is 1 January 2027 at 20:47:54 UTC. We checked 30 saved benchmark summaries against their matching per-request results. A **row** is one model or rule baseline applied to one run. A **case assignment** is one attempt on one window, including failed or skipped attempts. There are 42 rows and 708 assignments. Windows recur across budgets, engines, prompts and retries. Adding the correct answers across them would overweight repeatedly measured cases.

| Record | What can be verified |
|---|---|
| [42 model and rule results](docs/benchmark-matrix.csv) | Class support, precision, recall, F1, confusion counts, abstentions, validation errors, correct verdicts, failure reasons and hashes |
| [708 assignments](docs/results/requests.csv) | Expected and returned verdicts, failure reason, numeric timings, token counts, uncited evidence counts, RAM and VRAM when recorded |
| [378 family results](docs/results/families.csv) | Per-family confusion counts and metrics. The same family can recur in multiple runs. Earlier rows with only exact matches were rescored. |
| [42 serving records](docs/results/performance.csv) | Cold and warm latency, throughput, batch wall time, GPU samples, prefill, decode, queue, cache and scheduler counters |
| [9 tokenizer checks](docs/results/preflight.csv) | Required context, output reserve, headroom and overflow counts |
| [4 claim reviews](docs/results/claim-review.csv) | Fully supported, partially supported and unsupported claims with worksheet hashes |
| [25 console sources](docs/source-counts.csv) | Reported event, alert and observation counts by source type and run |
| [36 retrieval cases](experiments/cases/retrieval/RESULTS.md) | Mode, scope, returned passages and facts, provenance coverage, latency and outcome |
| [258 software checks](docs/test-results.csv) | Test name, module, default outcome and separate integration run |

Join the benchmark files on `run` and `model`. The request row number is one-based within that pair. Names in the run path preserve the original storage location. Blank cells mean a field was unavailable or undefined. A measured zero remains zero. The request export excludes prompt content, raw responses, credentials, payloads and identifiers from the underlying incidents.

| Failure recorded | Assignments |
|---|---:|
| Truncated JSON | 32 |
| Schema validation | 28 |
| Skipped after an engine stall | 16 |
| HTTP 500 | 10 |
| Transport or protocol | 4 |
| Connection refused | 3 |
| No recorded reason | 32 |
| **Total** | **125** |

</details>

<details>
<summary><strong>Replay both web benchmarks and import results into LLMOps</strong></summary>

Start Ollama with MiST available and use the original four campaign captures. The following commands evaluate detection counts, rebuild both sets of model inputs and run MiST sequentially through Ollama. We verified that both rebuilt manifests and both label files match the archived inputs byte for byte. Use a fresh output location and avoid running another GPU benchmark at the same time.

```bash
python -m pip install -r requirements-telemetry.txt
export PYTHONPATH=src
out="data/local/benchmarks/replay-$(date -u +%Y%m%dT%H%M%SZ)"
for lab in market enpcs; do
  python -m noxalyt.detection.evaluation \
    --labels "experiments/cases/web-detection-blackbox/$lab.json" \
    --runs-dir data/local/web/runs --output "$out/$lab/detection.json" || break
  python "experiments/cases/slm-$lab-blackbox/build.py" \
    --output-dir "$out/$lab/input" || break
  python -m noxalyt.slm.benchmark \
    --manifest "$out/$lab/input/manifest.json" --labels "$out/$lab/input/labels.json" \
    --split "$lab-blackbox-replay" \
    --profile experiments/inference/profiles/mist-ollama-4096.json \
    --output-dir "$out/$lab/mist" || break
done
python -m noxalyt.llmops.ingest --database data/local/cases.sqlite3 --root "$out" --dry-run
```

The dry run previews the registry import. Remove `--dry-run` to save it. Compare the manifest and labels digests with the [benchmark matrix](docs/benchmark-matrix.csv). On a checkout without private captures, use the [public pilot](experiments/cases/slm-pilot/README.md) and the [pilot instructions](docs/slm-investigation.md).

</details>

<details>
<summary><strong>Run software tests and offline retrieval checks</strong></summary>

```bash
PYTHONPATH=src python -m unittest discover -s tests
python -m unittest discover -s apps/api/tests
npm --prefix apps/web run build
```

For a non-destructive retrieval check after caching the embedding model, build a separate index with the in-memory graph backend.

```bash
trial=$(mktemp -d)
PYTHONPATH=src python -m noxalyt.knowledge.retrieval_eval \
  --graph-backend memory --local-files-only --index "$trial/index.sqlite3" \
  --output-json "$trial/results.json" --output-md "$trial/results.md"
```

The offline evaluation reproduced 36/36 passes with mean provenance coverage 1.000. The latency table uses the archived Neo4j evaluation. [Optional integration commands](docs/retrieval.md#verification-commands)

</details>

<details>
<summary><strong>Five-minute demo</strong></summary>

| Time | What to show |
|---|---|
| 0:00–0:35 | Open the ENPCS attacked capture. Explain why 325 events produced 15 alerts and why session coverage is partial. |
| 0:35–1:20 | Inspect an overlapping purchase pair and compare the recorded balances with the expected debit. |
| 1:20–2:00 | Switch to Market. Show the cross-owner reads, then contrast an alert with a lower-confidence observation. |
| 2:00–2:45 | Open a web investigation. Trace an evidence ID, compare model advice with a verified fact and inspect a graph relationship. |
| 2:45–3:30 | Review the exact sandbox proposal, approve it, execute separately and inspect the receipt. |
| 3:30–4:25 | After importing the benchmarks, inspect the two black-box summaries in LLMOps. Explain a schema rejection and a missed review window. |
| 4:25–5:00 | Show why the fastest batch gave a longer analyst wait. Close with the limits of the replay results. |

</details>

[Back to top](#noxalyt)
