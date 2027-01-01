# Noxalyt

Local SOC investigation with small language models, hybrid retrieval, knowledge graphs, and human-approved response.

## Repository layout

| Directory | Responsibility |
|---|---|
| `src/noxalyt/` | Shared Python logic for ingestion, detection and deterministic investigation. |
| `apps/` | The analyst API and dashboard. |
| `labs/` | The monitored SSH and Market services, Compose files, launch scripts and lab runbooks. |
| `data/` | Reviewed fixtures, local runs and dataset conventions. |
| `experiments/` | Scenario definitions and expected results for evaluation. |
| `docs/` | Architecture, diagrams and technical guides. |
| `tests/` | Tests for the shared Python pipeline. Analyst API tests live with the API. |

`pipeline.py` is the repository command-line entry point. The implementation
lives in `src/noxalyt/`. Read the [architecture guide](docs/architecture.md)
for the relationship between the lab, evidence pipeline and analyst console.

Process saved SSH captures into events, alerts, an evidence-ID mapping and investigation findings:

```sh
python3 pipeline.py ssh
```

The bundled SSH fixture writes to `data/samples/ssh/normalized/`. See [the SSH runbook](labs/ssh/README.md)
for inputs, identity rules and live-collection limitations.

Normalize the latest web capture into events and raw evidence references:

```sh
python3 pipeline.py web
```

Use `python3 pipeline.py web --generate` to generate ordinary traffic against
the running web lab first. See the [data layout](data/README.md) and
[web runbook](labs/web/README.md).

## Run the local analyst console

From the repository root, with Python 3.10+ and Node.js 22.12+ (or 20.19+):

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r apps/api/requirements.txt -r requirements-retrieval.txt
cp .env.example .env
npm --prefix apps/web ci
npm --prefix apps/web run build
.venv/bin/python -m apps.api --check
.venv/bin/python -m apps.api
```

Root `.env` is the single configuration source for the API and the local Neo4j
Compose deployment; existing shell environment variables override it. The
normal launcher loads `.env`, runs from the repository root, validates paths
and startup wiring, then serves the API and built console. `.env.example`
contains host/port, data root, inference profile, retrieval, Neo4j, and auth
settings. `.env` is ignored by git. For an informational startup check without
starting the server, run `.venv/bin/python -m apps.api --check`.

`.env.example` enables the local retrieval backend and expects the ignored
vector index at `data/local/knowledge/index.sqlite3` plus the cached local
embedding model. On a fresh checkout, build them once with the retrieval
evaluation command in [retrieval docs](docs/retrieval.md) (or set
`NOXALYT_RETRIEVAL_BACKEND=fake` in `.env` for a minimal launch). The default
`.env` also expects Neo4j to be started separately for graph workspaces; a
missing Neo4j returns `503` on graph routes without blocking Cases or LLMOps.

Open <http://127.0.0.1:8001>. The console has five top-level workspaces:

| Workspace | Route | Capabilities |
| --- | --- | --- |
| **Cases** | `/`, `/alerts`, `/observations`, `/cases` | Multi-lab source selector and coverage/status overview, queue, alert/case review, verified evidence drawer, SLM investigation, workflow runs, proposals, approval/rejection, allow-listed execution receipts, case audit. |
| **Knowledge Graph** | `/knowledge` | Read-only global search, type/time/property filters, multi-directional and multi-hop expansion, Cytoscape.js graph with table/adjacency fallback, connected entities, and stable-ID provenance inspection. |
| **Graph Intelligence** | `/graph-intelligence` | Deterministic versioned structural and security rules over observed graph evidence, with rule statuses, findings, relationships, counts, fixed parameters, reasoning, and links into the explorer. No LLM-generated detections or automatic actions. |
| **LLMOps & Audit** | `/llmops` | Read-only run registry, configuration versions, run detail/trace projections, and global audit events. |
| **Inference** | `/serving` | Active local inference profile metadata and metadata-only health probe, allow-listed profile listing, and admin-only runtime switch/reset with audit records. |

The operator starts and stops Ollama or vLLM separately; Noxalyt does not
manage model processes. Root `.env` sets the startup profile
(`NOXALYT_SERVING_PROFILE`, usually
`experiments/inference/profiles/mist-ollama-4096.json`) and the allow-listed
profiles directory (`NOXALYT_SERVING_PROFILES_DIR`). In the **Inference**
workspace an admin can switch to another allow-listed JSON profile or reset to
the `.env` default; new workflow and SLM runs snapshot the active profile, and
paused workflow checkpoints resume only with their original profile
fingerprint. See [serving profiles](docs/serving-profiles.md).

Select an alert, open a case, and click an entry in the evidence timeline to
see its verified raw log line. Local development works without
`NOXALYT_AUTH_TOKENS`. For authenticated runs, configure opaque bearer tokens
and `viewer`/`analyst`/`admin` roles in `.env` as documented in
[API and RBAC](docs/api.md). The console obtains the session from
`/api/session`, stores the bearer token only in tab `sessionStorage`, and
reflects `viewer`/`analyst`/`admin` permissions in its controls.

The multi-lab catalog discovers sources under `NOXALYT_DATA_ROOT` (`data` by
default): `samples/ssh/normalized`, prepared `local/ssh/runs/*/normalized`,
and Market web/ENPCS run directories under `local/web/runs/*`. Raw-only and
normalized-only runs are listed as unprocessed until detection/review
preparation exists; detection-only runs are labeled and zero-alert sources
show coverage warnings when telemetry is insufficient. The Cases workspace
scopes alerts, observations, details, evidence, and saved cases by source;
legacy single-directory `NOXALYT_DATA_DIR` batches remain compatible and use
the original response shapes. Original raw captures must stay available under
`NOXALYT_EVIDENCE_ROOT` (repository root by default) for evidence verification.
Case snapshots and runtime settings live in `data/local/cases.sqlite3` by
default, or at `NOXALYT_CASE_DB`. To work on the frontend, keep the API running
and use `npm --prefix apps/web run dev`.

### Knowledge graph backend and projection

Knowledge Graph Explorer and Graph Intelligence use the existing Neo4j
container/database in-process. Configure connection settings in root `.env`
with `NOXALYT_NEO4J_URI`, `NOXALYT_NEO4J_USER`, `NOXALYT_NEO4J_PASSWORD`, and
`NOXALYT_NEO4J_DATABASE`; the local defaults target
`bolt://127.0.0.1:17687`. The same `.env` configures Compose:

```sh
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d
```

If Neo4j is unavailable, graph API routes return `503` while the Cases and
LLMOps workspaces remain usable.

Observed normalized telemetry is projected with the local CLI (read-only APIs
do not write graph state):

```sh
PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.projection \
  --case-id capture:ssh-samples --json \
  data/samples/ssh/normalized/ssh-events.jsonl
```

Use `--dry-run` for a count-only check. The current projector emits
allow-listed `Account`, `Host`, and `IP` entities plus authentication and
connection relationships with evidence IDs and provenance; it does not copy raw
log lines, payloads, credentials, or tokens. See
[Knowledge Graph Explorer and schema](docs/knowledge-graph.md) and
[Graph Intelligence rules](docs/graph-intelligence.md).

## Testing

Run the core and API test suites from the repository root:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
.venv/bin/python -m unittest discover -s apps/api/tests
```

Install `apps/api/requirements-test.txt` for the API test dependencies.

## Documentation

- [Architecture](docs/architecture.md)
- [API and RBAC](docs/api.md)
- [Retrieval and knowledge](docs/retrieval.md)
- [Knowledge Graph Explorer](docs/knowledge-graph.md)
- [Graph Intelligence](docs/graph-intelligence.md)
- [Stateful workflow](docs/phase-3-workflow.md)
- [Agents and tool gateway](docs/agents.md)
- [SLM investigation and evaluation](docs/slm-investigation.md)
- [Serving profiles](docs/serving-profiles.md)
- [Inference optimization](docs/phase-3.4-inference-optimization.md)
- [LLMOps registry and audit](docs/llmops.md)
- [Security evaluation matrix](docs/security-matrix.md)
- [Final technical report](docs/final-report.md)

## vLLM serving

The console and benchmark default to Ollama. See [serving profiles](docs/serving-profiles.md)
for provider selection, runtime switching, token checks and concurrent measurement.
After starting a local vLLM server, select an allow-listed vLLM profile in the
**Inference** workspace (or set it as `NOXALYT_SERVING_PROFILE` in `.env` for
the startup/reset default). vLLM requires Linux x86_64 with an NVIDIA GPU and a
driver compatible with the CUDA 12.9 build. Use
[uv](https://docs.astral.sh/uv/getting-started/installation/) from the
repository root. Each checkout gets its own ignored `.venv-vllm/`.

```sh
nvidia-smi
uv venv --python 3.14 .venv-vllm
uv pip install --python .venv-vllm/bin/python --torch-backend=cu129 -r requirements-vllm.txt
uv pip check --python .venv-vllm/bin/python
.venv-vllm/bin/vllm --version
.venv-vllm/bin/python -c 'import torch; print(torch.version.cuda, torch.cuda.get_device_name(0))'
```

For the matched 4096 profile, supply an existing compatible MiST GGUF file
at `~/models/vllm/mist-8b.gguf` and verify packet budgets with
`experiments/inference/preflight.py`. Start the service separately if needed.

```sh
.venv-vllm/bin/vllm serve ~/models/vllm/mist-8b.gguf \
  --served-model-name mist-8b --host 127.0.0.1 --port 8002 \
  --max-model-len 4096 --max-num-batched-tokens 512 \
  --max-num-seqs 1 --gpu-memory-utilization 0.96 --enforce-eager
```

On a 6 GiB GPU, `0.94` leaves only 0.47 GiB for KV cache, below the
0.56 GiB required for a 4096-token context. `0.97` with 1024 batched tokens
started but ran out of GPU memory on the first chat completion; `0.96` with
512 batched tokens leaves runtime headroom and passes the 4096 preflight for
both reference benchmarks.

The 3072 profiles are diagnostic only: tokenizer preflight found benchmark
packets that require up to 3684 tokens including the 512-token output reserve.
Do not truncate evidence to fit 3072.
