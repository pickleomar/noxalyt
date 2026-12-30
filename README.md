# noxalyt
Intelligent SOC assistant using SLMs, hybrid retrieval, knowledge graphs, and agent workflows for evidence-based incident investigation and human-approved response.


## Repository layout

| Directory | Responsibility |
|---|---|
| `src/noxalyt/` | Shared Python logic for ingestion, detection and deterministic investigation. |
| `apps/` | The analyst API and dashboard. |
| `labs/` | The monitored SSH and Market services, Compose files, launch scripts and lab runbooks. |
| `data/` | Reviewed fixtures, local runs and dataset conventions. |
| `experiments/` | Scenario definitions and expected results for evaluation. |
| `docs/` | Architecture, diagrams, implementation plans and archived handoffs. |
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
python -m pip install -r apps/api/requirements.txt
npm --prefix apps/web ci
npm --prefix apps/web run build
python pipeline.py ssh
python -m uvicorn apps.api.main:create_app --factory --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001>. Select an alert, open a case, and click an
entry in the evidence timeline to see its verified raw log line. The Cases
tab lists saved cases. The console is a localhost tool without authentication.

The API loads the pipeline batch when it starts. Restart it after generating
a new batch. Set `NOXALYT_DATA_DIR` to use a different pipeline output directory.
Case snapshots live in `data/local/cases.sqlite3` by default, or at the path
specified by `NOXALYT_CASE_DB`. Preserve the original raw captures to keep
evidence available. To work on the frontend, keep the API running and use
`npm --prefix apps/web run dev`.

To run the API integration tests, install `apps/api/requirements-test.txt`
and run `python -m unittest discover -s apps/api/tests`.

For the Phase 1 contracts, walking-skeleton endpoints, state schema, and
environment notes, see [Phase 1 foundation](docs/phase-1-foundation.md).

For the Phase 3 stateful workflow, checkpoint/resume behavior, and LangGraph
dependency decision, see [Phase 3 workflow](docs/phase-3-workflow.md).

For the Phase 3.2 read-only tool gateway, permissions, budgets, and redacted
traces, see [Phase 3 agents and tool gateway](docs/agents.md).

For local model setup, versioned model/prompt/serving configuration IDs, and
the paired 8B pilot, see [SLM investigation and evaluation](docs/slm-investigation.md).

## Optional vLLM feasibility check

The analyst console and benchmark use Ollama. Run this independent inference
server to test vLLM on Linux x86_64 with an NVIDIA GPU and a driver compatible
with the CUDA 12.9 build. Use [uv](https://docs.astral.sh/uv/getting-started/installation/)
from the repository root. Each checkout gets its own ignored `.venv-vllm/`.
The GPU packages require several GB of downloads.

```sh
nvidia-smi
uv venv --python 3.14 .venv-vllm
uv pip install --python .venv-vllm/bin/python --torch-backend=cu129 -r requirements-vllm.txt
uv pip check --python .venv-vllm/bin/python
.venv-vllm/bin/vllm --version
.venv-vllm/bin/python -c 'import torch; print(torch.version.cuda, torch.cuda.get_device_name(0))'
```

Start a small test model on localhost. The first launch downloads its weights
from Hugging Face. The model and memory settings are for a startup check.

```sh
.venv-vllm/bin/vllm serve Qwen/Qwen2.5-0.5B-Instruct \
  --host 127.0.0.1 --port 8002 --dtype half --max-model-len 2048 \
  --gpu-memory-utilization 0.70 --max-num-seqs 1 --enforce-eager
```

Once startup completes, run this in another terminal and check
`choices[0].message.content` for a generated reply. Stop the server with Ctrl+C.

```sh
curl -fsS http://127.0.0.1:8002/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"Qwen/Qwen2.5-0.5B-Instruct","messages":[{"role":"user","content":"Reply with OK."}],"temperature":0,"max_tokens":16}'
```
