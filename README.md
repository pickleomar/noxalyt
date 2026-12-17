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
