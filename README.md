# noxalyt
Intelligent SOC assistant using SLMs, hybrid retrieval, knowledge graphs, and agent workflows for evidence-based incident investigation and human-approved response.


Process saved SSH captures into events, alerts, an evidence-ID mapping and investigation findings:

```sh
python3 pipeline.py ssh
```

Outputs are written to `data/samples/`. See [the SSH runbook](labs/ssh/README.md)
for inputs, identity rules and live-collection limitations.
