# Retrieval development evaluation cases

`cases.json` contains safe development queries for the Phase 2 four-mode
`RetrievalService`. The cases exercise:

- `none`, `vector`, `graph`, and `hybrid` modes;
- expected document IDs and graph fact objects;
- scope filtering and unavailable-scope no-result behavior;
- provenance/citation coverage;
- explicit no-result behavior (`limit: 0`, empty query, unavailable scope);
- deterministic limit/call accounting.

These are synthetic development cases over approved repository knowledge
snapshots. They are not held-out ENPCS or Market-lab labels and must never be
used as expected-answer sources for model evaluation. Unknown-label and held-out
answers stay outside this directory.

Run the evaluator with the retrieval virtual environment:

```sh
.venv/bin/python -m noxalyt.knowledge.retrieval_eval \
  --graph-backend neo4j \
  --neo4j-uri bolt://127.0.0.1:17687 \
  --neo4j-user neo4j \
  --neo4j-password noxalyt-local-dev
```

Omit `--graph-backend neo4j` to use the deterministic in-memory graph adapter
without Docker. The command rebuilds the local vector index at
`data/local/knowledge/index.sqlite3`, writes `results.json`, and writes
`RESULTS.md`. Use `--local-files-only` after the embedding model cache has been
pre-warmed for offline operation.

The first run caches `BAAI/bge-small-en-v1.5` under
`data/local/knowledge/model-cache/` (ignored by git).
