# Knowledge graph (Neo4j) local deployment

`deploy/knowledge/` contains the local Neo4j Compose deployment for the Phase 2
knowledge graph. It is a separate logical store from operational evidence, case
state, the vector index, and audit/experiment records.

## Start and stop

From the repository root, copy the root example once and use it for both the
API and Compose:

```sh
cp .env.example .env
docker compose --env-file .env -f deploy/knowledge/compose.yaml up -d
docker compose --env-file .env -f deploy/knowledge/compose.yaml ps
docker compose --env-file .env -f deploy/knowledge/compose.yaml down
```

The default ports bind to loopback only:

- Bolt: `bolt://127.0.0.1:17687`
- Browser/HTTP: `http://127.0.0.1:17474`

Override ports, heap, or credentials once in the root `.env`
(`NOXALYT_NEO4J_*`). The API reads the same `NOXALYT_NEO4J_PASSWORD` and
`NOXALYT_NEO4J_URI` values. The default development password is for local use
only; do not expose this service outside localhost.

The named Docker volumes keep graph data between restarts. Use
`docker compose -f deploy/knowledge/compose.yaml down -v` only when you intend
to remove local graph data.

## Python smoke check and ingestion

Install retrieval dependencies from the repository root:

```sh
.venv/bin/python -m pip install -r requirements-retrieval.txt
```

Run the optional Neo4j integration test:

```sh
NOXALYT_TEST_NEO4J_URI=bolt://127.0.0.1:17687 \
NOXALYT_TEST_NEO4J_USER=neo4j \
NOXALYT_TEST_NEO4J_PASSWORD=noxalyt-local-dev \
.venv/bin/python -m unittest tests.test_knowledge_graph.Neo4jIntegrationTests -v
```

The Python graph adapter is in `src/noxalyt/knowledge/graph.py`. It validates
approved knowledge and observed entities, enforces evidence provenance on
relationships, and exposes read-only scoped graph queries through
`Neo4jKnowledgeGraph.query_facts()`.
