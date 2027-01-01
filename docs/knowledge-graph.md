# Knowledge Graph Explorer and observed graph schema

**Status:** The read-only Knowledge Graph Explorer service, API routes, observed
schema extension, normalized-event projection, and analyst-console workspace
are implemented. The existing Neo4j container is the backend; exploration runs
in-process with no separate network service or container.

## 1. Scope and boundaries

The Knowledge Graph Explorer is a distinct read-only capability. It does not
depend on LangGraph workflows, SLM investigations, or the LLMOps registry, and
it never mutates graph state through the API.

- Inputs are reference knowledge from the approved corpus and observed
  entities/relationships produced by the allow-listed telemetry projector.
- Model hypotheses, raw telemetry payloads, credentials, tokens, SQL text,
  request bodies, file contents, and raw queries are not stored or returned.
- Every query is parameterized, bounded by snapshot/node/edge/depth/timeout
  limits, and accepts no client-supplied Cypher.
- When Neo4j is unavailable, graph routes return `503` without exposing driver
  details. Graph requests lazily obtain the shared Neo4j driver.
- The graph remains separate from SQLite case/audit state and from vector
  retrieval. The existing Neo4j container may contain reference knowledge and
  observed captures in the same database; `scope` separates them.

Neo4j configuration is environment-driven:

```sh
export NOXALYT_NEO4J_URI=bolt://127.0.0.1:17687
export NOXALYT_NEO4J_USER=neo4j
export NOXALYT_NEO4J_PASSWORD=noxalyt-local-dev
export NOXALYT_NEO4J_DATABASE=neo4j
```

The local development defaults match the repository's Neo4j container.

## 2. Schema and stable IDs

### Reference knowledge

Reference ingestion keeps the existing corpus model: `Document` nodes plus
allow-listed reference entity labels `Runbook`, `Technique`, `Weakness`,
`Vulnerability`, `ThreatIntel`, and `Guidance` (OWASP guidance). Reference
relationships include
`DESCRIBES`, `REFERENCES`, and `HAS_CHUNK`. Explorer snapshots exclude `Chunk`
nodes and `HAS_CHUNK` edges so exploration focuses on reference entities and
documents rather than retrieval chunks.

### Observed graph extension

`Neo4jKnowledgeGraph.ensure_schema()` keeps the existing constraints and adds
allow-listed observed labels and indexes. Observed entities are stored as
`ObservedEntity` nodes with one additional concrete label:

```text
Account, User, Host, Process, IP, Domain, File, Service, Alert, Evidence,
Role, Privilege
```

Allow-listed observed relationship types:

```text
CONNECTED_TO, AUTHENTICATED_AS, AUTHENTICATED_ON, FAILED_AUTHENTICATION,
ACCESSED, USED, EXECUTED, SPAWNED, RESOLVED_TO, HOSTED_ON, HAS_ROLE,
ASSIGNED_ROLE, GRANTS, COMMUNICATED_WITH, TRIGGERED, OBSERVED_ON,
RELATED_TO, HAS_EVIDENCE
```

Observed entities and relationships require:

- a stable identifier and at least one valid evidence ID;
- UTC timestamps with an explicit offset, normalized to `Z`;
- allow-listed scalar or flat-list properties (bounded keys/values/items);
- secret-like values rejected by redaction checks.

Public IDs are deterministic and never expose Neo4j `elementId` values:

| Object | Public ID |
| --- | --- |
| Observed entity | `observed:<entity_key>` |
| Reference document | `document:<document_id>` |
| Reference entity | `reference:<entity_id>` |
| Observed/reference relationship | `rel_<sha256-prefix>` (stored on new edges; deterministic fallback when absent) |

Observed entity merges use `entity_key`; observed relationship identity uses
`(case_id, source_key, relationship_type, target_key)`. Reference ingestion is
idempotent by `document_id`, `chunk_id`, and reference-entity ID.

## 3. Telemetry projection

Normalized SSH and web event JSONL files are projected by the local CLI-only
command under `src/noxalyt/knowledge/projection.py`:

```sh
PYTHONPATH=src .venv/bin/python -m noxalyt.knowledge.projection \
  --case-id capture:ssh-samples --json \
  data/samples/ssh/normalized/ssh-events.jsonl
```

Use `--dry-run` to inspect entity/relationship counts without writing to Neo4j.
Options also include `--neo4j-uri`, `--neo4j-user`, `--neo4j-password`, and
`--neo4j-database`.

Current projection coverage from normalized telemetry:

- entities: `Account` (`account:`), `Host` (`host:`), `IP` (`ip:`),
  `Role` (`role:`), `Privilege` (`privilege:`), `Domain` (`domain:`), and
  `Process` (`process:`);
- relationships: `CONNECTED_TO`, `AUTHENTICATED_ON`, `AUTHENTICATED_AS`, and
  `FAILED_AUTHENTICATION` from SSH/web authentication fields and outcomes;
  `ASSIGNED_ROLE`/`GRANTS` from validated `token_role`/`role` and explicit
  section/privilege events; and `COMMUNICATED_WITH`/`RESOLVED_TO`/`EXECUTED`/
  `OBSERVED_ON`/`SPAWNED` from genuine normalized DNS resolver and process
  telemetry;
- provenance: normalized event IDs, raw source references, UTC first/last seen,
  service/event-type/outcome properties, and event counts.

Role and privilege values are regex-validated and only validated allow-listed
JWT algorithm metadata (`token_alg`, `expected_alg`, `alg_mismatch`) is copied
to Role properties. DNS answers are projected only from explicit DNS events
and bounded to 16 IP answers per event; HTTP `fetch_request.target_host` is
never treated as DNS telemetry. Process paths are reduced to a safe process
name with optional PID. The projector skips events without valid evidence IDs
and never copies raw log lines, payload bodies, credentials, tokens, SQL, file
contents, or flags. When explicit DNS/process or role/privilege telemetry is
absent, Graph Intelligence reports the gap honestly rather than filling it
synthetically; fresh captures are required for newly instrumented fields, and
archived raw logs are never edited. Multi-host evidence remains limited to
what explicit events establish.

## 4. Read-only API

All routes require `viewer` role when authentication is enabled. Query limits
are capped; malformed filters, invalid timestamps, out-of-range depths, and
unknown fields return `422`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/knowledge/types` | Entity/relationship type counts and snapshot total for a scope. |
| `GET` | `/api/knowledge/entities` | Search entities by text, entity type, scope, case, property filters, and time window. |
| `GET` | `/api/knowledge/entities/{entity_id}` | Entity detail with incident relationships and degrees. |
| `GET` | `/api/knowledge/entities/{entity_id}/relationships` | Direction/type/property/time-filtered incident relationships. |
| `GET` | `/api/knowledge/relationships/{relationship_id}` | Relationship detail and endpoint provenance. |
| `POST` | `/api/knowledge/expand` | Bounded multi-root, multi-hop expansion. |
| `GET` | `/api/knowledge/connected` | Connected-entity discovery ranked by incident relationship degree. |

Common parameters and bounds:

- `scope`: `all` (default), `observed`, or `reference`;
- search `q`: up to 200 characters, ranked exact/prefix/contains;
- entity/relationship type filters: repeated query parameters;
- property filters: repeated `property=key:value` pairs, at most 12; matching is
  case-insensitive scalar equality (flat-list membership supported);
- `from`/`to`: ISO timestamps with UTC offset; entity/relationship windows use
  overlap semantics and undated objects do not match explicit windows;
- search: `limit` 1–200; entity relationships `limit`/`relationship_limit`
  1–500; connected `limit` 1–100; expand depth 1–3, roots 1–50, `max_nodes`
  1–500, `max_edges` 1–1000.

`POST /api/knowledge/expand` accepts:

```json
{
  "entity_ids": ["observed:account:reg-user"],
  "depth": 1,
  "direction": "both",
  "scope": "observed",
  "relationship_types": ["AUTHENTICATED_ON"],
  "entity_types": ["Host"],
  "properties": {"outcome": "success"},
  "entity_properties": {"service": "ssh"},
  "from": "2026-12-04T00:00:00Z",
  "to": "2026-12-05T00:00:00Z",
  "max_nodes": 100,
  "max_edges": 200
}
```

Expansion returns `roots`, `depth`, `direction`, `scope`, sorted `nodes` and
`relationships`, `counts`, and `truncated`. Snapshot reads are bounded at 5,000
nodes and 10,000 relationships by default; if a snapshot limit is reached,
`truncated` is surfaced to the UI and to Graph Intelligence warnings.

Errors:

| Status | When |
| --- | --- |
| `401`/`403` | Authentication or role check fails. |
| `404` | Entity or relationship is not present in the selected scope/snapshot. |
| `422` | Invalid scope, filters, timestamp, direction, depth, unknown field, or limit. |
| `503` | Neo4j is unavailable or unreadable. |

## 5. Analyst-console integration

`/knowledge` is the Knowledge Graph workspace. It uses a three-pane layout:

- **Search & filters:** global text search, scope, time window, entity types,
  relationship types, property `key:value` filters, depth, direction, reset.
- **Graph canvas:** Cytoscape.js (`cytoscape` 3.35.1) renders entities and
  relationships with type colors, selection, drag, zoom/pan, and double-tap
  expand. A table/adjacency fallback remains available if the canvas fails or
  when a tabular view is preferred.
- **Connected-entity discovery:** ranked entities with degree counts and
  one-click exploration.
- **Inspector:** stable ID, entity/relationship type, scope, property and
  provenance metadata, evidence IDs, source references, case IDs, and incident
  relationships. Entity and relationship selections update from one another.

Query deep links are supported for cross-view navigation:

```text
/knowledge?scope=observed&q=reg-user
/knowledge?scope=observed&entity=observed%3Aaccount%3Areg-user
/knowledge?scope=observed&relationship=rel_...
```

Graph Intelligence finding relationships link into `/knowledge` with the
relationship ID and scope selected. Case reviews link to observed graph
exploration and Graph Intelligence.

Auth tokens are kept in the browser tab's `sessionStorage`
(`noxalyt.auth.token`) and sent only as `Authorization: Bearer` headers. The
console fetch wrapper reads the current token on each request; tokens never
appear in URLs or rendered pages. The console obtains actor, role, and
permissions from `/api/session` and gates controls accordingly.

## 6. Verification

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_graph_explorer -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest apps.api.tests.test_knowledge_api -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests -v
npm --prefix apps/web run build
```

Coverage includes stable IDs and provenance, unsafe observed field rejection,
search/filter/pagination, entity/relationship detail, multi-directional and
multi-hop expansion with bounds, connected-entity ranking, normalized projection
on fixture events, stable graph snapshot fallback, viewer auth, API validation,
`503` error redaction, and SPA route coverage. Headless browser checks exercised
`/knowledge` search, merge expansion, scope switching, graph canvas rendering,
table fallback, and Graph Intelligence relationship deep links against the
local sample observed capture.

Local full-suite results: core suite 211 tests OK (`skipped=2`), API suite 45
tests OK, focused graph explorer + intelligence + knowledge API suite 22 tests
OK; focused state/catalog/serving/config suite 19 tests OK.

## 7. Scope limits

- Neo4j Community supports one database; the local volume holds both reference
  knowledge and the observed sample projection `capture:ssh-samples`.
- Observed projection emits `Account`, `Host`, `IP`, `Role`, `Privilege`,
  `Domain`, and `Process` entities with the relationships listed above, but
  Role/Privilege and DNS/Process require explicit allow-listed normalized
  telemetry. The bundled sample has limited observed entities, so Graph
  Intelligence still reports gaps/no-match rather than inferring values from
  HTTP fetch targets or adding synthetic evidence. Multi-host evidence remains
  limited to explicit normalized events.
- The API is read-only. Projection and corpus ingestion are operator CLI
  commands; there is no browser write path for graph content.
- The explorer reads bounded snapshots, not arbitrary unbounded Cypher. Very
  large graphs report truncation rather than silently claiming completeness.
- Local bearer-token auth is suitable for this localhost console, not a
  production SSO/IAM boundary.
