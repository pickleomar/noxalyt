# Graph Intelligence: deterministic structural and security rules

**Status:** The Graph Intelligence service, versioned rule catalog, read-only
API routes, and `/graph-intelligence` console view are implemented over the
actual observed/reference Neo4j schema.

## 1. Scope and guarantees

Graph Intelligence is separate from basic Knowledge Graph exploration and from
LangGraph/SLM investigation. It evaluates explicit, versioned deterministic
rules over the bounded graph snapshot. It does **not**:

- call an LLM to generate detections;
- use black-box anomaly scores as findings;
- execute response actions or approve proposals;
- evaluate reference documents or model hypotheses as security evidence;
- accept client-supplied Cypher or arbitrary rule parameters.

Every matched finding exposes the rule ID/version/title/category, deterministic
finding ID, scope/window, fixed parameters, counts, reasoning, evidence IDs,
source references, case IDs, entity summaries, and relationship summaries.

## 2. Evaluation model

- **Default scope:** `observed`. `reference` and `all` are available for
  structural exploration, but security rules evaluate only observed,
  evidence-backed relationships whose endpoints are also observed entities.
- **Bounded snapshot:** default limits are 5,000 nodes and 10,000 relationships.
  If the snapshot is truncated, the response includes a warning and findings
  receive a truncation data gap; results are not presented as complete.
- **Time windows:** explicit `from`/`to` timestamps use overlap filtering.
  Undated relationships are excluded when a window is active. Temporal bursts
  use UTC 15-minute buckets and a mean-rate baseline over the evaluated window.
- **Rule status:** each selected rule returns one of:
  - `matched` — one or more findings matched;
  - `no_match` — required data was evaluated and thresholds did not match;
  - `insufficient_data` — required evidence is absent, undated, or cannot support
    the rule, with explicit `data_gaps` and a reason.
- **Finding IDs:** `gif_<sha256-prefix>` hashed from rule ID/version, scope,
  variant, window, sorted entity IDs, sorted relationship IDs, and variant extra
  fields. Findings are computed on each request and are not persisted.
- **No automatic response:** findings are read-only analytical outputs. Any
  later action must follow the separate proposal/approval/execution lifecycle
  and allow-list.

## 3. Rule catalog

All rules are currently version `1.0.0`. Parameters are fixed in the catalog.

### Structural rules

| Rule ID | Title | Fixed parameters | Evaluation semantics |
| --- | --- | --- | --- |
| `struct.rare_edges` | Rare relationship types | `max_frequency=2` | Groups structural relationships in scope/window by type and matches types at or below the frequency threshold. |
| `struct.degree_outliers` | Degree outliers | `min_peer_group=3`, `min_degree=3`, `mad_multiplier=3.0` | Compares each active entity's degree with same-entity-type peers using median and median absolute deviation; requires a peer group of at least 3 and minimum degree 3. |
| `struct.bridge_entities` | Bridge entities | `min_component_size=3` | Finds articulation points whose removal splits a connected component of at least 3 entities into two or more components. |
| `struct.temporal_bursts` | Temporal activity bursts | `bucket_minutes=15`, `min_edges=3`, `baseline_ratio=2.0`, `default_window_hours=24` | Counts dated relationship activity per entity in fixed UTC buckets and matches buckets above the deterministic mean-rate baseline. |

Structural rules operate on the selected scope (`observed`, `reference`, or
`all`) and window. If no structural relationships overlap the selection,
`rare_edges` reports `insufficient_data`; degree/bridge rules report missing
peer/component data honestly.

### Security rules

Security rules read only observed relationships that carry evidence IDs and
connect observed entities. Missing telemetry produces `insufficient_data`, not
fabricated matches.

| Rule ID | Title | Fixed parameters | Observable evidence required |
| --- | --- | --- | --- |
| `sec.credential_reuse` | Credential reuse / identity spread | `min_accounts_per_source=2`, `min_sources_per_account=2` | Evidence-backed `AUTHENTICATED_AS` from `IP` to `Account`/`User`. Matches one source authenticating as multiple accounts (`shared_source`) or one account authenticating from multiple sources (`account_source_spread`). Never reads passwords, hashes, tokens, or credential material. |
| `sec.lateral_movement` | Lateral movement (ordered multi-host authentication) | `min_distinct_hosts=2` | Evidence-backed, timestamped `AUTHENTICATED_ON` from `Account`/`User` to `Host`. Groups by account, orders host first-seen times, and requires at least two distinct hosts. Missing timestamps make the rule `insufficient_data`. |
| `sec.privilege_escalation` | Privilege escalation (role assignment) | `require_privileged_role=true` | Evidence-backed `ASSIGNED_ROLE` from `Account`/`User` to `Role`, where the role has observed `privileged=true` metadata or an observed evidence-backed `GRANTS` relationship to a `Privilege`. Supporting grant relationships are included. |
| `sec.cross_domain_dns` | Cross-domain DNS infrastructure | `min_domains_per_target=2` | Evidence-backed `RESOLVED_TO` from `Domain` to `IP`/`Host`/`Service`, with at least two distinct domains resolving to the same target. |
| `sec.cross_boundary_entity` | Cross-boundary entity | `min_case_boundaries=2`, eligible types `Account`, `User`, `IP`, `Process` | Evidence-backed observed relationships carrying `case_id` provenance linking an eligible entity across at least two distinct case/evidence-set boundaries. |

Each match includes a reasoning narrative that states what was observed and
what it does/does not prove. For example, lateral movement reasoning states the
timestamped host chain and explicitly notes it does not by itself prove
unauthorized movement; credential-reuse reasoning notes that no credential
material is accessed.

## 4. API

All routes are read-only and require `viewer` role when authentication is
enabled.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/graph-intelligence/rules` | Versioned rule catalog, fixed parameter policy, and default scope. |
| `GET` | `/api/graph-intelligence/findings` | Evaluate selected rules over a bounded snapshot with scope/window filters and pagination. |
| `GET` | `/api/graph-intelligence/findings/{finding_id}` | Re-evaluate deterministically and return one finding plus its rule result. |

`GET /api/graph-intelligence/findings` parameters:

- `scope`: `observed` (default), `reference`, or `all`;
- `from`/`to`: UTC ISO timestamps (`422` for malformed or reversed range);
- `rule_id`: exact catalog rule ID (`422` for unknown);
- `category`: `structural` or `security`;
- `limit` 1–500 (default 100), `offset` ≥ 0.

Findings response shape:

```json
{
  "generated_at": "…",
  "scope": "observed",
  "window": {"from": null, "to": null},
  "snapshot": {"nodes": 0, "relationships": 0, "truncated": false, "scope": "observed"},
  "limits": {"max_nodes": 5000, "max_relationships": 10000},
  "warnings": [],
  "rules": [],
  "items": [],
  "total": 0,
  "limit": 100,
  "offset": 0
}
```

Finding lookup is deterministic for the requested scope/window; if the ID is not
present in that evaluation, the API returns `404` with an explanation that
findings are computed rather than stored. Unavailable Neo4j returns `503`
without internal driver details.

## 5. Console integration

`/graph-intelligence` provides:

- scope, category, rule, and time filters; the rule selector stays backed by
  the versioned rule catalog even when results are filtered;
- snapshot summary and warnings from the bounded evaluation;
- rule cards showing status (`matched`, `no_match`, `insufficient_data`), fixed
  parameters, reasons, and data gaps;
- findings list and detail with reasoning, counts, rule parameters, entities,
  relationships, evidence IDs, source references, case IDs, and raw redacted
  finding JSON (JSON is for inspection, not a substitute for the explanation);
- direct links from each relationship into `/knowledge` with the stable
  relationship ID and scope selected, and links to Graph Intelligence from case
  reviews.

The view is read-only. It exposes no automatic response or approval controls.

On the current local sample observed projection (`capture:ssh-samples`), the
graph has limited observed entities (one account, one host, one IP), so
structural rules can produce findings while several security rules correctly
report `insufficient_data`/`no_match` rather than inventing data.

## 6. Verification

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest tests.test_graph_intelligence -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest apps.api.tests.test_knowledge_api -v
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s apps/api/tests -v
npm --prefix apps/web run build
```

Coverage includes catalog/versioning, honest `insufficient_data` on empty or
missing graphs, structural findings with relationships/evidence/counts/
parameters/reasoning, time-window overlap and exclusion behavior, security
positive and negative cases, refusal to use reference scope for security rules,
privilege metadata requirements, undated lateral-movement gaps, deterministic
finding lookup/not-found behavior, API validation, auth enforcement, and graph
unavailability handling.

Local full-suite results: core suite 203 tests OK (`skipped=2`), API suite 45
tests OK, focused graph explorer + intelligence + knowledge API suite 22 tests
OK; focused state/catalog/serving/config suite 19 tests OK.

## 7. Scope limits

- Current telemetry projection emits Role/Privilege only from validated
  normalized token/section fields and Domain/Process only from genuine explicit
  DNS resolver/endpoint telemetry; it never infers DNS from HTTP fetch targets.
  `sec.privilege_escalation`, `sec.cross_domain_dns`, `sec.lateral_movement`,
  and `sec.cross_boundary_entity` therefore still report gaps/no-match when
  those allow-listed inputs are absent, as on the bundled sample. Fresh
  captures are required for newly instrumented fields; archived raw logs are
  never edited. Multi-host authentication evidence remains limited to explicit
  normalized events.
- `sec.credential_reuse` observes identity spread only; it does not prove
  credential theft or compare secrets.
- Structural findings describe graph shape and require analyst interpretation;
  they are not risk scores.
- Graph Intelligence operates on bounded snapshots and reports truncation;
  it does not scan outside the snapshot or persist detections.
