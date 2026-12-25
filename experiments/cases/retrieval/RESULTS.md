# Retrieval development evaluation results

- Suite: `retrieval-development-v1`
- Generated: `2026-12-25T14:33:17.959454+00:00`
- Embedding model: `BAAI/bge-small-en-v1.5`
- Graph backend: `neo4j`
- Cases: **16**; passed: **16**; failed: **0**
- Average provenance/citation coverage: **1.000**

## Per-mode summary

| Mode | Cases | Passed | Avg latency (ms) | Avg provenance coverage | Backend calls |
|---|---:|---:|---:|---:|---:|
| `none` | 1 | 1 | 0.026 | 1.000 | 1 |
| `vector` | 6 | 6 | 3.911 | 1.000 | 6 |
| `graph` | 5 | 5 | 17.695 | 1.000 | 5 |
| `hybrid` | 4 | 4 | 5.705 | 1.000 | 7 |

## Cases

| Case | Mode | Scopes | Passed | Passages | Facts | Coverage | Latency (ms) |
|---|---|---|---:|---:|---:|---:|---:|
| `none-ssh-query` | `none` | ssh | yes | 0 | 0 | 1.000 | 0.026 |
| `vector-ssh-triage` | `vector` | ssh | yes | 2 | 0 | 1.000 | 4.771 |
| `vector-web-triage` | `vector` | web | yes | 3 | 0 | 1.000 | 4.557 |
| `vector-sql-injection` | `vector` | web | yes | 3 | 0 | 1.000 | 4.010 |
| `vector-log4j` | `vector` | dependencies | yes | 1 | 0 | 1.000 | 5.483 |
| `graph-auth-bruteforce` | `graph` | auth | yes | 0 | 3 | 1.000 | 77.159 |
| `graph-web-technique` | `graph` | web | yes | 0 | 3 | 1.000 | 3.577 |
| `graph-path-traversal` | `graph` | web | yes | 0 | 1 | 1.000 | 2.976 |
| `graph-ssh-scope-isolation` | `graph` | ssh | yes | 0 | 2 | 1.000 | 2.086 |
| `hybrid-ssh-triage` | `hybrid` | ssh | yes | 2 | 2 | 1.000 | 8.281 |
| `hybrid-auth-triage` | `hybrid` | auth | yes | 3 | 3 | 1.000 | 7.986 |
| `vector-unavailable-scope` | `vector` | not-a-scope | yes | 0 | 0 | 1.000 | 4.624 |
| `graph-unavailable-scope` | `graph` | not-a-scope | yes | 0 | 0 | 1.000 | 2.678 |
| `hybrid-unavailable-scope` | `hybrid` | not-a-scope | yes | 0 | 0 | 1.000 | 6.541 |
| `vector-zero-limit` | `vector` | ssh | yes | 0 | 0 | 1.000 | 0.021 |
| `hybrid-empty-query` | `hybrid` | ssh | yes | 0 | 0 | 1.000 | 0.012 |

## Scope and caveats

- This is a small development suite over approved synthetic/reference snapshots, not a held-out operational benchmark.
- No held-out ENPCS/Market labels or expected answers are used as retrieval sources.
- Latency includes the local embedding call and local index/graph lookup on this machine; it is not an inference latency measurement.
- The graph backend and embedding model are recorded above for the run that produced this artifact.
