# Retrieval development evaluation results

- Suite: `retrieval-development-v1`
- Generated: `2027-01-01T19:30:23.583774+00:00`
- Embedding model: `BAAI/bge-small-en-v1.5`
- Graph backend: `neo4j`
- Cases: **36**; passed: **36**; failed: **0**
- Average provenance/citation coverage: **1.000**

## Per-mode summary

| Mode | Cases | Passed | Avg latency (ms) | Avg provenance coverage | Backend calls |
|---|---:|---:|---:|---:|---:|
| `none` | 1 | 1 | 0.029 | 1.000 | 1 |
| `vector` | 24 | 24 | 5.864 | 1.000 | 24 |
| `graph` | 6 | 6 | 67.747 | 1.000 | 6 |
| `hybrid` | 5 | 5 | 9.984 | 1.000 | 9 |

## Cases

| Case | Mode | Scopes | Passed | Passages | Facts | Coverage | Latency (ms) |
|---|---|---|---:|---:|---:|---:|---:|
| `none-ssh-query` | `none` | ssh | yes | 0 | 0 | 1.000 | 0.029 |
| `vector-ssh-triage` | `vector` | ssh | yes | 3 | 0 | 1.000 | 6.634 |
| `vector-web-triage` | `vector` | web | yes | 3 | 0 | 1.000 | 6.775 |
| `vector-sql-injection` | `vector` | web | yes | 3 | 0 | 1.000 | 6.565 |
| `vector-log4j` | `vector` | dependencies | yes | 3 | 0 | 1.000 | 7.273 |
| `graph-auth-bruteforce` | `graph` | auth | yes | 0 | 5 | 1.000 | 362.898 |
| `graph-web-technique` | `graph` | web | yes | 0 | 5 | 1.000 | 17.133 |
| `graph-path-traversal` | `graph` | web | yes | 0 | 5 | 1.000 | 9.990 |
| `graph-ssh-scope-isolation` | `graph` | ssh | yes | 0 | 5 | 1.000 | 5.848 |
| `hybrid-ssh-triage` | `hybrid` | ssh | yes | 3 | 3 | 1.000 | 11.405 |
| `hybrid-auth-triage` | `hybrid` | auth | yes | 4 | 4 | 1.000 | 21.759 |
| `vector-unavailable-scope` | `vector` | not-a-scope | yes | 0 | 0 | 1.000 | 5.977 |
| `graph-unavailable-scope` | `graph` | not-a-scope | yes | 0 | 0 | 1.000 | 5.342 |
| `hybrid-unavailable-scope` | `hybrid` | not-a-scope | yes | 0 | 0 | 1.000 | 9.263 |
| `vector-zero-limit` | `vector` | ssh | yes | 0 | 0 | 1.000 | 0.026 |
| `hybrid-empty-query` | `hybrid` | ssh | yes | 0 | 0 | 1.000 | 0.012 |
| `vector-jwt-triage` | `vector` | jwt | yes | 3 | 0 | 1.000 | 6.411 |
| `vector-xss-triage` | `vector` | xss | yes | 3 | 0 | 1.000 | 5.504 |
| `vector-csrf-triage` | `vector` | csrf | yes | 3 | 0 | 1.000 | 5.414 |
| `vector-ssrf-triage` | `vector` | ssrf | yes | 3 | 0 | 1.000 | 5.395 |
| `vector-access-control-triage` | `vector` | access-control | yes | 3 | 0 | 1.000 | 5.074 |
| `vector-prototype-pollution-triage` | `vector` | prototype | yes | 3 | 0 | 1.000 | 4.975 |
| `vector-race-condition-triage` | `vector` | race | yes | 2 | 0 | 1.000 | 4.818 |
| `vector-file-access-triage` | `vector` | filesystem | yes | 3 | 0 | 1.000 | 4.914 |
| `vector-password-reset-triage` | `vector` | session | yes | 3 | 0 | 1.000 | 4.826 |
| `vector-brute-force-auth-triage` | `vector` | auth | yes | 3 | 0 | 1.000 | 4.875 |
| `vector-cve-pyjwt` | `vector` | jwt | yes | 3 | 0 | 1.000 | 6.129 |
| `vector-cve-flask` | `vector` | session | yes | 3 | 0 | 1.000 | 5.762 |
| `vector-cve-cryptography` | `vector` | dependencies | yes | 3 | 0 | 1.000 | 7.276 |
| `vector-cve-openssh` | `vector` | ssh | yes | 3 | 0 | 1.000 | 8.214 |
| `vector-cve-nginx` | `vector` | dependencies | yes | 3 | 0 | 1.000 | 8.504 |
| `vector-cve-jwt-libraries` | `vector` | dependencies | yes | 3 | 0 | 1.000 | 7.182 |
| `vector-dependency-triage` | `vector` | dependencies | yes | 3 | 0 | 1.000 | 5.928 |
| `graph-jwt` | `graph` | jwt | yes | 0 | 5 | 1.000 | 5.272 |
| `hybrid-prototype-pollution` | `hybrid` | prototype | yes | 3 | 3 | 1.000 | 7.480 |
| `vector-injection-triage` | `vector` | web | yes | 5 | 0 | 1.000 | 6.291 |

## Scope and caveats

- This is a small development suite over approved synthetic/reference snapshots, not a held-out operational benchmark.
- No held-out ENPCS/Market labels or expected answers are used as retrieval sources.
- Latency includes the local embedding call and local index/graph lookup on this machine; it is not an inference latency measurement.
- The graph backend and embedding model are recorded above for the run that produced this artifact.
