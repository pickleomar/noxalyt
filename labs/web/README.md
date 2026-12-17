# Noxalyt Market web lab

From the repository root (Docker + Compose v2 required):

```sh
sh labs/start.sh
```

With no argument, the script starts both SSH and web services. Use
`sh labs/start.sh web` to start only web, or `sh labs/start.sh ssh` to start
only SSH. You can also explicitly select both with `sh labs/start.sh both`.

Open <http://127.0.0.1:8080>. Startup creates a unique
`data/local/web/runs/<run-id>/raw/` capture directory and preserves PostgreSQL's
named `web-data-v2` volume. Existing runs and SSH containers are reused.

The shared Compose project is `noxalyt-lab`, so web containers are named
`noxalyt-lab-web-app-1`, `noxalyt-lab-web-nginx-1`, and
`noxalyt-lab-web-db-1`. The database volume is
`noxalyt-lab_web-data-v2`.

Nginx joins the internal `lab` network as `web-nginx` and a separate entry
network for its loopback port. Flask/Gunicorn and PostgreSQL have no published
ports.

## Accounts

| Username | Password | Role |
|---|---|---|
| team-a | team-a-lab-only | team |
| team-b | team-b-lab-only | team |
| support | support-lab-only | support |
| helpdesk | helpdesk-lab-only | support |
| admin | admin-lab-only | admin |

## Contract map

The public UI exposes only neutral contract numbers. The vulnerability mapping
below is internal and is used by `verify.py` and `orchestrate-atac.py`.

| Contract | Slug | Finding | Where the flag is |
|---|---|---|---|
| Contract 01 | `time-blind` | Time-based blind SQL injection in catalogue search | `secrets.catalog_flag` |
| Contract 02 | `idor-receipt` | Missing order ownership check | Team B order `1002` delivery note |
| Contract 03 | `jwt-confusion` | RS256 token accepted as HS256 using the public PEM | `/api/admin/flag` |
| Contract 04 | `session-fixation` | `?sid=` accepted and session is not rotated on login | `/support/notes` |
| Contract 05 | `reset-token` | Reset token derived from username + UTC date | `/support/reset-notes` |
| Contract 06 | `ssrf-internal` | Server fetches arbitrary URLs | `/internal/flag` |
| Contract 07 | `path-traversal` | File viewer joins unnormalized path | `../flag.txt` |
| Contract 08 | `csrf-grant` | Admin grant action is a GET without a token | `/admin/grant?team=team-a` |
| Contract 09 | `stored-xss` | Product reviews render raw HTML; admin bot can read the admin-only record | `/reviews/admin-record` via the admin bot |

## Verify the vulnerabilities exist

`verify.py` only checks that each vulnerability is reachable and behaves as
intended. It does not chain them.

```sh
python3 labs/web/verify.py
```

The script prints JSON with one check per vulnerability plus health and
public-UI disclosure checks and exits non-zero if any check fails. It mutates
lab state; the helpdesk password is restored after the reset check, and the
stored-XSS check leaves a harmless review without a vulnerability-named marker.

## Orchestrate an attack chain

`orchestrate-atac.py` runs selected vulnerabilities in canonical chain order,
shares sessions and artifacts where useful, submits recovered flags, and prints
a JSON report.

```sh
python3 labs/web/orchestrate-atac.py --all
python3 labs/web/orchestrate-atac.py auth idor time jwt
python3 labs/web/orchestrate-atac.py --vulns ssrf,traversal,csrf
python3 labs/web/orchestrate-atac.py --all --report /tmp/attack-report.json
```

Accepted names and aliases:

- `auth` / `session` / `session-fixation`
- `idor` / `object` / `receipt`
- `time` / `sqli` / `blind`
- `jwt` / `confusion`
- `reset` / `password-reset` / `reset-token`
- `ssrf`
- `traversal` / `path-traversal`
- `csrf`
- `xss` / `stored` / `stored-xss`

The chain uses the support note from `auth` as the order ID for `idor`, and
reuses one authenticated `team-a` browser for search, IDOR, SSRF, traversal and
the stored review. The JWT stage uses `/api/config` and `/api/public-key` to
forge an HS256 admin token. The reset stage restores the helpdesk password when
possible. The XSS stage leaves a script review, reports the product, and polls
for the admin bot's leak. The admin bot runs Chromium through Playwright inside
the `web-app` image.

## Evidence

Raw Nginx and application JSONL records are appended automatically during
browser use; no collector process is needed. The event envelope is unchanged:

- Nginx: `timestamp`, `request_id`, `source_ip`, `method`, `status`, `bytes`,
  `service`
- Application: `timestamp`, `request_id`, `service`, `event_type`, `actor`
  plus event-specific fields

Application event types include `session_created`, `session_adopted`,
`session_user_agent_changed`, `login_success`, `login_failure`, `search`,
`object_access`, `jwt_accepted`, `jwt_rejected`, `password_reset_requested`,
`password_reset_used`, `fetch_request`, `file_access`, `csrf_grant`,
`review_submitted`, `xss_report`, `xss_leak`, `support_access`, `admin_access`,
`permission_denied`, and `flag_submission`.

Logs omit request bodies, passwords, flags, raw tokens, cookies, raw SQL and
query values. Nginx replaces client request IDs and returns `X-Request-ID`
even on errors.

```sh
# Replay the latest saved run
python3 pipeline.py web

# Generate ordinary traffic against the running lab and process the same run
python3 pipeline.py web --generate
```

The generator checks health and opens the storefront in a fresh anonymous
session. It verifies that the proxy logged both requests and that Flask logged
session creation for the storefront request. Use `--port` with `--generate`
if the lab is published on a different loopback port.

The pipeline writes `web-events.jsonl` and `web-evidence.json` to the run's
`normalized/` directory under `data/local/web/runs/`. To replay a named run:

```sh
python3 pipeline.py web --run RUN_ID
```

For a legacy capture, pass its raw files explicitly. Normalized outputs still
go under `data/local/web/runs/<run-id>/normalized/` by default:

```sh
python3 pipeline.py web labs/web/runs/RUN_ID/nginx.jsonl labs/web/runs/RUN_ID/application.jsonl
```

The normalized events use opaque `evt_<UUID>` IDs and the SSH evidence index
format: event ID → `raw_refs` (repository-relative file and line) and
`raw_sha256`. IDs derive from the source and exact log line excluding its
line ending. Copies and replays preserve identity, and byte-identical records
from the same source are treated as copies of one event. Proxy and app records
remain separate and join by `request_id` when available. The normalizer
preserves the precision emitted by each source and converts offsets to UTC.
Nginx emits whole seconds, so a shared request ID is more reliable than equal
timestamps for correlating the two streams.

See the [four-phase web investigation plan](../../docs/web-investigation-plan.md).

## Detect patterns in a normalized run

```sh
python3 pipeline.py detect-web --run RUN_ID
```

The command writes `web-alerts.jsonl`, `web-alerts.csv`, and
`web-detection-report.json` to the run's `detection/` directory. It reads
only normalized telemetry and the evidence index. The CSV includes the
observation, evidence IDs, raw locations, rule settings and limitations.
For a normalized fixture outside the run layout, use `--input-dir` and
`--output-dir`. See the [detection baseline](../../docs/web-investigation-plan.md#detection-baseline)
for the rule and its interpretation.

## Reset the lab database

This deletes web scores, accounts, sessions and reset history. It preserves
capture directories and SSH samples.

```sh
export WEB_RUN_DIR="$PWD/data/local/web/runs/$(cat data/local/web/.last-run)/raw"
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml stop web-nginx web-app web-db
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml rm -f web-nginx web-app web-db
docker volume rm noxalyt-lab_web-data-v2
sh labs/start.sh
```
