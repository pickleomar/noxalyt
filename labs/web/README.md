# Noxalyt Market web lab

From the repository root (Docker + Compose v2 required):

```sh
sh labs/start.sh
```

With no argument, the script starts both SSH and web services. Use
`sh labs/start.sh web` to start only web, or `sh labs/start.sh ssh` to start
only SSH. You can also explicitly select both with `sh labs/start.sh both`.

Open <http://127.0.0.1:8080>. Startup creates a unique
`labs/web/runs/<UTC>-<random>/` capture directory and preserves PostgreSQL's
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

## Challenges

| Slug | Category | Finding | Where the flag is |
|---|---|---|---|
| `time-blind` | Injection | Time-based blind SQL injection in catalogue search | `secrets.catalog_flag` |
| `idor-receipt` | Broken Access Control | Missing order ownership check | Team B order `1002` delivery note |
| `jwt-confusion` | Cryptographic Failures | RS256 token accepted as HS256 using the public PEM | `/api/admin/flag` |
| `session-fixation` | Authentication | `?sid=` accepted and session is not rotated on login | `/support/notes` |
| `reset-token` | Authentication | Reset token derived from username + UTC date | `/support/reset-notes` |
| `ssrf-internal` | SSRF | Server fetches arbitrary URLs | `/internal/flag` |
| `path-traversal` | Broken Access Control | File viewer joins unnormalized path | `../flag.txt` |
| `csrf-grant` | CSRF | Admin grant action is a GET without a token | `/admin/grant?team=team-a` |
| `stored-xss` | Cross-Site Scripting | Product reviews render raw HTML; admin bot can read the admin-only flag | `/xss/admin-flag` via the admin bot |

## Verify the vulnerabilities exist

`verify.py` only checks that each vulnerability is reachable and behaves as
intended. It does not chain them.

```sh
python3 labs/web/verify.py
```

The script prints JSON with one check per vulnerability plus a health check and
exits non-zero if any check fails. It mutates lab state; the helpdesk password is
restored after the reset check, and the stored-XSS check leaves a harmless
review.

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
run="$(cat labs/web/.last-run)"
python3 labs/web/normalize.py "$run/nginx.jsonl" "$run/application.jsonl" -o "$run/events.jsonl"
request_id='4a8de2f0466fa2b92e46ab116b787aba'
rg "$request_id" labs/web/runs --glob '*.jsonl'
```

Resolve a normalized `raw_ref`:

```sh
event_id='labs/web/runs/20261210T020134Z-es1r4j/application.jsonl#L1'
raw_path=${event_id%#L*}
raw_line=${event_id##*#L}
sed -n "${raw_line}p" "$raw_path"
```

## Reset the lab database

This deletes web scores, accounts, sessions and reset history. It preserves
capture directories and SSH samples.

```sh
export WEB_RUN_DIR="$(cat labs/web/.last-run)"
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml stop web-nginx web-app web-db
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml rm -f web-nginx web-app web-db
docker volume rm noxalyt-lab_web-data-v2
sh labs/start.sh
```
