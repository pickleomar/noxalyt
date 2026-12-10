# Monitored tournament lab

From the repository root (Docker + Compose v2 required):

```sh
sh labs/web/start.sh
```

Open <http://127.0.0.1:8080>. This starts SSH and web together, creates a unique
`labs/web/runs/<UTC>-<random>/` capture directory, and preserves PostgreSQL's named
volume. Startup seeds only a fresh database. Existing SSH containers are reused.
The original `./labs/ssh/collect.sh` command and samples are unchanged; that command
still overwrites its SSH samples as documented in the SSH README.

Nginx joins the internal `lab` network as `web-nginx` and a separate entry network
for its loopback port. The existing SSH client can reach `http://web-nginx/`.
Flask/Gunicorn and PostgreSQL have no published ports. These are disposable local
HTTP accounts, not production credentials:

| Username | Password | Role |
|---|---|---|
| team-a | team-a-lab-only | Team A |
| team-b | team-b-lab-only | Team B |
| author | author-lab-only | Hint author |
| organizer | organizer-lab-only | Organizer |

## Exercise

1. Sign in as `team-a`, open **Hint**. Expect HTTP 200 and a locked page with no
   hint text anywhere in the body. The puzzle is independently solvable: shift
   `OPYBMZU` backward one letter to obtain `NOXALYT`; submit `flag{NOXALYT}`.
2. A team POST to `/hint/publish` with its valid form CSRF token returns 403.
   The automated check below covers this and verifies the hint stays locked.
3. Sign in as `organizer` in another browser profile and click **Publish hint
   now**. Repeating this preserves the original publisher and time.
4. Return to Team A's hint page: HTTP 200 now includes the hint. Submit a wrong
   flag, then the correct flag twice. The scoreboard shows 100 points total.
   A database primary key prevents concurrent duplicate awards.
5. For scheduled release, use a fresh database (reset below), sign in as `author`,
   enter a hint and a future UTC timestamp such as `2026-12-11T12:00:00+00:00`.
   Check before/after that time. The event says `scheduled`, not `organizer`.
   Released hints cannot be edited; publishing an already released hint is a no-op.

Run automated real HTTP checks on a **fresh** lab:

```sh
python3 labs/web/verify.py
export WEB_RUN_DIR="$(cat labs/web/.last-run)"
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml restart web-app
# Wait a few seconds for the app to become ready.
python3 labs/web/verify.py --restart
```

`python3 labs/web/verify.py --scheduled` tests a three-second schedule on a fresh
database instead of the early-publication flow. `WEB_BASE` can select an isolated
test instance. Tests mutate lab state and intentionally require a fresh exercise.

## Evidence

Raw Nginx and application JSONL records are appended automatically during browser
use; no collector process is needed. Each startup creates a new run directory;
application restarts append to the current run. Captures are gitignored, retained
on the host, and must be copied with normalized output when sharing evidence.
Logs omit request bodies, URLs/query strings, cookies, passwords, flags and hint
text. Nginx replaces client request IDs and returns `X-Request-ID` even on errors.
Hint events record the actor, IDs, release decision, body inclusion and status.
Publication events identify the organizer and UTC time; the same original record
is also stored transactionally in PostgreSQL's `publications` table. File logs
are lab evidence, not tamper-proof storage or transactional database exports.

```sh
run="$(cat labs/web/.last-run)"
python3 labs/web/normalize.py "$run/nginx.jsonl" "$run/application.jsonl" -o "$run/events.jsonl"
# Paste the browser response's X-Request-ID:
request_id='4a8de2f0466fa2b92e46ab116b787aba'
rg "$request_id" labs/web/runs --glob '*.jsonl'
# Resolve any normalized raw_ref (path + physical line), or equivalent event_id:
event_id='labs/web/runs/20261210T020134Z-es1r4j/application.jsonl#L1'
raw_path=${event_id%#L*}
raw_line=${event_id##*#L}
sed -n "${raw_line}p" "$raw_path"
```

Nginx and Flask have different `event_id` values for the same `request_id`.
Nginx records actual response status/size; Flask records the rendering decision.
For publication history:

```sh
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml exec web-db \
  psql -U tournament -c 'SELECT p.*,u.username FROM publications p JOIN users u ON u.id=p.actor_id'
```

## Lab-only reset

This deletes **web scores, accounts and release history**. It preserves raw capture
directories and the SSH samples. Export the current run first as above.

```sh
export WEB_RUN_DIR="$(cat labs/web/.last-run)"
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml stop web-nginx web-app web-db
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml rm -f web-nginx web-app web-db
docker volume rm noxalyt-ssh-lab_web-data
sh labs/web/start.sh
```
