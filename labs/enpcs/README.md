# ENPCS telemetry capture

ENPCS stays in its own checkout. The Noxalyt overlay starts the existing
database and Flask app and serves the prebuilt frontend from `dist/`.
The backend and database have no published host ports. The proxy is
available on localhost at port 8090 by default.

From the Noxalyt repository root:

```sh
app="$HOME/Desktop/codes/CTF/northsec-ctf-2026/WEB/enpcs"
run="enpcs-$(date -u +%Y%m%dT%H%M%SZ)"
labs/enpcs/compose.sh "$app" "$run" up --build -d
```

Open http://127.0.0.1:8090 and perform ordinary application actions, or use
the deterministic HTTP driver for a repeatable benign or attacked capture:

```sh
python3 labs/enpcs/drive.py benign --port 8090
# Use a fresh database volume before the attacked capture.
python3 labs/enpcs/drive.py attack --port 8090
```

Requests through the proxy produce `nginx.jsonl` and completed Flask requests
produce `application.jsonl`, under `data/local/web/runs/$run/raw/`. The same
proxy request ID links the records. Requests rejected by the proxy or lost
before Flask returns a response may only appear in Nginx.

The Flask capture records ordinary request metadata plus semantic events for
account registration, login, protected-request authentication, input
validation, validation results, store purchases, inventory feeds, architect
lesson reads and saves, SQL statement attempts on the TETOUANI lesson, flag-file
writes, application errors, and client `preset`/`preference` query overrides.
Override events record only bounded metadata such as key count and whether a
prototype-related key is present; they do not record the raw preset. Purchase
events record the item identifier, whether it used the delayed path, item cost,
balance before and after, and duration. Feed events record the item, score, and
whether the architect reward was granted. SQL events record only the statement
category, length, and outcome, never the phrase or SQL text. File-write events
record only the filename length and digest, never the flag value.

Logs omit request bodies, query values, credentials, tokens, cookies, response
content, exception details, lesson phrases, and raw SQL. The Flask capture also
uses request IDs and route templates so proxy and application records can be
correlated.

The backend image starts with the challenge decoy flag at `/app/flag.txt`, and
`FAKE_FLAG_PATH` points there. The intended ENPCS exploit overwrites
`/app/flag.txt` with the database flag through the architect lesson flow; later
validation responses then return the real flag. The file is container-local:
recreating or rebuilding the backend resets it to the decoy, while stopping and
restarting the same container does not. Do not bind-mount a host flag file
read-write, because the exploit overwrites that mounted file.

In the same terminal, normalize a captured batch or follow the streams:

```sh
python3 pipeline.py web --run "$run"
python3 pipeline.py live-web --run "$run" --tenant lab --deployment enpcs
```

Use `detect-web --run "$run" --adapter canonical` to inspect coverage. The
session-change detector still needs session lifecycle signals. Client-side
prototype state, raw SQL text, flag-file contents, and validation flag values
remain outside the telemetry by design. Keep ENPCS captures separate from
Market when preparing held-out case manifests and labels.

Stop the stack without removing evidence or its Compose volumes:

```sh
labs/enpcs/compose.sh "$app" "$run" down
```
