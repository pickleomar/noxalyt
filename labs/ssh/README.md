# Local SSH log lab

Requires Docker with Compose v2. Both containers run on an isolated internal network with no published ports.

## Generate logs

From the repository root:

```sh
chmod +x labs/ssh/collect.sh
./labs/ssh/collect.sh
```

The script builds and starts the lab, executes both authentication scenarios and collects timestamped SSH logs.

Each collection creates a separate `data/local/ssh/runs/<run-id>/raw/`
directory with `baseline.txt` and `login-sequence.txt`. Review outputs in that
run directory. The bundled reference captures live in `data/samples/ssh/raw/`.

## Manual testing

Monitor server logs:

```sh
docker compose -f labs/ssh/compose.yaml logs -f --timestamps ssh-server
```

Access the client:

```sh
docker compose -f labs/ssh/compose.yaml exec ssh-client sh
```

Initiate an SSH connection:

```sh
ssh reg-user@ssh-server
```

Lab-only password: `ssh-lab-only-42`.

## Clean up

```sh
labs/reset.sh ssh
```

This removes the SSH containers. Saved captures remain available on the host.

## Normalize existing captures

From the repository root, run:

```sh
python3 labs/ssh/normalize.py data/samples/ssh/raw/baseline.txt data/samples/ssh/raw/login-sequence.txt -o data/samples/ssh/normalized/ssh-events.jsonl
```

The normalizer uses only the Python standard library. Each password authentication
record becomes one event, preserving the full UTC timestamp. Events now have
opaque `evt_<UUID>` IDs; `raw_ref` retains the repository-relative path and
physical line number. `raw_sha256` fingerprints the original record without
its line ending. Captures must be inside the repository.

## Process captures in one command

```sh
python3 pipeline.py ssh
```

This reads the two saved captures, normalizes and deduplicates their records,
runs detection, investigates each alert, and writes these files together:

- `data/samples/ssh/normalized/ssh-events.jsonl`: normalized events.
- `data/samples/ssh/normalized/ssh-alerts.jsonl`: actual detector output, with `alt_<UUID>` IDs.
- `data/samples/ssh/normalized/ssh-evidence.json`: event ID → original file/line references and record hash.
- `data/samples/ssh/normalized/ssh-investigations.jsonl`: one read-only finding per alert,
  with a cited timeline, verified counts, limitations, and missing or unverified IDs.

For another capture batch:

```sh
python3 pipeline.py ssh data/local/ssh/runs/RUN_ID/raw/baseline.txt data/local/ssh/runs/RUN_ID/raw/login-sequence.txt
```

Outputs are replaced with the current batch on each run. This command processes
saved captures; it does not start Docker, generate new authentication traffic,
watch live logs or create analyst cases.

Event IDs use UUIDv5 derived from the SSH source identity (`ssh-server`) and
original record hash. Copying or renaming a capture, moving a record to another
line, or replaying it preserves the ID. Identical records from that source are
treated as replays; genuinely indistinguishable duplicate records cannot be
separated without an upstream record ID. Multiple SSH hosts will need their
own source identity before ingestion is extended beyond this lab.

Alert IDs derive from rule ID/version and the triggering event ID. Separate
qualifying successes have separate alert IDs; replay keeps the same IDs.
The rule's five-minute window and threshold are unchanged.

Consumers must treat IDs as opaque. Resolve an alert's `evidence_ids` through
`ssh-events.jsonl` for event fields and `ssh-evidence.json` for raw locations.
Verify the raw record hash before using a reference if captures may have been
replaced. This mapping does not archive captures: preserve referenced raw files.

The legacy `labs/ssh/samples` path still resolves to the reference captures
so existing case evidence retains a valid source. New records cite the
canonical location under `data/samples/ssh/raw/`.
