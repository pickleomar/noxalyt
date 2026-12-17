# Local SSH log lab

Requires Docker with Compose v2. Both containers run on an isolated internal network with no published ports.

## Generate logs

From the repository root:

```sh
chmod +x labs/ssh/collect.sh
./labs/ssh/collect.sh
```

The script builds and starts the lab, executes both authentication scenarios and collects timestamped SSH logs.

Generated files:

- `labs/ssh/samples/baseline.txt` - One successful login.
- `labs/ssh/samples/login-sequence.txt` - Five failed logins followed by a successful login.

Both files are automatically overwritten after successful collection. All logs are generated through real SSH connections.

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
docker compose -f labs/ssh/compose.yaml down
```

Generated samples remain available on the host.

## Normalize existing captures

Preserve the saved captures: `collect.sh` overwrites them. From the repository
root, run:

```sh
python3 labs/ssh/normalize.py labs/ssh/samples/baseline.txt labs/ssh/samples/login-sequence.txt -o data/samples/ssh-events.jsonl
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

- `data/samples/ssh-events.jsonl`: normalized events.
- `data/samples/ssh-alerts.jsonl`: actual detector output, with `alt_<UUID>` IDs.
- `data/samples/ssh-evidence.json`: event ID → original file/line references and record hash.
- `data/samples/ssh-investigations.jsonl`: one read-only finding per alert,
  with a cited timeline, verified counts, limitations, and missing or unverified IDs.

For another capture batch:

```sh
python3 pipeline.py ssh labs/ssh/samples/login-sequence.txt --output-dir data/runs/ssh-review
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

This replaces the earlier `path#Lnumber` event IDs. Regenerated sample events,
alerts and the expected-alert fixture use the new IDs. Old saved downstream
artifacts must be regenerated or migrated before mixing them with this batch.
Web event IDs still use their existing format; this change covers SSH only.
