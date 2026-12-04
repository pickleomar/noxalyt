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
record becomes one event, preserving the full UTC timestamp. IDs and `raw_ref`
use repository-relative capture paths and original physical line numbers.
Captures must be inside the repository; output follows input order.
Expected sample results are in `experiments/cases/ssh-login-sequence/scenario.md`.

Look up an event ID in its original capture from the repository root:

```sh
event_id='labs/ssh/samples/login-sequence.txt#L11'
raw_path=${event_id%#L*}
raw_line=${event_id##*#L}
sed -n "${raw_line}p" "$raw_path"
```

This returns the successful login at `2026-12-04T17:02:51.438521742Z`.
