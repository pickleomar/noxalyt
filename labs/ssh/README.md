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