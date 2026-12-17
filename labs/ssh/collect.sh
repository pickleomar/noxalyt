#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
. ../common/capture.sh
capture_root="$(cd ../.. && pwd)/data/local/ssh/runs"
run_dir=$(capture_new_run "$capture_root")

docker compose up -d --build --wait

SERVER=$(docker compose ps -q ssh-server)

ssh_attempt() {
    docker compose exec -T -e "SSHPASS=$1" ssh-client \
        sshpass -e ssh -T \
        -o StrictHostKeyChecking=accept-new \
        -o PreferredAuthentications=password \
        -o NumberOfPasswordPrompts=1 \
        -o ConnectTimeout=5 \
        reg-user@ssh-server true
}

collect() {
    local start="$1" output="$2" failures="$3" logs

    for ((i=0; i<30; i++)); do
        logs=$(docker logs --since "$start" --timestamps "$SERVER" 2>&1 |
            awk '/Failed password for reg-user|Accepted password for reg-user|Connection closed by authenticating user reg-user|Received disconnect from .*disconnected by user|Disconnected from user reg-user/')

        if [[ $(grep -c 'Failed password' <<< "$logs") -eq $failures &&
              $(grep -c 'Accepted password' <<< "$logs") -eq 1 &&
              $(grep -c 'Connection closed by authenticating user' <<< "$logs") -eq $failures &&
              $(grep -c 'Received disconnect' <<< "$logs") -eq 1 &&
              $(grep -c 'Disconnected from user' <<< "$logs") -eq 1 ]]; then

            printf '%s\n' "$logs" | capture_as_owner tee "$output" >/dev/null
            echo "Saved: $output"
            return 0
        fi

        sleep 0.2
    done

    echo "Unexpected authentication sequence: $output" >&2
    return 1
}

# Baseline: one legitimate authentication
echo "[*] Generating baseline"

START=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)

ssh_attempt 'ssh-lab-only-42'

collect "$START" "$run_dir/raw/baseline.txt" 0

# Login sequence: five failures followed by success
echo "[*] Generating login sequence"

START=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)

for i in {1..5}; do
    if ssh_attempt 'wrong-password' 2>/dev/null; then
        echo "Unexpected successful authentication" >&2
        exit 1
    fi
done

ssh_attempt 'ssh-lab-only-42'

collect "$START" "$run_dir/raw/login-sequence.txt" 5
