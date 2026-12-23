#!/usr/bin/env bash
set -euo pipefail

if (( $# < 3 )); then
    printf 'Usage: %s APP_DIRECTORY RUN_ID COMPOSE_COMMAND [ARGS...]\n' "$0" >&2
    exit 2
fi

export NOXALYT_ENPCS_DIR
NOXALYT_ENPCS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
noxalyt_root="$(cd -- "$NOXALYT_ENPCS_DIR/../.." && pwd -P)"
export ENPCS_APP_DIR
ENPCS_APP_DIR="$(cd -- "$1" && pwd -P)"
run_id=$2
shift 2
if [[ ! $run_id =~ ^enpcs-[a-zA-Z0-9-]+$ ]]; then
    printf 'Run ID must start with enpcs- and use letters, digits, or hyphens.\n' >&2
    exit 2
fi
export ENPCS_RAW_DIR="$noxalyt_root/data/local/web/runs/$run_id/raw"

if [[ $1 == up ]]; then
    for required in docker-compose.yml backend/requirements.txt dist/index.html; do
        if [[ ! -f "$ENPCS_APP_DIR/$required" ]]; then
            printf 'ENPCS file missing: %s\n' "$required" >&2
            exit 2
        fi
    done
    umask 077
    mkdir -p -- "$ENPCS_RAW_DIR"
    touch -- "$ENPCS_RAW_DIR/nginx.jsonl" "$ENPCS_RAW_DIR/application.jsonl"
    printf 'Capturing ENPCS in %s\n' "$ENPCS_RAW_DIR"
fi

exec docker compose --project-directory "$ENPCS_APP_DIR" --project-name noxalyt-enpcs \
    -f "$ENPCS_APP_DIR/docker-compose.yml" -f "$NOXALYT_ENPCS_DIR/compose.yaml" "$@"
