#!/bin/sh
set -eu
usage() {
    printf 'Usage: %s [ssh|web|both]\n' "$0"
}
if [ "$#" -gt 1 ]; then
    usage >&2
    exit 2
fi
target=${1:-both}
case "$target" in
    ssh|web|both) ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
if [ "$target" = ssh ]; then
    docker compose -f labs/ssh/compose.yaml up -d --build ssh-server ssh-client
    exit 0
fi

mkdir -p labs/web/runs
WEB_RUN_DIR=$(mktemp -d "$PWD/labs/web/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
export WEB_RUN_DIR
chmod 777 "$WEB_RUN_DIR"
printf '%s\n' "$WEB_RUN_DIR" > labs/web/.last-run
printf 'Evidence: %s\n' "$WEB_RUN_DIR"
if [ "$target" = both ]; then
    docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build ssh-server ssh-client
fi
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build --force-recreate web-app web-nginx web-db
