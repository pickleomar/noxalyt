#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p labs/web/runs
WEB_RUN_DIR=$(mktemp -d "$PWD/labs/web/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
export WEB_RUN_DIR
chmod 777 "$WEB_RUN_DIR"
printf '%s\n' "$WEB_RUN_DIR" > labs/web/.last-run
printf 'Evidence: %s\n' "$WEB_RUN_DIR"
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build ssh-server ssh-client
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build --force-recreate web-app web-nginx web-db
