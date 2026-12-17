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

. labs/common/capture.sh
WEB_DATA_DIR="$PWD/data/local/web"
run_dir=$(capture_new_run "$WEB_DATA_DIR/runs")
WEB_RUN_DIR="$run_dir/raw"
export WEB_RUN_DIR
# Container UID mappings differ across Docker hosts. Only the mounted raw
# directory needs write access from the containers.
chmod 777 "$WEB_RUN_DIR"
if [ "$target" = both ]; then
    docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build ssh-server ssh-client
fi
docker compose -f labs/ssh/compose.yaml -f labs/web/compose.yaml up -d --build --force-recreate web-app web-nginx web-db
marker=$(capture_as_owner mktemp "$WEB_DATA_DIR/.last-run.XXXXXX")
printf '%s\n' "${run_dir##*/}" | capture_as_owner tee "$marker" >/dev/null
capture_as_owner mv -f "$marker" "$WEB_DATA_DIR/.last-run"
printf 'Evidence: %s\n' "$WEB_RUN_DIR"
