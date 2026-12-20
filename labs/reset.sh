#!/bin/sh
set -eu

usage() {
    printf 'Usage: %s ssh|web\n' "$0"
}

if [ "$#" -ne 1 ]; then
    usage >&2
    exit 2
fi

target=$1
case "$target" in
    -h|--help) usage; exit 0 ;;
    ssh|web) ;;
    *) usage >&2; exit 2 ;;
esac

containers=$(docker container ls --all --format '{{.ID}} {{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.service"}}')
if [ "$target" = web ]; then
    volumes=$(docker volume ls --format '{{.Name}}')
fi

while read -r container project service; do
    case "$project" in
        noxalyt-lab|noxalyt-ssh-lab|noxalyt-web-schedule-check) ;;
        *) continue ;;
    esac
    case "$target:$service" in
        ssh:ssh-server|ssh:ssh-client|web:web-nginx|web:web-app|web:web-db)
            docker container rm --force --volumes "$container"
            ;;
    esac
done <<EOF
$containers
EOF

if [ "$target" = web ]; then
    while read -r volume; do
        case "$volume" in
            noxalyt-lab_web-data-v2|noxalyt-ssh-lab_web-data|noxalyt-ssh-lab_web-data-v2|noxalyt-web-schedule-check_web-data)
                docker volume rm "$volume"
                ;;
        esac
    done <<EOF
$volumes
EOF
fi

printf '%s lab Docker state reset.\n' "$target"
