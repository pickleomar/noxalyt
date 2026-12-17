# Give the calling analyst ownership of captures even when Docker needs sudo.
capture_as_owner() {
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_UID:-}" ]; then
        sudo -u "#$SUDO_UID" -- "$@"
    else
        "$@"
    fi
}

capture_new_run() {
    capture_as_owner mkdir -p "$1" || return
    capture_parent=$(capture_as_owner mktemp -d "$1/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") || return
    capture_as_owner mkdir "$capture_parent/raw" || return
    printf '%s\n' "$capture_parent"
}
