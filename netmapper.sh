#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Pre-create per-service data bind mount directory owned by the current user
mkdir -p "$SCRIPT_DIR/data/netmapper"

do_build=0
do_test=0

while [ $# -gt 0 ]; do
    case "$1" in
        --build)
            do_build=1
            shift
            ;;
        --test)
            do_test=1
            shift
            ;;
        *)
            break
            ;;
    esac
done

if [ "$do_build" -eq 1 ]; then
    docker compose build
    if [ "$do_test" -eq 0 ] && [ $# -eq 0 ]; then
        exit 0
    fi
elif ! docker image inspect netmapper:local >/dev/null 2>&1; then
    docker compose build
fi

run_args=(run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp)
if [ ! -t 1 ]; then
    run_args+=(-T)
fi

if [ "$do_test" -eq 1 ]; then
    exec docker compose "${run_args[@]}" --entrypoint pytest netmapper -o cache_dir=/tmp/pytest_cache -v "$@"
fi

if [ $# -eq 0 ]; then
    set -- --help
fi

exec docker compose "${run_args[@]}" netmapper "$@"
