#!/usr/bin/env bash
# A private network namespace prevents access to production BGP or API listeners.
set -euo pipefail
binary=$(realpath "${1:?Usage: run_gobgp_flowspec_integration.sh PATH_TO_TEST_BINARY}")
gobgpd=$(command -v gobgpd)
gobgp=$(command -v gobgp)
unshare --net -- bash -euo pipefail -c '
    binary=$1
    gobgpd=$2
    gobgp=$3
    lab=$(mktemp -d)
    pid=
    cleanup() {
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" || true
        fi
        rm -rf -- "$lab"
    }
    trap cleanup EXIT
    ip link set lo up
    cat > "$lab/gobgpd.conf" <<CONF
[global.config]
  as = 64512
  router-id = "192.0.2.1"
  port = -1
CONF
    "$gobgpd" -f "$lab/gobgpd.conf" --api-hosts=127.0.0.1:55051 --pprof-disable > "$lab/gobgpd.log" 2>&1 &
    pid=$!
    for i in $(seq 1 30); do
        if "$gobgp" -p 55051 global rib -a ipv4-flowspec >/dev/null 2>&1; then break; fi
        sleep 1
    done
    "$binary"
    test "$("$gobgp" -p 55051 -j global rib -a ipv4-flowspec)" = "{}"
    echo "Isolated FlowSpec RIB is empty"
' _ "$binary" "$gobgpd" "$gobgp"
