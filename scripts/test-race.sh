#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

# phase1-36y: the pinned event serializer round-trips a pointer through uintptr.
# Match the root package only; keep race instrumentation and all other checkptr checks.
status=0
for mode in default full; do
    set -- -tags=
    if [ "$mode" = full ]; then
        set -- -tags full
    fi
    rc=0
    printf 'Running race gate (%s)\n' "$mode"
    go test -race -count=1 -gcflags='fiatjaf.com/nostr=-d=checkptr=0' "$@" ./... || rc=$?
    printf 'Race gate (%s) exit: %s\n' "$mode" "$rc"
    if [ "$rc" -ne 0 ]; then
        status=$rc
    fi
done
exit "$status"
