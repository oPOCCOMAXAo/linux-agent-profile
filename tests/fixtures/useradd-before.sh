#!/bin/sh
set -eu
scratch=/run/linux-agent-profile-tests
[ -f /.dockerenv ] && [ -s "$scratch/guest-token" ] || exit 70
real=$0.lap-test-real
for argument do
    if [ "$argument" = lap_before ]; then
        "$real" "$@" || exit "$?"
        : >"$scratch/before-triggered"
        exit 71
    fi
done
exec "$real" "$@"
