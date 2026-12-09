#!/bin/sh
set -eu
scratch=/run/linux-agent-profile-tests
[ -f /.dockerenv ] && [ -s "$scratch/guest-token" ] || exit 70
real=$0.lap-test-real
mode=$(cat "$scratch/nss-mode")
query=$*
query=${query#-- }
# These responses simulate NSS; no remote service is used.
case "$mode:$query" in
    remote:'passwd lap_remote'|remote:'passwd 49001')
        printf 'lap_remote:x:49001:49001:NSS fixture:/home/lap_remote:/bin/bash\n'; exit 0 ;;
    remote:'group lap_remote'|remote:'group 49001')
        printf 'lap_remote:x:49001:\n'; exit 0 ;;
    remote:'group lap_netgroup')
        printf 'lap_netgroup:x:49002:\n'; exit 0 ;;
    split-name:'passwd lap_split')
        printf 'lap_split:x:49003:%s::/home/lap_split:/bin/sh\n' \
            "$(cat "$scratch/split-gid")"; exit 0 ;;
    hidden:'passwd lap_split') exit 2 ;;
esac
if [ "$mode" = split-uid ] && [ "$query" = "passwd $(cat "$scratch/split-uid")" ]; then
    printf 'lap_other:x:%s:%s::/nonexistent:/bin/sh\n' \
        "$(cat "$scratch/split-uid")" "$(cat "$scratch/split-gid")"
    exit 0
fi
if [ "$mode" = split-gid ] && [ "$query" = "group $(cat "$scratch/split-gid")" ]; then
    printf 'lap_nonlocal_group:x:%s:\n' "$(cat "$scratch/split-gid")"
    exit 0
fi
exec "$real" "$@"
