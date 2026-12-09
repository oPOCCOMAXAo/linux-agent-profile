#!/bin/sh
set -eu
public=/run/linux-agent-profile-ssh
[ -f /.dockerenv ] && [ -f "$public/caller-uid" ] || exit 70
expected_uid=$(cat "$public/caller-uid")
if [ "$(id -u)" != "$expected_uid" ] || [ "$(id -ru)" != "$expected_uid" ]; then
    printf 'FAIL: Private key operations did not use the caller UID.\n' >&2
    exit 71
fi
case " $(id -G) " in
    *' 0 '*)
        printf 'FAIL: Private key operations retained group zero.\n' >&2
        exit 71
        ;;
esac
printf '%s\n' "$expected_uid" >>"$public/keygen-audit"
exec "$0.lap-test-real" "$@"
