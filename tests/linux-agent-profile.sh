#!/bin/sh
set -eu

usage() {
    printf '%s\n' \
        'Usage: tests/linux-agent-profile.sh --disposable-ubuntu-26.04' \
        'Build tests/Dockerfile, then test in a fresh Ubuntu 26.04 container.' \
        'Only project scripts/ and tests/ are mounted, both read-only.' \
        'The guest has no network, added capabilities, or host account data.' \
        'Account changes run only in that guest. Docker must use the local socket.'
}

case $# in
    1)
        case $1 in
            --disposable-ubuntu-26.04) ;;
            help|-h|--help) usage; exit 0 ;;
            *) usage >&2; exit 2 ;;
        esac
        ;;
    *) usage >&2; exit 2 ;;
esac

PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION

die() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

docker_local() {
    command timeout --signal=TERM --kill-after=10s 90s \
        docker --host=unix:///var/run/docker.sock "$@"
}

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=tests/paths.sh
. "$root/tests/paths.sh"
for directory in scripts tests; do
    [ -d "$root/$directory" ] && [ ! -L "$root/$directory" ] ||
        die 'Source directories must be real project directories.'
done
case $root in
    *','*|*'"'*|*'|'*) die 'The project path cannot contain a comma, quote, or pipe.' ;;
esac
if [ "$(printf '%s' "$root" | tr -d '[:cntrl:]')" != "$root" ]; then
    die 'The project path cannot contain control characters.'
fi
[ -f "$root/scripts/$program_name" ] || die 'The Python production script is absent.'
command -v docker >/dev/null 2>&1 || die 'Docker is required.'
[ -S /var/run/docker.sock ] || die 'The local Docker socket is absent.'
docker_local info >/dev/null

temp=
if [ -d /tmp/opencode ] && [ -w /tmp/opencode ] && [ -x /tmp/opencode ]; then
    temp=$(mktemp -d /tmp/opencode/linux-agent-profile-tests.XXXXXXXX 2>/dev/null) ||
        temp=
fi
if [ -z "$temp" ]; then
    temp_parent=${TMPDIR:-/tmp}
    if [ ! -d "$temp_parent" ] || [ ! -w "$temp_parent" ] || [ ! -x "$temp_parent" ]; then
        temp_parent=/tmp
    fi
    temp=$(mktemp -d "$temp_parent/linux-agent-profile-tests.XXXXXXXX") ||
        die 'Cannot create a private test directory.'
fi
token=${temp##*.}
image=linux-agent-profile-tests:run-$token
label=org.linux-agent-profile.test-run
container=
image_created=no

cleanup() {
    cleanup_status=$?
    trap - 0 HUP INT TERM
    cleanup_failure() {
        printf 'Cleanup failed: %s\n' "$*" >&2
        if [ "$cleanup_status" -eq 0 ]; then
            cleanup_status=1
        fi
    }
    if [ -z "$container" ] && [ -s "$temp/container-id" ]; then
        container=$(cat "$temp/container-id")
    fi
    if [ -n "$container" ]; then
        if container_label=$(docker_local inspect --format "{{index .Config.Labels \"$label\"}}" \
            "$container" 2>/dev/null); then
            if [ "$container_label" = "$token" ]; then
                if ! docker_local rm --force "$container" >/dev/null 2>&1; then
                    cleanup_failure "could not remove test container $container"
                fi
            else
                cleanup_failure "test container $container has an unexpected run label; not removing it"
            fi
        else
            cleanup_failure "could not verify test container $container; not removing it"
        fi
    fi
    if [ "$image_created" = yes ]; then
        if image_label=$(docker_local image inspect --format "{{index .Config.Labels \"$label\"}}" \
            "$image" 2>/dev/null); then
            if [ "$image_label" = "$token" ]; then
                if ! docker_local image rm "$image" >/dev/null 2>&1; then
                    cleanup_failure "could not remove test image $image"
                fi
            else
                cleanup_failure "test image $image has an unexpected run label; not removing it"
            fi
        else
            cleanup_failure "could not verify test image $image; not removing it"
        fi
    fi
    if ! rm -rf -- "$temp"; then
        cleanup_failure "could not remove temporary directory $temp"
    fi
    exit "$cleanup_status"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if docker_local image inspect "$image" >/dev/null 2>&1; then
    die 'The temporary image tag is already in use.'
fi
timeout --signal=TERM --kill-after=10s 900s \
    docker --host=unix:///var/run/docker.sock build \
    --file "$root/tests/Dockerfile" --label "$label=$token" --tag "$image" "$root/tests"
image_created=yes
[ "$(docker_local image inspect --format '{{len .Config.Volumes}}' "$image")" = 0 ] ||
    die 'The test image declares volumes.'
docker_local create --cidfile "$temp/container-id" --label "$label=$token" \
    --network=none --ipc=private --cgroupns=private --user=0 \
    --memory=512m --memory-swap=512m --cpus=2 --pids-limit=128 \
    --security-opt=no-new-privileges \
    --mount "type=bind,src=$root/scripts,dst=$guest_root/scripts,readonly,bind-recursive=disabled,bind-propagation=rprivate" \
    --mount "type=bind,src=$root/tests,dst=$guest_root/tests,readonly,bind-recursive=disabled,bind-propagation=rprivate" \
    --env "LAP_TEST_TOKEN=$token" --entrypoint /usr/bin/timeout "$image" \
    --signal=TERM --kill-after=10s 300s /bin/sh "$guest_root/tests/guest.sh" "$token" >/dev/null
container=$(cat "$temp/container-id")
/bin/sh "$root/tests/validate-container.sh" \
    "$container" "$root" "$guest_root" "$token" "$image"
start_status=0
timeout --signal=TERM --kill-after=10s 330s \
    docker --host=unix:///var/run/docker.sock start --attach "$container" || start_status=$?
[ "$start_status" -eq 0 ] || die "The disposable test failed (attach=$start_status)."
container_status=$(docker_local wait "$container")
[ "$container_status" -eq 0 ] || die "The disposable test failed (guest=$container_status)."
