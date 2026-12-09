#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
if [ ! -f /.dockerenv ] || [ ! -s /run/linux-agent-profile-tests/guest-token ] ||
    [ -z "${LAP_TEST_TOKEN:-}" ] ||
    [ "$(cat /run/linux-agent-profile-tests/guest-token)" != "$LAP_TEST_TOKEN" ]; then
    printf 'FAIL: Static checks require the disposable guest.\n' >&2
    exit 1
fi
cd "$root"
find tests -type f -name '*.sh' -exec sh -c \
    'for file do sh -n "$file" || exit; done' sh {} +
find tests -type f -name '*.sh' -exec shellcheck -s sh {} +
find scripts tests -type f -name '*.py' -exec python3 -I -B tests/compile.py {} +
