#!/bin/sh
set -eu
[ -f /.dockerenv ] && [ -s /run/linux-agent-profile-tests/guest-token ] || exit 70
: >/run/linux-agent-profile-tests/poison-used
exit 99
