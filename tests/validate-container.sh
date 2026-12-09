#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 5 ] || fail 'Expected a container, project path, guest path, token, and image.'
container=$1
root=$2
guest_root=$3
token=$4
image=$5

inspect() {
    command timeout --signal=TERM --kill-after=10s 90s \
        docker --host=unix:///var/run/docker.sock inspect --type container \
        --format "$1" "$container"
}

# Docker formats its own data so the host does not need a JSON parser.
actual=$(inspect '{{.State.Status}}
{{index .Config.Labels "org.linux-agent-profile.test-run"}}
{{.Config.Image}}
{{.Config.User}}
{{len .Config.Volumes}}
{{json .Config.Entrypoint}}
{{json .Config.Cmd}}
{{range .Config.Env}}{{if eq (index (split . "=") 0) "LAP_TEST_TOKEN"}}{{println .}}{{end}}{{end -}}
{{len .Mounts}}
{{len .HostConfig.Mounts}}
{{with .HostConfig -}}
{{not (or .Binds .Tmpfs .VolumesFrom .CapAdd .Devices .DeviceRequests .DeviceCgroupRules .Links .PortBindings .GroupAdd)}}
{{.Privileged}}
{{.NetworkMode}}
{{.IpcMode}}
{{.CgroupnsMode}}
{{json .PidMode}}
{{json .UTSMode}}
{{json .UsernsMode}}
{{json .SecurityOpt}}
{{.Memory}}
{{.MemorySwap}}
{{.NanoCPUs}}
{{json .PidsLimit}}
{{end}}') || fail 'Cannot inspect the disposable guest.'
expected=$(cat <<EOF
created
$token
$image
0
0
["/usr/bin/timeout"]
["--signal=TERM","--kill-after=10s","300s","/bin/sh","$guest_root/tests/guest.sh","$token"]
LAP_TEST_TOKEN=$token
2
2
true
false
none
private
private
""
""
""
["no-new-privileges"]
536870912
536870912
2000000000
128
EOF
)
[ "$actual" = "$expected" ] || fail 'The container does not meet the isolation requirements.'

match_mounts() {
    [ "$1" = "$2
$3" ] || [ "$1" = "$3
$2" ] || fail 'The container does not have the exact read-only source mounts.'
}

actual=$(inspect '{{range .Mounts}}{{printf "%s|%s|%s|%t|%s\n" .Type .Source .Destination .RW .Propagation}}{{end}}') ||
    fail 'Cannot inspect the guest mounts.'
match_mounts "$actual" \
    "bind|$root/scripts|$guest_root/scripts|false|rprivate" \
    "bind|$root/tests|$guest_root/tests|false|rprivate"

actual=$(inspect '{{range .HostConfig.Mounts}}{{printf "%s|%s|%s|%t|%t|%s\n" .Type .Source .Target .ReadOnly .BindOptions.NonRecursive .BindOptions.Propagation}}{{end}}') ||
    fail 'Cannot inspect the requested guest mounts.'
match_mounts "$actual" \
    "bind|$root/scripts|$guest_root/scripts|true|true|rprivate" \
    "bind|$root/tests|$guest_root/tests|true|true|rprivate"
