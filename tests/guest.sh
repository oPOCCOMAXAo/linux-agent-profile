#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || fail 'Guest root is required.'
[ -f /.dockerenv ] || fail 'The Docker guest marker is absent.'
[ ! -e /var/run/docker.sock ] || fail 'A Docker socket is present in the guest.'
[ "$#" -eq 1 ] && [ -n "${LAP_TEST_TOKEN:-}" ] &&
    [ "$1" = "$LAP_TEST_TOKEN" ] || fail 'Guest token mismatch.'
grep -qx 'ID=ubuntu' /etc/os-release || fail 'Ubuntu is required.'
grep -Eq '^VERSION_ID="?26\.04"?$' /etc/os-release || fail 'Ubuntu 26.04 is required.'
for guarded in /home /etc/passwd /etc/shadow /etc/group /etc/gshadow /var/lib /run; do
    [ "$(findmnt -n -o TARGET -T "$guarded")" = / ] ||
        fail "Unexpected guest mount: $guarded"
done
tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
# shellcheck source=tests/paths.sh
. "$tests/paths.sh"
[ "$tests" = "$guest_root/tests" ] || fail 'Unexpected guest test path.'
for mounted in "$guest_root/scripts" "$guest_root/tests"; do
    [ "$(findmnt -n -o TARGET -T "$mounted")" = "$mounted" ] ||
        fail 'A required source mount is absent.'
    case ,$(findmnt -n -o VFS-OPTIONS -T "$mounted"), in
        *,ro,*) ;;
        *) fail 'A source mount is writable.' ;;
    esac
done
[ ! -e /var/lib/linux-agent-profile ] || fail 'The image contains profile state.'

python_program=$guest_root/scripts/$program_name
state=/var/lib/linux-agent-profile
profiles=$state/profiles
scratch=/run/linux-agent-profile-tests
mkdir -m 0700 "$scratch"
printf '%s\n' "$LAP_TEST_TOKEN" >"$scratch/guest-token"
# Keep later directory moves from copying image files and changing their inodes.
mv /home "$scratch/image-home"
cp -a "$scratch/image-home" /home
rm -rf "$scratch/image-home"
wrapped=
children=
sshd_pid=
state_lock=/nonexistent-lap-test-lock

restore_command() {
    if [ -n "$wrapped" ]; then
        mv -f "$wrapped.lap-test-real" "$wrapped"
        wrapped=
    fi
}

guest_cleanup() {
    guest_status=$?
    trap - 0 HUP INT TERM
    for child in $children; do
        kill "$child" 2>/dev/null || :
    done
    if [ -n "$sshd_pid" ]; then
        kill "$sshd_pid" 2>/dev/null || :
        wait "$sshd_pid" 2>/dev/null || :
    fi
    restore_command
    exit "$guest_status"
}
trap guest_cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

equal() {
    [ "$1" = "$2" ] || fail "$3"
}

no_password_output() {
    if [ "$#" -eq 0 ]; then
        set -- "$scratch/out" "$scratch/err"
    fi
    awk -F: 'length($2) > 5 { print $2 }' /etc/shadow >"$scratch/secrets"
    if [ -s "$scratch/secrets" ] &&
        grep -Fq -f "$scratch/secrets" "$@"; then
        fail 'A command printed password data.'
    fi
    if grep -Eq -- '-----BEGIN .*PRIVATE KEY-----' "$@"; then
        fail 'A command printed a private key.'
    fi
}

expect() {
    expected=$1
    description=$2
    shift 2
    result=0
    "$@" >"$scratch/out" 2>"$scratch/err" || result=$?
    no_password_output
    case $expected in
        fail)
            [ "$result" -ne 0 ] || fail "$description: unexpected success"
            [ -s "$scratch/err" ] || fail "$description: no error on stderr"
            ;;
        *)
            equal "$result" "$expected" "$description: wrong exit status ($result)"
            if [ "$expected" -ne 0 ]; then
                [ -s "$scratch/err" ] || fail "$description: no error on stderr"
            fi
            ;;
    esac
}

ok() {
    printf 'PASS: %s\n' "$1"
}

# Hashes keep password fields out of test output. Exclude access times, which reads change.
snapshot() {
    snapshot_dest=$1
    shift
    {
        sha256sum /etc/passwd /etc/shadow /etc/group /etc/gshadow
        stat -c '%n|%u|%g|%a|%s|%y|%z' /etc/passwd /etc/shadow /etc/group /etc/gshadow
        for snapshot_path do
            if [ -e "$snapshot_path" ] || [ -L "$snapshot_path" ]; then
                find "$snapshot_path" ! -path "$state_lock" \
                    -printf '%p|%y|%m|%U|%G|%i|%s|%T@|%C@|%l\n' | sort
                tar --sort=name --exclude="$state_lock" --exclude="${state_lock#/}" \
                    -cf "$scratch/tree.tar" -- "$snapshot_path" 2>/dev/null
                sha256sum "$scratch/tree.tar"
            else
                printf 'absent: %s\n' "$snapshot_path"
            fi
            if [ "$snapshot_path" = "$state" ] &&
                { [ -e "$state_lock" ] || [ -L "$state_lock" ]; }; then
                stat -c '%N|%u|%g|%a|%i' "$state_lock"
            fi
        done
    } >"$snapshot_dest"
}

unchanged() {
    cmp -s "$1" "$2" || fail "$3"
}

reject_unchanged() {
    reject_description=$1
    shift
    snapshot "$scratch/before" /home /root "$state"
    expect fail "$reject_description" "$python_program" "$@"
    snapshot "$scratch/after" /home /root "$state"
    unchanged "$scratch/before" "$scratch/after" "$reject_description changed data"
}

record_list() {
    if [ -d "$profiles" ]; then
        find "$profiles" -mindepth 1 -maxdepth 1 -print | sort
    fi
}

before_record() {
    record_list >"$scratch/records-before"
}

new_record() {
    record_list >"$scratch/records-after"
    comm -13 "$scratch/records-before" "$scratch/records-after" >"$scratch/record-new"
    equal "$(wc -l <"$scratch/record-new" | tr -d ' ')" 1 'Expected one new record.'
    record=$(cat "$scratch/record-new")
    [ -f "$record" ] && [ ! -L "$record" ] || fail 'The record is not a regular file.'
    equal "$(stat -c '%u:%g:%a:%h' "$record")" 0:0:600:1 'Unsafe record metadata.'
}

record_stamp() {
    stat -c '%i|%u|%g|%a|%s|%y|%z' "$1"
    sha256sum "$1"
}

linked_record_stamp() {
    # Removing a link changes the link count and change time.
    stat -c '%i|%u|%g|%a|%s|%y' "$1"
    sha256sum "$1"
}

disown_regular_record() {
    disown_name=$1
    disown_record=$2
    cp -p "$disown_record" "$scratch/disown-record"
    for directory in "$state" "$profiles"; do
        equal "$(stat -c '%u:%g:%a' "$directory")" 0:0:700 'Untrusted state directory.'
    done
    for record_metadata in trusted mode owner hardlink; do
        cp -p "$scratch/disown-record" "$disown_record"
        case $record_metadata in
            mode) chmod 0666 "$disown_record" ;;
            owner) chown nobody:nogroup "$disown_record" ;;
            hardlink)
                ln "$disown_record" "$scratch/record-link"
                equal "$(stat -c %h "$scratch/record-link")" 2 'Missing record hard link.'
                linked_record_stamp "$scratch/record-link" >"$scratch/link-before"
                ;;
        esac
        for command in setup own; do
            reject_unchanged "$record_metadata record in $command" "$command" "$disown_name"
        done
        snapshot "$scratch/before" /home
        expect 0 "disown $record_metadata regular record" \
            "$python_program" disown "$disown_name"
        snapshot "$scratch/after" /home
        unchanged "$scratch/before" "$scratch/after" 'Disown changed account data.'
        [ ! -e "$disown_record" ] && [ ! -L "$disown_record" ] ||
            fail 'Disown kept a regular record.'
        if [ "$record_metadata" = hardlink ]; then
            equal "$(stat -c %h "$scratch/record-link")" 1 'Wrong remaining link count.'
            linked_record_stamp "$scratch/record-link" >"$scratch/link-after"
            unchanged "$scratch/link-before" "$scratch/link-after" 'The linked record changed.'
            rm "$scratch/record-link"
        fi
    done
    expect 0 'repeat regular record disown' "$python_program" disown "$disown_name"
}

account_ok() {
    account_name=$1
    account_uid=$(id -u "$account_name")
    account_gid=$(id -g "$account_name")
    [ "$account_uid" -ge "$uid_min" ] || fail "$account_name is not a regular account."
    equal "$(awk -F: -v n="$account_name" '$1 == n {print $3}' /etc/passwd)" \
        "$account_uid" 'The account is not local.'
    equal "$(awk -F: -v n="$account_name" '$1 == n {print $6 ":" $7}' /etc/passwd)" \
        "/home/$account_name:/bin/bash" 'Wrong home or shell.'
    awk -F: -v n="$account_name" '
        $1 == n {
            count++
            if (NF != 9 || $2 !~ /^[!*]/ || $3 ~ /^0+$/ ||
                ($5 != "" && $5 != "-1") || ($7 != "" && $7 != "-1") ||
                ($8 != "" && $8 != "-1")) bad=1
        }
        END { exit (bad || count != 1) }
    ' /etc/shadow || fail 'The password lock or account availability is wrong.'
    [ -d "/home/$account_name" ] && [ ! -L "/home/$account_name" ] ||
        fail 'The profile home is not a directory.'
    equal "$(stat -c '%u:%g:%a' "/home/$account_name")" \
        "$account_uid:$account_gid:700" 'Wrong home metadata.'
}

profile_directories_ok() {
    profile_ids=$(id -u "$1"):$(id -g "$1")
    for profile_dir in "/home/$1/workspace" "/home/$1/.config" "/home/$1/.config/opencode"; do
        [ -d "$profile_dir" ] && [ ! -L "$profile_dir" ] ||
            fail "Expected a profile directory: $profile_dir"
        equal "$(stat -c '%u:%g:%a' "$profile_dir")" "$profile_ids:700" \
            "Wrong profile directory owner, group, or mode: $profile_dir"
    done
}

new_account_ok() {
    account_ok "$1"
    equal "$(id -gn "$1")" "$1" 'The primary group is not private.'
    equal "$(id -G "$1")" "$(id -g "$1")" 'Unexpected supplementary groups.'
    equal "$(awk -F: -v n="$1" '$1 == n {print $3}' /etc/group)" \
        "$(id -g "$1")" 'The primary group is not local.'
}

wrap_command() {
    [ -z "$wrapped" ] || fail 'A command wrapper is already active.'
    wrapped=$(command -v "$1")
    [ -f "$wrapped" ] && [ ! -e "$wrapped.lap-test-real" ] || fail 'Unsafe wrapper path.'
    mv "$wrapped" "$wrapped.lap-test-real"
    cp "$tests/fixtures/$2" "$wrapped"
    chmod 0755 "$wrapped"
    sh -n "$wrapped"
    shellcheck -s sh "$wrapped"
}

[ -f "$python_program" ] || fail 'The Python production script is absent.'
/bin/sh "$tests/check.sh"
[ -x "$python_program" ] || fail 'The Python production script is not executable.'
# shellcheck source=tests/fixtures/ssh-support.sh
. "$tests/fixtures/ssh-support.sh"
ssh_fixture_start
/usr/bin/python3 -I -B "$tests/fixtures/ssh-security-regressions.py" "$python_program" identity
uid_min=$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs)
[ -n "$uid_min" ] || fail 'UID_MIN is absent.'
snapshot "$scratch/interface-before" /home /root "$state"
for help in help -h --help; do
    expect 0 'root help' "$python_program" "$help"
    [ -s "$scratch/out" ] || fail 'Help is empty.'
    expect 0 'non-root help' runuser -u nobody -- "$python_program" "$help"
    grep -Fq 'ssh remove <profile>' "$scratch/out" || fail 'SSH removal help is absent.'
    expect 0 'non-root Python help' runuser -u nobody -- \
        /usr/bin/python3 -I -B "$python_program" "$help"
done
expect 2 'missing command' "$python_program"
expect 2 'unknown command' "$python_program" unknown
expect 2 'missing SSH action' "$python_program" ssh
expect 2 'unknown SSH action' "$python_program" ssh add work
expect 2 'missing SSH profile' "$python_program" ssh remove
expect 2 'extra SSH argument' "$python_program" ssh remove work extra
expect 2 'unsupported SSH option' "$python_program" setup --ssh work
expect 1 'SSH removal under sudo' "$python_program" ssh remove work
for invalid in '' root ../work 'bad name' --dolphin; do
    expect 2 'invalid SSH profile' remove_client "$caller" "$invalid"
done
for help in help -h --help; do
    expect 2 'extra help argument' "$python_program" "$help" extra
done
for command in setup own disown; do
    expect 2 'missing profile' "$python_program" "$command"
    expect 2 'extra argument' "$python_program" "$command" work extra
    for invalid in '' root Root WORK 1work -work --help ../work a/b 'a b' 'a	b' \
        'a.b' 'é' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; do
        expect 2 'invalid name' "$python_program" "$command" "$invalid"
    done
    expect fail 'non-root command' runuser -u nobody -- "$python_program" "$command" work
done
snapshot "$scratch/interface-after" /home /root "$state"
unchanged "$scratch/interface-before" "$scratch/interface-after" 'Interface errors changed data.'
ok 'syntax, ShellCheck, interface, name errors, and root checks'

expect 0 'absent disown' "$python_program" disown lap_absent
[ ! -e "$state" ] && [ ! -L "$state" ] || fail 'Absent disown created state.'
reject_ssh_unchanged 'invalid caller before state initialization' \
    env SUDO_UID=0 "$python_program" setup lap_bad_initial_caller
[ ! -e "$state" ] && [ ! -L "$state" ] || fail 'Invalid caller created state.'
[ ! -e "$caller_key" ] || fail 'Invalid caller generated a private key.'
[ ! -e /usr/bin/dolphin ] && [ ! -e /usr/lib/qt6/plugins/kf6/kio/sftp.so ] ||
    fail 'Plain setup requires a test guest without Dolphin or the SFTP worker.'
wrap_command ssh-keygen ssh-keygen-caller.sh
before_record
for index in 1 2 3; do
    "$python_program" setup work >"$scratch/fresh-$index.out" 2>"$scratch/fresh-$index.err" &
    children="$children $!"
done
for child in $children; do
    wait "$child" || fail 'Concurrent fresh-state setup failed.'
done
children=
no_password_output "$scratch"/fresh-*.out "$scratch"/fresh-*.err
new_record
work_record=$record
state_lock=$(find "$state" -mindepth 1 -maxdepth 1 -type f -print)
[ -n "$state_lock" ] || fail 'No persistent state lock file was found.'
equal "$(printf '%s\n' "$state_lock" | wc -l | tr -d ' ')" 1 'Ambiguous state lock file.'
equal "$(stat -c '%u:%g:%a:%h' "$state_lock")" 0:0:600:1 'Unsafe initial state lock.'
lock_inode=$(stat -c %i "$state_lock")
equal "$(awk -F: '$1 == "work" {n++} END {print n+0}' /etc/passwd)" 1 \
    'Fresh-state setup made duplicate accounts.'
before_record
expect 0 'first pet setup through Python' /usr/bin/python3 -I -B "$python_program" setup pet
new_record
pet_record=$record
restore_command
client_config_ok "$caller" pet work
record_stamp "$caller_config" >"$scratch/installed-config"
plain_places=$caller_home/.local/share/user-places.xbel
[ ! -e "$plain_places" ] && [ ! -L "$plain_places" ] || fail 'Plain setup created Places.'
[ -s "$ssh_public/keygen-audit" ] || fail 'Caller key operations were not checked.'
new_account_ok work
new_account_ok pet
profile_directories_ok work
profile_directories_ok pet
[ "$(id -u work)" != "$(id -u pet)" ] || fail 'Duplicate profile UIDs.'
[ "$(id -g work)" != "$(id -g pet)" ] || fail 'Duplicate profile GIDs.'
for directory in "$state" "$profiles"; do
    equal "$(stat -c '%u:%g:%a' "$directory")" 0:0:700 'Unsafe state directory.'
done
printf 'keep this file\n' >/home/work/keep
mkdir /home/work/nested
printf 'keep nested ownership and mode\n' >/home/work/nested/keep
chown -R nobody:nogroup /home/work/nested
chmod 0751 /home/work/nested
chmod 0640 /home/work/nested/keep /home/work/keep
for profile_dir in /home/work/workspace /home/work/.config/opencode; do
    printf 'keep profile data\n' >"$profile_dir/keep"
    chown work:work "$profile_dir/keep"
    chmod 0640 "$profile_dir/keep"
    chmod 0750 "$profile_dir"
done
chmod 0755 /home/work/.config
snapshot "$scratch/before" /home "$state"
expect 0 'repeat work setup' "$python_program" setup work
expect 0 'repeat pet setup' "$python_program" setup pet
snapshot "$scratch/after" /home "$state"
unchanged "$scratch/before" "$scratch/after" 'Repeat setup changed stable data.'
ok 'fresh-state concurrent initialization, new profiles, and unchanged repeat setup'

rmdir /home/pet/workspace /home/pet/.config/opencode
chmod 2750 /home/pet/.config
expect 0 'repair missing profile directories' "$python_program" setup pet
equal "$(stat -c %a /home/pet/.config)" 2750 'Setup changed the setgid parent.'
chmod 00700 /home/pet/.config
profile_directories_ok pet

snapshot "$scratch/nested-before" /home/work/nested
chown root:root /home/work
chmod 0777 /home/work
expect 0 'top-level home repair' "$python_program" setup work
account_ok work
snapshot "$scratch/nested-after" /home/work/nested
unchanged "$scratch/nested-before" "$scratch/nested-after" 'Recursive home repair.'
mv /home/work "$scratch/saved-work-home"
expect 0 'missing managed home' "$python_program" setup work
account_ok work
profile_directories_ok work
[ -f "$scratch/saved-work-home/keep" ] || fail 'Existing data was removed.'
for password in empty usable; do
    case $password in
        empty) passwd -d work >/dev/null ;;
        usable) printf 'work:Only-a-disposable-test-password-42\n' | chpasswd ;;
    esac
    expect 0 'password repair' "$python_program" setup work
    account_ok work
done
for last_change in 0 00; do
    chage -d 0 -M 1 work
    usermod -f 1 -e 2001-01-01 work
    if [ "$last_change" = 00 ]; then
        # Account tools normalize numbers, so this fixture needs a direct guest edit.
        sed -i 's/^work:\([^:]*\):0:/work:\1:00:/' /etc/shadow
    fi
    equal "$(awk -F: '$1 == "work" {print $3}' /etc/shadow)" "$last_change" \
        'Wrong forced-change fixture.'
    expect 0 'forced password change and expiry repair' "$python_program" setup work
    account_ok work
done
expect fail 'work cannot read pet home' runuser -u work -- ls /home/pet
expect fail 'pet cannot read work home' runuser -u pet -- ls /home/work
ok 'home and password repair, no recursive changes, and private homes'

groupadd lap_extra
groupadd lap_primary
mkdir /srv/lap-existing-home
useradd -M -g lap_primary -G lap_extra -d /srv/lap-existing-home -s /bin/dash \
    -c 'Existing account fixture' -e 2001-01-01 lap_existing
printf 'lap_existing:Another-disposable-password-42\n' | chpasswd
printf 'old home content\n' >/srv/lap-existing-home/keep
chown lap_existing:lap_primary /srv/lap-existing-home
chmod 0751 /srv/lap-existing-home
chmod 0604 /srv/lap-existing-home/keep
existing_uid=$(id -u lap_existing)
existing_gid=$(id -g lap_existing)
existing_groups=$(id -G lap_existing)
reject_unchanged 'unmanaged existing user' setup lap_existing
snapshot "$scratch/own-before" /home /srv/lap-existing-home
before_record
expect 0 'own unusual existing account' "$python_program" own lap_existing
new_record
existing_record=$record
snapshot "$scratch/own-after" /home /srv/lap-existing-home
unchanged "$scratch/own-before" "$scratch/own-after" 'Own changed the account or files.'
record_stamp "$existing_record" >"$scratch/stamp-before"
expect 0 'repeat own' "$python_program" own lap_existing
record_stamp "$existing_record" >"$scratch/stamp-after"
unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'Repeat own rewrote the record.'
snapshot "$scratch/own-after" /home /srv/lap-existing-home
unchanged "$scratch/own-before" "$scratch/own-after" 'Repeat own changed account data.'
tar --sort=name -cf "$scratch/old-home.tar" /srv/lap-existing-home 2>/dev/null
expect 0 'setup after own' "$python_program" setup lap_existing
account_ok lap_existing
profile_directories_ok lap_existing
equal "$(id -u lap_existing):$(id -g lap_existing)" "$existing_uid:$existing_gid" \
    'Setup changed the registered identity.'
equal "$(id -G lap_existing)" "$existing_groups" 'Setup changed supplementary groups.'
tar --sort=name -cf "$scratch/new-home.tar" /srv/lap-existing-home 2>/dev/null
unchanged "$scratch/old-home.tar" "$scratch/new-home.tar" 'Setup moved or changed the old home.'
[ ! -e /home/lap_existing/keep ] || fail 'Setup copied the old home.'
ok 'own changes tracking only; explicit setup keeps identity, groups, and old home'

mkfifo /home/lap_existing/test-ready
chown lap_existing:lap_primary /home/lap_existing/test-ready
runuser -u lap_existing -- /bin/sh -c \
    'printf "%s\n" "$$" > /home/lap_existing/test-ready; exec sleep 300' \
    >"$scratch/process.out" 2>"$scratch/process.err" &
process=$!
children=$process
IFS= read -r account_process </home/lap_existing/test-ready
kill -0 "$account_process" || fail 'The account process did not start.'
snapshot "$scratch/disown-before" /home /srv/lap-existing-home
record_stamp "$work_record" >"$scratch/stamp-before"
expect 0 'disown' "$python_program" disown lap_existing
[ ! -e "$existing_record" ] || fail 'Disown left the record.'
expect 0 'repeat disown' "$python_program" disown lap_existing
kill -0 "$process" || fail 'Disown stopped an account process.'
kill -0 "$account_process" || fail 'Disown stopped the running account command.'
snapshot "$scratch/disown-after" /home /srv/lap-existing-home
unchanged "$scratch/disown-before" "$scratch/disown-after" 'Disown changed account data.'
record_stamp "$work_record" >"$scratch/stamp-after"
unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'Disown changed another record.'
reject_unchanged 'setup after disown' setup lap_existing
before_record
expect 0 'own after disown' "$python_program" own lap_existing
new_record
existing_record=$record
expect 0 'setup after renewed own' "$python_program" setup lap_existing
kill "$process" 2>/dev/null || :
wait "$process" 2>/dev/null || :
children=
rm /home/lap_existing/test-ready
ok 'disown changes tracking only, including running processes'

groupadd lap_collision
reject_unchanged 'local group collision' setup lap_collision
for object in directory file symlink dangling; do
    case $object in
        directory) mkdir /home/lap_path_conflict ;;
        file) printf 'do not change\n' >/home/lap_path_conflict ;;
        symlink) ln -s /home/pet /home/lap_path_conflict ;;
        dangling) ln -s /home/lap_no_target /home/lap_path_conflict ;;
    esac
    reject_unchanged 'unmanaged home path' setup lap_path_conflict
    case $object in
        directory) rmdir /home/lap_path_conflict ;;
        *) rm /home/lap_path_conflict ;;
    esac
done
mv /home/work "$scratch/work-home"
for target in "$scratch/work-home" "$scratch/no-home"; do
    ln -s "$target" /home/work
    reject_unchanged 'managed symlink home' setup work
    rm /home/work
done
printf 'not a directory\n' >/home/work
reject_unchanged 'managed regular-file home' setup work
rm /home/work
mv "$scratch/work-home" /home/work
reject_unchanged 'missing own account' own lap_missing
useradd -r -M -s /usr/sbin/nologin lap_system
reject_unchanged 'system own account' own lap_system
reject_unchanged 'reserved nobody account' own nobody
useradd -M -o -u "$(id -u work)" -g "$(id -g work)" lap_duplicate
reject_unchanged 'ambiguous own UID' own lap_duplicate
reject_unchanged 'ambiguous tracked UID' own work
userdel lap_duplicate
ok 'local conflicts, unsafe homes, missing and ambiguous accounts'

# The wrapper simulates NSS. Other lookups use the real guest getent.
useradd -M lap_split
split_uid=$(id -u lap_split)
split_gid=$(id -g lap_split)
printf '%s\n' "$split_uid" >"$scratch/split-uid"
printf '%s\n' "$split_gid" >"$scratch/split-gid"
wrap_command getent getent-nss.sh
printf 'remote\n' >"$scratch/nss-mode"
reject_unchanged 'simulated nonlocal own account' own lap_remote
reject_unchanged 'simulated NSS user collision' setup lap_remote
reject_unchanged 'simulated NSS group collision' setup lap_netgroup
for nss_mode in split-name split-uid split-gid; do
    printf '%s\n' "$nss_mode" >"$scratch/nss-mode"
    reject_unchanged 'simulated local/NSS identity mismatch' own lap_split
done
printf 'hidden\n' >"$scratch/nss-mode"
reject_unchanged 'local user hidden from NSS' setup lap_split
restore_command
ok 'simulated nonlocal NSS and local/NSS identity conflicts'

cp -p "$work_record" "$scratch/saved-record"
cp "$pet_record" "$work_record"
reject_unchanged 'another profile record in setup' setup work
reject_unchanged 'another profile record in own' own work
cp -p "$scratch/saved-record" "$work_record"
printf '%s\n' ': > /run/linux-agent-profile-tests/evaluated' 'invalid record' \
    >"$work_record"
disown_regular_record work "$work_record"
[ ! -e "$scratch/evaluated" ] || fail 'A record was evaluated as shell code.'
before_record
expect 0 'own after corrupt disown' "$python_program" own work
new_record
work_record=$record
before_record
expect 0 'stale fixture' "$python_program" setup lap_stale
new_record
stale_record=$record
userdel lap_stale
disown_regular_record lap_stale "$stale_record"
expect 0 'remove client rule without account or record' remove_client "$caller" lap_stale
before_record
expect 0 'identity fixture' "$python_program" setup lap_identity
new_record
identity_record=$record
for changed_identity in uid gid; do
    case $changed_identity in
        uid) usermod -u 48001 lap_identity ;;
        gid) groupadd -g 48002 lap_changed_group; usermod -g lap_changed_group lap_identity ;;
    esac
    reject_unchanged 'changed identity setup' setup lap_identity
    reject_unchanged 'changed identity own' own lap_identity
    snapshot "$scratch/before" /home
    expect 0 'disown changed identity' "$python_program" disown lap_identity
    [ ! -e "$identity_record" ] || fail 'Disown kept the old identity.'
    snapshot "$scratch/after" /home
    unchanged "$scratch/before" "$scratch/after" 'Disown changed the new identity.'
    before_record
    expect 0 'explicit own new identity' "$python_program" own lap_identity
    new_record
    identity_record=$record
    snapshot "$scratch/binding-before" "$caller_home/.ssh"
    expect 1 'refuse stale SSH identity after own' "$python_program" setup lap_identity
    snapshot "$scratch/binding-after" "$caller_home/.ssh"
    unchanged "$scratch/binding-before" "$scratch/binding-after" 'Setup replaced a stale SSH rule.'
    expect 0 'remove stale SSH identity' remove_client "$caller" lap_identity
    expect 0 'setup new identity' "$python_program" setup lap_identity
    account_ok lap_identity
done
ok 'corrupt, stale, and changed-identity records'

for unsafe_directory in "$profiles" "$state"; do
    for unsafe_kind in mode owner symlink dangling; do
        case $unsafe_kind in
            mode) chmod 0777 "$unsafe_directory" ;;
            owner) chown nobody "$unsafe_directory" ;;
            symlink|dangling)
                mv "$unsafe_directory" "$scratch/unsafe-directory"
                if [ "$unsafe_kind" = symlink ]; then
                    ln -s "$scratch/unsafe-directory" "$unsafe_directory"
                else
                    ln -s "$scratch/no-state-directory" "$unsafe_directory"
                fi
                ;;
        esac
        snapshot "$scratch/target-before" "$scratch/unsafe-directory"
        for command in setup own disown; do
            reject_unchanged 'unsafe state directory' "$command" work
        done
        snapshot "$scratch/target-after" "$scratch/unsafe-directory"
        unchanged "$scratch/target-before" "$scratch/target-after" 'A symlink target changed.'
        case $unsafe_kind in
            mode) chmod 0700 "$unsafe_directory" ;;
            owner) chown root "$unsafe_directory" ;;
            symlink|dangling)
                rm "$unsafe_directory"
                mv "$scratch/unsafe-directory" "$unsafe_directory"
                ;;
        esac
    done
done
for record_kind in symlink dangling directory fifo; do
    mv "$work_record" "$scratch/unsafe-record"
    record_stamp "$scratch/unsafe-record" >"$scratch/stamp-before"
    case $record_kind in
        symlink) ln -s "$scratch/unsafe-record" "$work_record" ;;
        dangling) ln -s "$scratch/no-record" "$work_record" ;;
        directory) mkdir "$work_record" ;;
        fifo) mkfifo "$work_record" ;;
    esac
    for command in setup own disown; do
        reject_unchanged 'unsafe record path' "$command" work
    done
    record_stamp "$scratch/unsafe-record" >"$scratch/stamp-after"
    unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'The record symlink target changed.'
    case $record_kind in
        symlink|dangling|fifo) rm "$work_record" ;;
        directory) rmdir "$work_record" ;;
    esac
    mv "$scratch/unsafe-record" "$work_record"
done
mv "$state_lock" "$scratch/unsafe-lock"
record_stamp "$scratch/unsafe-lock" >"$scratch/stamp-before"
ln -s "$scratch/unsafe-lock" "$state_lock"
for command in setup own disown; do
    reject_unchanged 'symlink lock file' "$command" work
done
record_stamp "$scratch/unsafe-lock" >"$scratch/stamp-after"
unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'The lock symlink target changed.'
rm "$state_lock"
mv "$scratch/unsafe-lock" "$state_lock"
for unsafe_file in "$work_record" "$state_lock"; do
    for unsafe_kind in mode owner hardlink; do
        case $unsafe_kind in
            mode) chmod 0666 "$unsafe_file" ;;
            owner) chown nobody "$unsafe_file" ;;
            hardlink) ln "$unsafe_file" "$scratch/unsafe-file-link" ;;
        esac
        for command in setup own; do
            reject_unchanged 'unsafe state file metadata' "$command" work
        done
        if [ "$unsafe_file" = "$state_lock" ]; then
            reject_unchanged 'unsafe lock metadata in disown' disown work
        fi
        case $unsafe_kind in
            mode) chmod 0600 "$unsafe_file" ;;
            owner) chown root "$unsafe_file" ;;
            hardlink) rm "$scratch/unsafe-file-link" ;;
        esac
    done
done
for parent in /home /var/lib; do
    parent_mode=$(stat -c %a "$parent")
    parent_commands=setup
    [ "$parent" != /var/lib ] || parent_commands='setup own disown'
    chmod 0777 "$parent"
    for command in $parent_commands; do
        reject_unchanged 'writable parent directory' "$command" work
    done
    chmod "$parent_mode" "$parent"
    chown nobody "$parent"
    for command in $parent_commands; do
        reject_unchanged 'untrusted parent owner' "$command" work
    done
    chown root "$parent"
done
mv /home "$scratch/home-parent"
ln -s "$scratch/home-parent" /home
snapshot "$scratch/target-before" "$scratch/home-parent"
reject_unchanged 'symlink home parent' setup work
snapshot "$scratch/target-after" "$scratch/home-parent"
unchanged "$scratch/target-before" "$scratch/target-after" 'The home parent target changed.'
rm /home
mv "$scratch/home-parent" /home
ok 'unsafe state paths, lock, records, and parent directories'

mkdir "$scratch/poison"
for command in id getent useradd usermod mkdir flock; do
    cp "$tests/fixtures/poison.sh" "$scratch/poison/$command"
    chmod 0755 "$scratch/poison/$command"
done
# The child shell must expand its own positional argument.
# shellcheck disable=SC2016
expect 0 'trusted command path and restrictive umask' env PATH="$scratch/poison" \
    /bin/sh -c 'umask 000; exec "$1" setup lap_path' sh "$python_program"
[ ! -e "$scratch/poison-used" ] || fail 'The caller PATH supplied an account command.'
new_account_ok lap_path
for valid_name in a lap-name_1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; do
    expect 0 'valid name boundary' "$python_program" setup "$valid_name"
    new_account_ok "$valid_name"
done
wrap_command useradd useradd-before.sh
rm "$wrapped"
reject_unchanged 'missing account dependency' setup lap_missing_dependency
restore_command
ok 'trusted command path and caller umask'

before_record
for index in 1 2 3; do
    "$python_program" setup lap_race >"$scratch/race-$index.out" 2>"$scratch/race-$index.err" &
    children="$children $!"
done
for child in $children; do
    wait "$child" || fail 'Concurrent first setup failed.'
done
children=
no_password_output "$scratch"/race-*.out "$scratch"/race-*.err
new_record
race_record=$record
new_account_ok lap_race
equal "$(awk -F: '$1 == "lap_race" {n++} END {print n+0}' /etc/passwd)" 1 \
    'Concurrent setup made duplicate accounts.'
expect 0 'serial disown reference' "$python_program" disown lap_race
reject_unchanged 'serial untracked setup reference' setup lap_race
untracked_setup_status=$result
cp "$scratch/out" "$scratch/untracked-setup.out"
cp "$scratch/err" "$scratch/untracked-setup.err"
for order in 'setup own disown' 'setup disown own' 'own setup disown' \
    'own disown setup' 'disown setup own' 'disown own setup'; do
    expect 0 'race initial tracking' "$python_program" own lap_race
    snapshot "$scratch/race-before" /home
    record_list >"$scratch/race-records-before"
    for command in $order; do
        (
            race_status=0
            "$python_program" "$command" lap_race >"$scratch/$command.out" \
                2>"$scratch/$command.err" || race_status=$?
            printf '%s\n' "$race_status" >"$scratch/$command.status"
        ) &
        children="$children $!"
    done
    for child in $children; do
        wait "$child" || fail 'A concurrent test process failed.'
    done
    children=
    no_password_output "$scratch/setup.out" "$scratch/setup.err" \
        "$scratch/own.out" "$scratch/own.err" "$scratch/disown.out" "$scratch/disown.err"
    equal "$(cat "$scratch/own.status")" 0 'Concurrent own failed.'
    equal "$(cat "$scratch/disown.status")" 0 'Concurrent disown failed.'
    setup_status=$(cat "$scratch/setup.status")
    # A serial setup can fail only when disown removed the record before setup.
    case $setup_status in
        0) ;;
        "$untracked_setup_status")
            unchanged "$scratch/untracked-setup.out" "$scratch/setup.out" \
                'Concurrent setup output differs from the serial failure.'
            unchanged "$scratch/untracked-setup.err" "$scratch/setup.err" \
                'Concurrent setup did not fail for the serial untracked-account reason.'
            ;;
        *) fail 'Concurrent setup returned an impossible serial status.' ;;
    esac
    snapshot "$scratch/race-after" /home
    unchanged "$scratch/race-before" "$scratch/race-after" 'Concurrent tracking changed data.'
    record_list >"$scratch/race-records-after"
    if [ -e "$race_record" ]; then
        unchanged "$scratch/race-records-before" "$scratch/race-records-after" \
            'Concurrent commands left extra records.'
        record_stamp "$race_record" >"$scratch/stamp-before"
        expect 0 'validate concurrent record' "$python_program" own lap_race
        record_stamp "$race_record" >"$scratch/stamp-after"
        unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'Concurrent record was partial.'
    else
        grep -Fxv "$race_record" "$scratch/race-records-before" >"$scratch/race-expected"
        unchanged "$scratch/race-expected" "$scratch/race-records-after" \
            'Concurrent disown changed other records.'
        reject_unchanged 'untracked concurrent result' setup lap_race
    fi
done
equal "$(stat -c %i "$state_lock")" "$lock_inode" 'Concurrent commands replaced the state lock.'
equal "$(stat -c '%u:%g:%a:%h' "$state_lock")" 0:0:600:1 'Unsafe final state lock.'
ok 'concurrent setup, own, and disown have valid serial results'

groupadd -g 47011 lap_numeric
useradd -M -u 47010 -g lap_numeric lap_numeric
useradd -M -u 47012 -g root lap_zero_gid
/usr/bin/python3 -I -B "$tests/fixtures/numeric-names.py" add
touch "$scratch/numeric-owner"
chown 47010:47011 "$scratch/numeric-owner"
equal "$(stat -c '%u:%g' "$scratch/numeric-owner")" 47022:47023 \
    'The numeric UID/GID name fixture is not active.'
chown 0:0 "$scratch/numeric-owner"
equal "$(stat -c '%u:%g' "$scratch/numeric-owner")" 47020:47021 \
    'The numeric zero name fixture is not active.'
mv "$state" "$scratch/saved-state"
for numeric_profile in lap_numeric lap_zero_gid; do
    snapshot "$scratch/numeric-before" /home
    before_record
    expect 0 'own with numeric names' "$python_program" own "$numeric_profile"
    new_record
    snapshot "$scratch/numeric-after" /home
    unchanged "$scratch/numeric-before" "$scratch/numeric-after" \
        'Own with numeric names changed account data.'
    for directory in "$state" "$profiles"; do
        equal "$(stat -c '%u:%g:%a' "$directory")" 0:0:700 \
            'Numeric zero names changed state directory ownership.'
    done
    equal "$(stat -c '%u:%g:%a:%h' "$state_lock")" 0:0:600:1 \
        'Numeric zero names changed state lock ownership.'
    expect 0 'setup with numeric names' "$python_program" setup "$numeric_profile"
    account_ok "$numeric_profile"
    chown nobody:nogroup "/home/$numeric_profile"
    chmod 0777 "/home/$numeric_profile"
    expect 0 'repair with numeric names' "$python_program" setup "$numeric_profile"
    account_ok "$numeric_profile"
    record_stamp "$record" >"$scratch/numeric-record-before"
    expect 0 'repeat own with numeric names' "$python_program" own "$numeric_profile"
    record_stamp "$record" >"$scratch/numeric-record-after"
    unchanged "$scratch/numeric-record-before" "$scratch/numeric-record-after" \
        'Repeat own with numeric names changed the record.'
done
equal "$(stat -c '%u:%g' /home/lap_numeric)" 47010:47011 \
    'Numeric names replaced intended home IDs.'
equal "$(stat -c '%u:%g' /home/lap_zero_gid)" 47012:0 \
    'A numeric zero group name replaced GID zero.'
/usr/bin/python3 -I -B "$tests/fixtures/numeric-names.py" remove
mv "$state" "$scratch/numeric-state"
mv "$scratch/saved-state" "$state"
ok 'numeric user and group names cannot replace intended IDs, including zero'

# Production ignores the caller PATH, so replace only the guest command.
wrap_command useradd useradd-before.sh
before_record
expect fail 'failure before the record' "$python_program" setup lap_before
[ -f "$scratch/before-triggered" ] || fail 'The pre-record fault did not run.'
restore_command
getent passwd lap_before >/dev/null || fail 'Partial creation removed the account.'
[ ! -e /home/lap_before ] || fail 'Home creation preceded the trusted record.'
record_list >"$scratch/records-after"
unchanged "$scratch/records-before" "$scratch/records-after" 'Failed creation saved a record.'
reject_unchanged 'no automatic partial-account adoption' setup lap_before
before_record
expect 0 'explicit recovery ownership' "$python_program" own lap_before
new_record
expect 0 'explicit recovery setup' "$python_program" setup lap_before
account_ok lap_before

mkdir "$scratch/production"
cp "$python_program" "$scratch/production/$program_name"
for fault_profile in lap_after lap_after_data; do
    rm -f "$scratch/after-triggered"
    before_record
    expect fail 'failure after the record' /usr/bin/python3 -I -B \
        "$tests/fixtures/mkdir-fault.py" "$scratch/production/$program_name" "$fault_profile"
    [ -f "$scratch/after-triggered" ] || fail 'The post-record fault did not run.'
    new_record
    fault_record=$record
    fault_identity=$(id -u "$fault_profile"):$(id -g "$fault_profile")
    record_stamp "$fault_record" >"$scratch/stamp-before"
    case $fault_profile in
        lap_after) [ ! -e /home/lap_after ] || fail 'The missing-home fault did not hold.' ;;
        lap_after_data) cp /home/lap_after_data/keep "$scratch/keep-expected" ;;
    esac
    expect 0 'repeat after partial failure' "$python_program" setup "$fault_profile"
    account_ok "$fault_profile"
    equal "$(id -u "$fault_profile"):$(id -g "$fault_profile")" "$fault_identity" \
        'Partial recovery replaced the account.'
    record_stamp "$fault_record" >"$scratch/stamp-after"
    unchanged "$scratch/stamp-before" "$scratch/stamp-after" 'Partial recovery rewrote the record.'
    if [ "$fault_profile" = lap_after_data ]; then
        unchanged "$scratch/keep-expected" /home/lap_after_data/keep \
            'Partial recovery deleted home data.'
    fi
done
ok 'failures before and after a trusted record, and explicit recovery'
# shellcheck source=tests/fixtures/ssh-cases.sh
. "$tests/fixtures/ssh-cases.sh"
/usr/bin/python3 -I -B "$tests/fixtures/ssh-acceptance-extra.py" \
    "$python_program" "$tests" "$scratch" "$caller" "$caller_key" "$ssh_public/known_hosts"
/usr/bin/python3 -I -B "$tests/fixtures/ssh-security-regressions.py" "$python_program" cases
# check.sh checks this fixture separately to limit guest memory use.
# shellcheck source=/dev/null
. "$tests/fixtures/dolphin-cases.sh"
printf 'All disposable Ubuntu 26.04 tests passed.\n'
