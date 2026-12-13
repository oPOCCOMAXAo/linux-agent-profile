#!/bin/sh
# The guest harness supplies the test functions and variables.
# shellcheck disable=SC2154

ssh_profile_dirs_ok() {
    ssh_dir_ids=$(id -u "$1"):$(id -g "$1")
    for ssh_dir in "/home/$1/workspace" "/home/$1/.config" "/home/$1/.config/opencode"; do
        [ -d "$ssh_dir" ] && [ ! -L "$ssh_dir" ] ||
            fail "Missing or unsafe profile directory: $ssh_dir"
        equal "$(stat -c '%u:%g' "$ssh_dir")" "$ssh_dir_ids" \
            "Wrong profile directory ownership: $ssh_dir"
        if [ "${2:-new}" = new ]; then
            equal "$(stat -c '%a' "$ssh_dir")" 700 "Wrong new directory mode: $ssh_dir"
        fi
    done
}

ssh_caller_dirs_absent() {
    for ssh_dir in "$1/workspace" "$1/.config/opencode"; do
        [ ! -e "$ssh_dir" ] && [ ! -L "$ssh_dir" ] ||
            fail "Unexpected path in the caller home: $ssh_dir"
    done
}

key_ok "$caller"
ssh_caller_dirs_absent "$caller_home"
ssh_profile_dirs_ok work existing
ssh_profile_dirs_ok pet
for ssh_profile in work pet; do
    authorization_ok "$ssh_profile" "$caller_key.pub"
    login_ok "$caller" "$ssh_profile" "$caller_key"
    expect 0 'SSH with the configured identity' runuser -u "$caller" -- \
        ssh -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$ssh_public/known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -o ConnectTimeout=3 "$ssh_profile@127.0.0.1" id -u
    equal "$(cat "$scratch/out")" "$(id -u "$ssh_profile")" 'Wrong configured SSH identity.'
    expect fail 'profile cannot read the caller private key' \
        runuser -u "$ssh_profile" -- cat "$caller_key"
    case " $(id -Gn "$ssh_profile") " in
        *' sudo '*) fail 'A profile acquired sudo membership.' ;;
    esac
done
login_ok "$caller" work "$caller_key" 127.0.0.1
login_ok "$caller" work "$caller_key" ::1
if grep -rl -- '-----BEGIN OPENSSH PRIVATE KEY-----' /home/work /home/pet "$state" \
    >"$scratch/private-key-copies"; then
    fail 'A private key was copied into a profile home or account records.'
fi
equal "$(id -G "$caller")" "$caller_groups" 'Setup changed caller group memberships.'
caller_account_stamp >"$scratch/caller-account-after"
unchanged "$scratch/caller-account-before" "$scratch/caller-account-after" \
    'Setup changed the invoking account.'
equal "$(stat -c '%u:%g:%a' "$caller_home")" "$caller_uid:$caller_gid:751" \
    'Setup changed caller home permissions.'
[ ! -e "/root/.ssh/$caller_key_name" ] || fail 'Sudo setup selected the root key.'
[ ! -e /root/.ssh/linux-agent-profile.conf ] || fail 'Sudo setup wrote root SSH rules.'
personal_stamp >"$scratch/personal-after"
unchanged "$scratch/personal-before" "$scratch/personal-after" \
    'Setup changed unrelated caller SSH files.'
record_stamp "$caller_config" >"$scratch/shared-config"
unchanged "$scratch/installed-config" "$scratch/shared-config" \
    'Later profiles changed the SSH hook or personal settings.'
snapshot "$scratch/ssh-before" /home "$state"
expect 0 'stable SSH setup work' "$python_program" setup work
expect 0 'stable SSH setup pet' "$python_program" setup pet
snapshot "$scratch/ssh-after" /home "$state"
unchanged "$scratch/ssh-before" "$scratch/ssh-after" \
    'Repeat setup changed SSH files or account data.'
record_stamp "$caller_key" >"$scratch/private-before"
record_stamp /home/work/.ssh/authorized_keys >"$scratch/auth-before"
rm "$caller_key.pub"
expect 0 'restore the missing public key' "$python_program" setup work
key_ok "$caller"
record_stamp "$caller_key" >"$scratch/private-after"
record_stamp /home/work/.ssh/authorized_keys >"$scratch/auth-after"
unchanged "$scratch/private-before" "$scratch/private-after" 'Public restore changed the private key.'
unchanged "$scratch/auth-before" "$scratch/auth-after" 'Public restore rewrote authorization.'
expect fail 'wrong SSH key' ssh_as "$caller" work "$caller_home/.ssh/id_ed25519"
equal "$result" 255 'The wrong-key check did not fail in SSH.'
grep -q 'Permission denied' "$scratch/err" || fail 'Wrong key failed before authentication.'
ok 'locked-password SSH login, caller credentials, shared keys, stable repeats, and wrong keys'

expect 0 'ignore untrusted HOME and USER' env HOME=/home/pet USER=root LOGNAME=root \
    "$python_program" setup lap_output
grep -Fq "$caller" "$scratch/out" || fail 'Setup output does not identify the caller.'
grep -Fq "$caller_key" "$scratch/out" || fail 'Setup output does not identify the key.'
grep -Fq 'lap_output@localhost' "$scratch/out" || fail 'Setup output has no local connection command.'
[ ! -e "/home/pet/.ssh/$caller_key_name" ] || fail 'Setup used HOME instead of the caller database.'
authorization_ok lap_output "$caller_key.pub"

for identity_case in no-user no-uid empty-user empty-uid mismatch nonexistent \
    invalid-uid root-mismatch gid-only; do
    case $identity_case in
        no-user) set -- -u SUDO_USER ;;
        no-uid) set -- -u SUDO_UID ;;
        empty-user) set -- SUDO_USER= ;;
        empty-uid) set -- SUDO_UID= ;;
        mismatch) set -- SUDO_UID="$(id -u pet)" ;;
        nonexistent) set -- SUDO_USER=lap_no_caller ;;
        invalid-uid) set -- SUDO_UID=-1 ;;
        root-mismatch) set -- SUDO_UID=0 ;;
        gid-only) set -- -u SUDO_USER -u SUDO_UID SUDO_GID=0 ;;
    esac
    reject_ssh_unchanged "invalid sudo identity: $identity_case" \
        env "$@" "$python_program" setup lap_bad_caller
done
new_caller lap_unused_caller
reject_ssh_unchanged 'profile conflict must not generate a caller key' \
    setup_as lap_unused_caller "$python_program" setup lap_split
[ ! -e /home/lap_unused_caller/.ssh ] || fail 'Rejected setup created caller SSH data.'

dir_home=/home/lap_output
dir_caller=/home/lap_unused_caller
ssh_caller_dirs_absent "$dir_caller"
printf 'Keep this caller file.\n' >"$dir_caller/workspace"
chown lap_unused_caller:lap_unused_caller "$dir_caller/workspace"
record_stamp "$dir_caller/workspace" >"$scratch/caller-file-before"
install -d -m 0700 -o lap_output -g lap_output "$dir_home/target"
printf 'Keep this target.\n' >"$dir_home/target/keep"
for dir_component in workspace .config .config/opencode; do
    dir_path=$dir_home/$dir_component
    mv "$dir_path" "$dir_home/saved"
    for dir_fault in file symlink fifo wrong-owner; do
        case $dir_fault in
            file) printf 'Keep this file.\n' >"$dir_path" ;;
            symlink) ln -s "$dir_home/target" "$dir_path" ;;
            fifo) mkfifo "$dir_path" ;;
            wrong-owner) mkdir -m 0755 "$dir_path" ;;
        esac
        snapshot "$scratch/dir-before" "$dir_path" "$dir_home/target" \
            "$dir_home/.ssh" "$dir_caller"
        expect 1 "unsafe profile directory: $dir_path ($dir_fault)" \
            setup_as lap_unused_caller timeout 10s "$python_program" setup lap_output
        grep -Fq "$dir_path" "$scratch/err" || fail "Missing error path: $dir_path"
        grep -Fq 'Completed: profile account and home. Incomplete: profile directories; later steps were not run.' \
            "$scratch/err" || fail 'Wrong failure step for an unsafe profile directory.'
        snapshot "$scratch/dir-after" "$dir_path" "$dir_home/target" \
            "$dir_home/.ssh" "$dir_caller"
        unchanged "$scratch/dir-before" "$scratch/dir-after" \
            "Directory failure changed the object, target, caller, or SSH files: $dir_path"
        case $dir_fault in
            wrong-owner) rmdir "$dir_path" ;;
            *) rm "$dir_path" ;;
        esac
    done
    mv "$dir_home/saved" "$dir_path"
done
rmdir "$dir_home/workspace" "$dir_home/.config/opencode" "$dir_home/.config"
expect 0 'retry with a regular caller workspace file' \
    setup_as lap_unused_caller "$python_program" setup lap_output
ssh_profile_dirs_ok lap_output
record_stamp "$dir_caller/workspace" >"$scratch/caller-file-after"
unchanged "$scratch/caller-file-before" "$scratch/caller-file-after" \
    'Setup changed the caller workspace file.'
[ ! -e "$dir_caller/.config/opencode" ] && [ ! -L "$dir_caller/.config/opencode" ] ||
    fail 'Setup created an opencode directory for the caller.'
key_ok lap_unused_caller
client_config_ok lap_unused_caller lap_output
authorization_ok lap_output "$caller_key.pub"
authorization_ok lap_output "$dir_caller/.ssh/$caller_key_name.pub"
ok 'unsafe profile directories, unchanged SSH data, and retry with a caller file'

for dependency in ssh ssh-keygen; do
    wrap_command "$dependency" poison.sh
    rm "$wrapped"
    reject_ssh_unchanged "missing SSH dependency: $dependency" \
        "$python_program" setup lap_no_ssh_dependency
    restore_command
done
ssh_server_stop
reject_ssh_unchanged 'missing SSH server' timeout 10s "$python_program" setup lap_no_ssh_server
[ "$result" != 124 ] || fail 'The SSH preflight did not have a short timeout.'
snapshot "$scratch/tracking-before" /home /root
for dependency in /usr/bin/ssh /usr/bin/ssh-keygen /usr/bin/ssh-keyscan /usr/sbin/sshd; do
    mv "$dependency" "$dependency.lap-test-disabled"
done
expect 0 'disown without SSH prerequisites or caller identity' env -u SUDO_UID \
    "$python_program" disown work
expect 0 'own without SSH prerequisites or caller identity' env -u SUDO_UID \
    "$python_program" own work
expect 0 'disown leaves the SSH grant' "$python_program" disown work
snapshot "$scratch/tracking-after" /home /root
unchanged "$scratch/tracking-before" "$scratch/tracking-after" \
    'Tracking without SSH prerequisites changed accounts or SSH data.'
sed '/^# profile work /,/^    IdentityAgent \/dev\/null$/d' "$caller_rules" \
    >"$scratch/without-work"
if cmp -s "$scratch/without-work" "$caller_rules"; then
    fail 'Disown removed the work rule.'
fi
snapshot "$scratch/offline-before" /home/work /root "$state" "$caller_config" \
    "$caller_key" "$caller_key.pub" "$caller_home/workspace" "$caller_home/.local"
expect 0 'offline SSH removal after disown' remove_client "$caller" work
unchanged "$scratch/without-work" "$caller_rules" 'SSH removal changed other rules.'
snapshot "$scratch/offline-after" /home/work /root "$state" "$caller_config" \
    "$caller_key" "$caller_key.pub" "$caller_home/workspace" "$caller_home/.local"
unchanged "$scratch/offline-before" "$scratch/offline-after" 'SSH removal changed other data.'
snapshot "$scratch/offline-repeat-before" /home /root "$state"
expect 0 'repeat offline SSH removal' remove_client "$caller" work
snapshot "$scratch/offline-repeat-after" /home /root "$state"
unchanged "$scratch/offline-repeat-before" "$scratch/offline-repeat-after" \
    'Repeat SSH removal changed data.'
for dependency in /usr/bin/ssh /usr/bin/ssh-keygen /usr/bin/ssh-keyscan /usr/sbin/sshd; do
    mv "$dependency.lap-test-disabled" "$dependency"
done
ssh_server_start
login_ok "$caller" work "$caller_key"
expect 0 'restore work tracking after SSH check' "$python_program" own work
unchanged "$scratch/without-work" "$caller_rules" 'Own restored an SSH rule.'
expect 0 'restore work client rule' "$python_program" setup work
grep -Fxq "# profile work $(id -u work) $(id -g work)" "$caller_rules" ||
    fail 'Setup did not restore the work rule.'
ok 'caller identity validation, preflight failures, tracking without SSH, and no revocation'

cp -p "$caller_key" "$scratch/good-private"
cp -p "$caller_key.pub" "$scratch/good-public"
for key_case in malformed encrypted mismatched public-only malformed-public; do
    case $key_case in
        malformed) printf 'not an SSH key\n' >"$caller_key" ;;
        encrypted)
            rm "$caller_key" "$caller_key.pub"
            runuser -u "$caller" -- ssh-keygen -q -t ed25519 \
                -N 'disposable encrypted key' -f "$caller_key"
            chmod 0644 "$caller_key.pub"
            ;;
        mismatched) cp "$caller_home/.ssh/id_ed25519.pub" "$caller_key.pub" ;;
        public-only) rm "$caller_key" ;;
        malformed-public) printf 'ssh-ed25519 invalid-base64\n' >"$caller_key.pub" ;;
    esac
    reject_ssh_unchanged "invalid key pair: $key_case" \
        timeout 10s "$python_program" setup lap_bad_key
    [ "$result" != 124 ] || fail 'Key validation waited for input.'
    cp -p "$scratch/good-private" "$caller_key"
    cp -p "$scratch/good-public" "$caller_key.pub"
done
key_ok "$caller"
ok 'malformed, encrypted, mismatched, public-only, and invalid public key rejection'

for unsafe_path in "$caller_home" "$caller_home/.ssh" "$caller_key" "$caller_key.pub" \
    "$caller_config" "$caller_rules" \
    /home/work/.ssh /home/work/.ssh/authorized_keys; do
    unsafe_kinds='symlink dangling file fifo'
    if [ -f "$unsafe_path" ]; then
        unsafe_kinds='symlink dangling directory fifo hardlink'
    fi
    for unsafe_kind in $unsafe_kinds; do
        if [ "$unsafe_kind" = hardlink ]; then
            ln "$unsafe_path" "$scratch/ssh-saved-object"
        else
            mv "$unsafe_path" "$scratch/ssh-saved-object"
            case $unsafe_kind in
                symlink) ln -s "$scratch/ssh-saved-object" "$unsafe_path" ;;
                dangling) ln -s "$scratch/ssh-no-object" "$unsafe_path" ;;
                directory) mkdir "$unsafe_path" ;;
                file) printf 'keep this file\n' >"$unsafe_path" ;;
                fifo) mkfifo "$unsafe_path" ;;
            esac
        fi
        snapshot "$scratch/unsafe-target-before" "$scratch/ssh-saved-object"
        reject_ssh_unchanged "unsafe SSH path: $unsafe_path ($unsafe_kind)" \
            timeout 10s "$python_program" setup work
        [ "$result" != 124 ] || fail 'Unsafe SSH object blocked the command.'
        if [ "$unsafe_path" = "$caller_config" ] || [ "$unsafe_path" = "$caller_rules" ]; then
            reject_ssh_unchanged "unsafe SSH removal: $unsafe_path ($unsafe_kind)" \
                remove_client "$caller" work
            equal "$result" 1 'Unsafe SSH removal blocked or returned the wrong status.'
        fi
        snapshot "$scratch/unsafe-target-after" "$scratch/ssh-saved-object"
        unchanged "$scratch/unsafe-target-before" "$scratch/unsafe-target-after" \
            'An unsafe SSH path changed its target.'
        case $unsafe_kind in
            hardlink) rm "$scratch/ssh-saved-object" ;;
            directory) rmdir "$unsafe_path" ;;
            *) rm "$unsafe_path" ;;
        esac
        if [ "$unsafe_kind" != hardlink ]; then
            mv "$scratch/ssh-saved-object" "$unsafe_path"
        fi
    done
done
ok 'unsafe caller and profile SSH paths, FIFOs, and hard links'

cp "$caller_config" "$scratch/valid-config"
printf '\nHost 127.0.0.1\n    IdentityFile ~/.ssh/lap-private-setting\n' >>"$caller_config"
record_stamp "$caller_rules" >"$scratch/rules-before"
record_stamp "$caller_config" >"$scratch/config-before"
expect 1 'plain setup with conflicting client policy' "$python_program" setup lap_client_retry
grep -Fq 'Incomplete: SSH config validation.' "$scratch/err" ||
    fail 'Setup did not report the client policy failure.'
if grep -Fq 'lap-private-setting' "$scratch/out" "$scratch/err"; then
    fail 'Setup printed a personal SSH setting.'
fi
new_account_ok lap_client_retry
authorization_ok lap_client_retry "$caller_key.pub"
record_stamp "$caller_rules" >"$scratch/rules-after"
record_stamp "$caller_config" >"$scratch/config-after"
unchanged "$scratch/rules-before" "$scratch/rules-after" 'Failed setup changed SSH rules.'
unchanged "$scratch/config-before" "$scratch/config-after" 'Failed setup changed SSH config.'
cat "$scratch/valid-config" >"$caller_config"
record_stamp /home/lap_client_retry/.ssh/authorized_keys >"$scratch/grant-before"
expect 0 'retry after client policy repair' "$python_program" setup lap_client_retry
record_stamp /home/lap_client_retry/.ssh/authorized_keys >"$scratch/grant-after"
unchanged "$scratch/grant-before" "$scratch/grant-after" 'Client retry replaced the grant.'
grep -Fxq "# profile lap_client_retry $(id -u lap_client_retry) $(id -g lap_client_retry)" \
    "$caller_rules" || fail 'Retry did not install the SSH rule.'
cp "$caller_rules" "$scratch/valid-rules"
printf '# Foreign data.\n' >>"$caller_rules"
reject_ssh_unchanged 'setup with edited rules' "$python_program" setup work
reject_ssh_unchanged 'removal with edited rules' remove_client "$caller" work
cat "$scratch/valid-rules" >"$caller_rules"
ok 'SSH client policy failure, retained grant, retry, and edited rules'

chmod 0755 "$caller_home/.ssh" /home/work/.ssh
chmod 0644 "$caller_key" /home/work/.ssh/authorized_keys
chmod 0600 "$caller_key.pub"
expect 0 'repair SSH modes' "$python_program" setup work
key_ok "$caller"
authorization_ok work "$caller_key.pub"
equal "$(stat -c '%u:%g:%a' "$caller_home")" "$caller_uid:$caller_gid:751" \
    'SSH mode repair changed the caller home.'

new_caller lap_second_caller
second_places=/home/lap_second_caller/.local/share/user-places.xbel
install -d -m 0700 -o lap_second_caller -g lap_second_caller \
    /home/lap_second_caller/.local /home/lap_second_caller/.local/share
printf 'Invalid Places data.\n' >"$second_places"
chmod 0000 "$second_places"
snapshot "$scratch/places-before" /home/lap_second_caller/.local
second_key=/home/lap_second_caller/.ssh/$caller_key_name
ssh_caller_dirs_absent /home/lap_second_caller
ssh_caller_dirs_absent /root
snapshot "$scratch/profile-dirs-before" /home/work/workspace /home/work/.config
record_stamp "$caller_key" >"$scratch/private-before"
expect 0 'plain setup with inaccessible Places' setup_as lap_second_caller \
    env XDG_DATA_HOME=/nonexistent "$python_program" setup work
client_config_ok lap_second_caller work
snapshot "$scratch/places-after" /home/lap_second_caller/.local
unchanged "$scratch/places-before" "$scratch/places-after" 'Plain setup changed Places.'
ssh_caller_dirs_absent /home/lap_second_caller
ssh_caller_dirs_absent /root
ssh_profile_dirs_ok work existing
snapshot "$scratch/profile-dirs-after" /home/work/workspace /home/work/.config
unchanged "$scratch/profile-dirs-before" "$scratch/profile-dirs-after" \
    'Setup for another caller changed the profile directories.'
key_ok lap_second_caller
authorization_ok work "$caller_key.pub"
authorization_ok work "$second_key.pub"
record_stamp "$caller_key" >"$scratch/private-after"
unchanged "$scratch/private-before" "$scratch/private-after" 'Another caller changed the first key.'
[ "$(awk '{print $2}' "$caller_key.pub")" != "$(awk '{print $2}' "$second_key.pub")" ] ||
    fail 'Different invoking users share one private key.'
login_ok lap_second_caller work "$second_key"
login_ok "$caller" work "$caller_key"
expect fail 'second caller cannot read first private key' \
    runuser -u lap_second_caller -- cat "$caller_key"

auth_path=/home/work/.ssh/authorized_keys
cp -p "$auth_path" "$scratch/authorization-saved"
printf '# Keep this comment.\n\n' >"$auth_path"
cat "$caller_home/.ssh/id_ed25519.pub" >>"$auth_path"
printf '\n# Preserve this final comment without a newline' >>"$auth_path"
cp "$auth_path" "$scratch/authorization-prefix"
expect 0 'preserve unrelated authorization bytes' "$python_program" setup work
/usr/bin/python3 -I -B "$tests/fixtures/authorization-preserved.py" \
    "$scratch/authorization-prefix" "$auth_path" "$caller_key.pub"
authorization_ok work "$caller_key.pub"
login_ok "$caller" work "$caller_key"
record_stamp "$auth_path" >"$scratch/auth-before"
expect 0 'stable authorization with preserved prefix' "$python_program" setup work
record_stamp "$auth_path" >"$scratch/auth-after"
unchanged "$scratch/auth-before" "$scratch/auth-after" 'Repeat rewrote preserved authorization.'

printf 'from="127.0.0.1,::1" %s changed-user-comment\n' \
    "$(awk '{print $1 " " $2}' "$caller_key.pub")" >"$auth_path"
expect 0 'match key data with a different comment' "$python_program" setup work
/usr/bin/python3 -I -B "$tests/fixtures/check-authorization.py" \
    "$auth_path" "$caller_key.pub" --any-comment
record_stamp "$auth_path" >"$scratch/auth-before"
expect 0 'repeat matching key with a different comment' "$python_program" setup work
record_stamp "$auth_path" >"$scratch/auth-after"
unchanged "$scratch/auth-before" "$scratch/auth-after" 'A matched authorization was not stable.'
for auth_options in 'from="192.0.2.1"' 'restrict,from="127.0.0.1,::1"' \
    'command="false",from="127.0.0.1,::1"'; do
    printf '%s %s conflicting-key\n' "$auth_options" \
        "$(awk '{print $1 " " $2}' "$caller_key.pub")" >"$auth_path"
    reject_ssh_unchanged 'conflicting authorization restrictions' "$python_program" setup work
done
cp -p "$scratch/authorization-saved" "$auth_path"
authorization_ok work "$caller_key.pub"
authorization_ok work "$second_key.pub"
ok 'SSH modes, multiple callers, byte-preserved authorization, key identity, and restrictions'

for client_path in "$caller_config" "$caller_rules" "$caller_key" "$caller_key.pub"; do
    record_stamp "$client_path"
done >"$scratch/sudo-client-before"
expect 0 'direct root setup' env -u SUDO_USER -u SUDO_UID -u SUDO_GID \
    "$python_program" setup lap_root_ssh
key_ok root
client_config_ok root lap_root_ssh
ssh_profile_dirs_ok lap_root_ssh
ssh_caller_dirs_absent /root
authorization_ok lap_root_ssh "/root/.ssh/$caller_key_name.pub"
personal_stamp >"$scratch/personal-after"
unchanged "$scratch/personal-before" "$scratch/personal-after" 'Root setup changed personal keys.'
for client_path in "$caller_config" "$caller_rules" "$caller_key" "$caller_key.pub"; do
    record_stamp "$client_path"
done >"$scratch/sudo-client-after"
unchanged "$scratch/sudo-client-before" "$scratch/sudo-client-after" \
    'Direct root setup changed another caller SSH file.'
snapshot "$scratch/root-repeat-before" /home /root "$state"
expect 0 'stable direct root setup' env -u SUDO_USER -u SUDO_UID -u SUDO_GID \
    "$python_program" setup lap_root_ssh
snapshot "$scratch/root-repeat-after" /home /root "$state"
unchanged "$scratch/root-repeat-before" "$scratch/root-repeat-after" 'Direct root repeat changed data.'
snapshot "$scratch/root-remove-before" /home "$state" /root/workspace \
    "/root/.ssh/$caller_key_name" "/root/.ssh/$caller_key_name.pub"
expect 0 'direct root SSH removal' env -u SUDO_USER -u SUDO_UID -u SUDO_GID \
    "$python_program" ssh remove lap_root_ssh
for root_file in /root/.ssh/config /root/.ssh/linux-agent-profile.conf; do
    [ ! -e "$root_file" ] && [ ! -L "$root_file" ] || fail 'Root client file remains.'
done
snapshot "$scratch/root-remove-after" /home "$state" /root/workspace \
    "/root/.ssh/$caller_key_name" "/root/.ssh/$caller_key_name.pub"
unchanged "$scratch/root-remove-before" "$scratch/root-remove-after" \
    'Root SSH removal changed other data.'
ok 'direct root caller selection, stable setup, and SSH removal'

new_caller lap_parallel_caller
parallel_key=/home/lap_parallel_caller/.ssh/$caller_key_name
for parallel_index in 1 2 3 4; do
    case $parallel_index in
        1|3) parallel_profile=lap_ssh_race_a ;;
        2|4) parallel_profile=lap_ssh_race_b ;;
    esac
    setup_as lap_parallel_caller "$python_program" setup "$parallel_profile" \
        >"$scratch/ssh-race-$parallel_index.out" 2>"$scratch/ssh-race-$parallel_index.err" &
    children="$children $!"
done
for child in $children; do
    wait "$child" || fail 'Concurrent SSH setup failed.'
done
children=
no_password_output "$scratch"/ssh-race-*.out "$scratch"/ssh-race-*.err
key_ok lap_parallel_caller
client_config_ok lap_parallel_caller lap_ssh_race_a lap_ssh_race_b
for parallel_profile in lap_ssh_race_a lap_ssh_race_b; do
    authorization_ok "$parallel_profile" "$parallel_key.pub"
    login_ok lap_parallel_caller "$parallel_profile" "$parallel_key"
done
equal "$(find /home/lap_parallel_caller/.ssh -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" \
    4 'Concurrent SSH setup left unexpected files.'
ok 'concurrent shared-key creation across two profiles'

for ssh_fault in stage private authorization; do
    fault_caller=lap_fault_$ssh_fault
    fault_profile=lap_target_$ssh_fault
    fault_key=/home/$fault_caller/.ssh/$caller_key_name
    new_caller "$fault_caller"
    : >"/home/$fault_caller/fault-triggered"
    chmod 0666 "/home/$fault_caller/fault-triggered"
    if [ "$ssh_fault" = authorization ]; then
        expect 0 'existing grant for the authorization fault' \
            "$python_program" setup "$fault_profile"
        record_stamp "/home/$fault_profile/.ssh/authorized_keys" >"$scratch/fault-auth-before"
    fi
    expect fail "SSH failure: $ssh_fault" setup_as "$fault_caller" \
        /usr/bin/python3 -I -B "$tests/fixtures/ssh-fault.py" \
        "$scratch/production/$program_name" "$ssh_fault" "$fault_profile"
    [ -s "/home/$fault_caller/fault-triggered" ] || fail 'The SSH fault did not run.'
    ssh_profile_dirs_ok "$fault_profile"
    case $ssh_fault in
        stage)
            [ ! -e "$fault_key" ] && [ ! -e "$fault_key.pub" ] ||
                fail 'Failed staged generation published incomplete key data.'
            ;;
        private)
            [ -f "$fault_key" ] && [ ! -e "$fault_key.pub" ] ||
                fail 'The private/public publication fault did not hold.'
            record_stamp "$fault_key" >"$scratch/fault-private-before"
            ;;
        authorization)
            key_ok "$fault_caller"
            record_stamp "/home/$fault_profile/.ssh/authorized_keys" >"$scratch/fault-auth-after"
            unchanged "$scratch/fault-auth-before" "$scratch/fault-auth-after" \
                'The authorization fault changed an existing grant.'
            record_stamp "$fault_key" >"$scratch/fault-private-before"
            record_stamp "$fault_key.pub" >"$scratch/fault-public-before"
            ;;
    esac
    expect 0 "repeat SSH setup after $ssh_fault failure" \
        setup_as "$fault_caller" "$python_program" setup "$fault_profile"
    key_ok "$fault_caller"
    client_config_ok "$fault_caller" "$fault_profile"
    authorization_ok "$fault_profile" "$fault_key.pub"
    if [ "$ssh_fault" != stage ]; then
        record_stamp "$fault_key" >"$scratch/fault-private-after"
        unchanged "$scratch/fault-private-before" "$scratch/fault-private-after" \
            'SSH recovery replaced a published private key.'
    fi
    if [ "$ssh_fault" = authorization ]; then
        authorization_ok "$fault_profile" "$caller_key.pub"
        record_stamp "$fault_key.pub" >"$scratch/fault-public-after"
        unchanged "$scratch/fault-public-before" "$scratch/fault-public-after" \
            'Authorization recovery changed the public key.'
    fi
    login_ok "$fault_caller" "$fault_profile" "$fault_key"
    equal "$(find "/home/$fault_caller/.ssh" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" \
        4 'SSH recovery left unexpected files.'
done
ok 'staged generation, private/public publication, and authorization failure recovery'

fault_caller=lap_fault_public-workspace
fault_profile=lap_target_public-workspace
fault_key=/home/$fault_caller/.ssh/$caller_key_name
fault_auth=/home/$fault_profile/.ssh/authorized_keys
new_caller "$fault_caller"
install -d -m 0700 -o "$fault_caller" -g "$fault_caller" "/home/$fault_caller/.ssh"
runuser -u "$fault_caller" -- ssh-keygen -q -t ed25519 -N '' \
    -C 'public workspace fault key' -f "$fault_key"
chmod 0644 "$fault_key.pub"
key_ok "$fault_caller"
record_stamp "$fault_key" >"$scratch/fault-public-workspace-private-before"
rm "$fault_key.pub"
: >"/home/$fault_caller/fault-triggered"
chmod 0666 "/home/$fault_caller/fault-triggered"
[ ! -e "$fault_auth" ] && [ ! -L "$fault_auth" ] ||
    fail 'The public-workspace target already has authorization.'
expect fail 'SSH failure: public-workspace' setup_as "$fault_caller" \
    /usr/bin/python3 -I -B "$tests/fixtures/ssh-fault.py" \
    "$scratch/production/$program_name" public-workspace "$fault_profile"
grep -Fq 'Caller private key is ready; public file step is incomplete.' "$scratch/err" ||
    fail 'The public-workspace failure did not report the incomplete public-file step.'
grep -Fq 'Completed: profile account and home, profile directories. Incomplete: caller key files; later steps were not run.' \
    "$scratch/err" || fail 'The public-workspace failure did not report completed and incomplete steps.'
grep -Fq 'Successful changes were retained for a safe retry.' "$scratch/err" ||
    fail 'The public-workspace failure did not report a safe retry.'
grep -Fxq 'public-workspace' "/home/$fault_caller/fault-triggered" ||
    fail 'The public-workspace fault did not run.'
[ -f "$fault_key" ] && [ ! -L "$fault_key" ] &&
    [ ! -e "$fault_key.pub" ] && [ ! -L "$fault_key.pub" ] ||
    fail 'The public-workspace fault did not leave only the private key.'
runuser -u "$fault_caller" -- ssh-keygen -y -P '' -f "$fault_key" \
    >"$scratch/fault-public-workspace-derived.pub"
equal "$(awk '{print $1}' "$scratch/fault-public-workspace-derived.pub")" \
    ssh-ed25519 'The retained private key is not a valid Ed25519 key.'
record_stamp "$fault_key" >"$scratch/fault-public-workspace-private-after-failure"
unchanged "$scratch/fault-public-workspace-private-before" \
    "$scratch/fault-public-workspace-private-after-failure" \
    'The public-workspace failure changed the private key.'
[ ! -e "$fault_auth" ] && [ ! -L "$fault_auth" ] ||
    fail 'The public-workspace failure wrote authorization.'
expect 0 'repeat SSH setup after public-workspace failure' \
    setup_as "$fault_caller" "$python_program" setup "$fault_profile"
key_ok "$fault_caller"
client_config_ok "$fault_caller" "$fault_profile"
authorization_ok "$fault_profile" "$fault_key.pub"
record_stamp "$fault_key" >"$scratch/fault-public-workspace-private-after-retry"
unchanged "$scratch/fault-public-workspace-private-before" \
    "$scratch/fault-public-workspace-private-after-retry" \
    'The public-workspace retry replaced the private key.'
login_ok "$fault_caller" "$fault_profile" "$fault_key"
equal "$(find "/home/$fault_caller/.ssh" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" \
    4 'Public-workspace recovery left unexpected files.'
ok 'public-workspace failure status and safe key recovery'
tar --sort=name -cf "$scratch/server-settings-after.tar" /etc/ssh /etc/pam.d/sshd 2>/dev/null
unchanged "$scratch/server-settings-before.tar" "$scratch/server-settings-after.tar" \
    'Setup changed SSH server settings, host keys, or PAM policy.'
kill -0 "$sshd_pid" || fail 'Setup stopped the isolated SSH server.'
