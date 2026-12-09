#!/bin/sh
# The guest harness and the SSH cases share these variables.
# shellcheck disable=SC2034,SC2154

caller_key_name=id_ed25519_linux_agent_profile
caller=lap_caller
caller_home=/home/$caller
caller_key=$caller_home/.ssh/$caller_key_name
ssh_public=/run/linux-agent-profile-ssh

ssh_server_start() {
    /usr/sbin/sshd -t -f "$tests/fixtures/sshd_config"
    /usr/sbin/sshd -D -e -f "$tests/fixtures/sshd_config" >"$scratch/sshd.log" 2>&1 &
    sshd_pid=$!
    /usr/bin/python3 -I -B "$tests/fixtures/ssh-ready.py" ||
        fail 'The isolated SSH server did not become ready.'
    kill -0 "$sshd_pid" || fail 'The isolated SSH server stopped.'
}

ssh_server_stop() {
    kill "$sshd_pid"
    wait "$sshd_pid" 2>/dev/null || :
    sshd_pid=
}

new_caller() {
    useradd -m -U -G sudo -s /bin/bash "$1"
    chmod 0751 "/home/$1"
}

personal_stamp() {
    for personal_path in "$caller_home/.ssh/id_ed25519" "$caller_home/.ssh/id_ed25519.pub" \
        "$caller_home/.ssh/config" "$caller_home/.ssh/known_hosts"; do
        record_stamp "$personal_path"
    done
}

caller_account_stamp() {
    for caller_database in passwd shadow; do
        awk -F: -v n="$caller" '$1 == n' "/etc/$caller_database" | sha256sum
    done
    id "$caller"
}

ssh_fixture_start() {
    unset SUDO_USER SUDO_UID SUDO_GID SSH_AUTH_SOCK SSH_AGENT_PID
    new_caller "$caller"
    caller_uid=$(id -u "$caller")
    caller_gid=$(id -g "$caller")
    caller_groups=$(id -G "$caller")
    caller_account_stamp >"$scratch/caller-account-before"
    case " $(id -Gn "$caller") " in
        *' sudo '*) ;;
        *) fail 'The invoking fixture is not in the sudo group.' ;;
    esac
    SUDO_USER=$caller
    SUDO_UID=$caller_uid
    export SUDO_USER SUDO_UID
    install -d -m 0700 -o "$caller" -g "$caller" "$caller_home/.ssh"
    runuser -u "$caller" -- ssh-keygen -q -t ed25519 -N '' \
        -C 'unrelated caller key' -f "$caller_home/.ssh/id_ed25519"
    printf '# Unrelated caller settings.\n' >"$caller_home/.ssh/config"
    printf '# Unrelated host trust.\n' >"$caller_home/.ssh/known_hosts"
    chown "$caller:$caller" "$caller_home/.ssh/config" "$caller_home/.ssh/known_hosts"
    personal_stamp >"$scratch/personal-before"
    mkdir -m 0755 "$ssh_public"
    printf '%s\n' "$caller_uid" >"$ssh_public/caller-uid"
    chmod 0644 "$ssh_public/caller-uid"
    : >"$ssh_public/keygen-audit"
    chmod 0622 "$ssh_public/keygen-audit"
    mkdir -p /run/sshd
    chmod 0755 /run/sshd
    ssh-keygen -q -t ed25519 -N '' -C 'disposable host' -f "$scratch/ssh-host-key"
    awk '{print "localhost,127.0.0.1,::1 " $1 " " $2}' \
        "$scratch/ssh-host-key.pub" >"$ssh_public/known_hosts"
    chmod 0644 "$ssh_public/known_hosts"
    tar --sort=name -cf "$scratch/server-settings-before.tar" \
        /etc/ssh /etc/pam.d/sshd 2>/dev/null
    ssh_server_start
}

setup_as() {
    setup_caller=$1
    shift
    env SUDO_USER="$setup_caller" SUDO_UID="$(id -u "$setup_caller")" "$@"
}

reject_ssh_unchanged() {
    ssh_reject_description=$1
    shift
    snapshot "$scratch/ssh-before" /home /root "$state"
    expect fail "$ssh_reject_description" "$@"
    snapshot "$scratch/ssh-after" /home /root "$state"
    unchanged "$scratch/ssh-before" "$scratch/ssh-after" \
        "$ssh_reject_description changed data"
}

key_ok() {
    key_owner=$1
    key_home=$(getent passwd "$key_owner" | cut -d: -f6)
    key_path=$key_home/.ssh/$caller_key_name
    key_ids=$(id -u "$key_owner"):$(id -g "$key_owner")
    equal "$(stat -c '%u:%g:%a' "$key_home/.ssh")" "$key_ids:700" \
        'Wrong caller SSH directory metadata.'
    for key_suffix in '' .pub; do
        [ -f "$key_path$key_suffix" ] && [ ! -L "$key_path$key_suffix" ] ||
            fail 'A managed key is not a regular file.'
        key_mode=600
        [ -z "$key_suffix" ] || key_mode=644
        equal "$(stat -c '%u:%g:%a:%h' "$key_path$key_suffix")" "$key_ids:$key_mode:1" \
            'Wrong managed key metadata.'
    done
    runuser -u "$key_owner" -- ssh-keygen -y -P '' -f "$key_path" \
        >"$scratch/derived.pub"
    equal "$(awk '{print $1 " " $2}' "$key_path.pub")" \
        "$(awk '{print $1 " " $2}' "$scratch/derived.pub")" 'The key pair does not match.'
    equal "$(awk '{print $1}' "$key_path.pub")" ssh-ed25519 'The key is not Ed25519.'
}

authorization_ok() {
    auth_profile=$1
    auth_key=$2
    auth_dir=/home/$auth_profile/.ssh
    auth_path=$auth_dir/authorized_keys
    auth_ids=$(id -u "$auth_profile"):$(id -g "$auth_profile")
    [ -d "$auth_dir" ] && [ ! -L "$auth_dir" ] || fail 'Unsafe authorization directory.'
    [ -f "$auth_path" ] && [ ! -L "$auth_path" ] || fail 'Unsafe authorization file.'
    equal "$(stat -c '%u:%g:%a' "$auth_dir")" "$auth_ids:700" \
        'Wrong profile SSH directory metadata.'
    equal "$(stat -c '%u:%g:%a:%h' "$auth_path")" "$auth_ids:600:1" \
        'Wrong authorization file metadata.'
    /usr/bin/python3 -I -B "$tests/fixtures/check-authorization.py" "$auth_path" "$auth_key"
}

ssh_as() {
    ssh_caller=$1
    ssh_profile=$2
    ssh_identity=$3
    ssh_address=${4:-localhost}
    runuser -u "$ssh_caller" -- /usr/bin/python3 -I -B \
        "$tests/fixtures/ssh-client.py" "$ssh_caller" "$ssh_profile" \
        "$ssh_identity" "$ssh_public/known_hosts" "$ssh_address"
}

login_ok() {
    login_caller=$1
    login_profile=$2
    login_key=$3
    login_address=${4:-localhost}
    expect 0 "SSH $login_caller to $login_profile over $login_address" \
        ssh_as "$login_caller" "$login_profile" "$login_key" "$login_address"
    equal "$(cat "$scratch/out")" "$(id -u "$login_profile")" \
        'SSH ran with the wrong remote UID.'
    [ "$(cat "$scratch/out")" != 0 ] || fail 'SSH logged in as root.'
    [ "$(cat "$scratch/out")" != "$(id -u "$login_caller")" ] ||
        fail 'SSH ran as the invoking user.'
    account_ok "$login_profile"
}
