# Linux Agent Profile

A small CLI and scripts to manage Linux profiles for OpenCode/OpenChamber on Kubuntu with KDE Plasma and Wayland. Part 1 creates a dedicated, unprivileged account with a private home directory. It does not provide application-specific isolation for credentials, sessions, or caches, or full filesystem isolation.

## Part 1: Linux profile setup

Use Python 3.11 or later and the system account tools. No third-party Python packages are required. Both setup modes also require `ssh`, `ssh-keygen`, and the running SSH server described in Part 2.

Run `setup`, `own`, and `disown` as root. Profile names must match `[a-z][a-z0-9_-]{0,31}`. Do not use `root` or set up the caller's own account. Setup locks the password, clears account expiration, and sets mode `0700` on `/home/<profile>`.

State records are stored under `/var/lib/linux-agent-profile/profiles`. They record account identity. Setup refuses an existing unmanaged account until you register it with `own`.

```sh
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py setup pet
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py disown pet
sudo ./scripts/linux-agent-profile.py own pet
```

Repeated setup keeps account IDs and existing profile files, and repairs profile settings. It also manages the SSH key files described below. `own` registers an existing regular local account by creating a tracking record. It does not run setup or change account settings or home files. `disown` removes only the tracking record. It does not delete the account, its data, or SSH keys, and it does not revoke SSH access. After disown, run `own` before setup.

Both `setup` and `setup --dolphin` perform the same account and SSH setup. After the initial preflights, each prepares the profile account and home, checks profile SSH authorization without writing it, creates the profile directories below if they are missing, prepares the caller's key files, writes profile SSH authorization, and configures the caller's SSH client.

- `/home/<profile>/workspace`
- `/home/<profile>/.config/opencode`

Setup creates missing directories with mode `0700`, including `.config` when needed. It preserves existing directories and files. Neither setup mode checks or creates `~/workspace` or `~/.config/opencode` in the caller's home; both paths remain untouched. Only `setup --dolphin` then adds a Dolphin Places bookmark. Neither `own` nor `disown` changes client settings or bookmarks.

## Part 2: Local SSH login

The SSH server must already listen on `127.0.0.1:22`. Setup checks for an SSH banner. It does not test login or SFTP, install packages, start or reconfigure the server, or change its policy.

### Example: local-only SSH server on Ubuntu/Kubuntu

Install the server if needed, then edit its configuration:

```sh
sudo apt install openssh-server
sudoedit /etc/ssh/sshd_config
```

Use these listener settings:

```text
Port 22
ListenAddress 127.0.0.1
```

Ubuntu also reads `/etc/ssh/sshd_config.d/*.conf` before the rest of this file. Remove other `Port` and `ListenAddress` settings from the main file and its included files; those settings can add listeners, so do not only append this example. If `ssh.socket` is active, configure it with the drop-in below. Check all `ssh.socket` drop-ins; none may add other listeners.

Validate the configuration. Do not continue if this reports an error:

```sh
sudo sshd -t
```

If `ssh.socket` is active, create or update the drop-in:

```sh
sudo install -d /etc/systemd/system/ssh.socket.d
sudoedit /etc/systemd/system/ssh.socket.d/override.conf
```

```ini
[Socket]
ListenStream=
ListenStream=127.0.0.1:22
```

Restart the active unit:

```sh
if systemctl is-active --quiet ssh.socket; then
    sudo systemctl daemon-reload
    sudo systemctl restart ssh.socket
else
    sudo systemctl restart ssh.service
fi
sudo ss -ltn 'sport = :22'
```

The output should show only `127.0.0.1:22`. This allows SSH connections from this machine only, not from other machines.

### Caller and login

From your normal shell, run setup with `sudo`. The printed login command specifies the key and uses `localhost`. Use `127.0.0.1` to select the managed client rule:

```sh
sudo ./scripts/linux-agent-profile.py setup work
ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_linux_agent_profile work@localhost
ssh work@127.0.0.1
```

With `sudo`, setup validates that `SUDO_USER` and `SUDO_UID` identify the same local caller. For direct `setup` as root, root is the caller. The account database supplies the caller's home and primary group. The key and client settings belong to that caller, normally under `/root/.ssh` for root. Run `ssh` directly as the caller.

The caller must own the home directory. Only root or the caller can own its parents. Do not use symlinks or give the group or others write access to these directories. Use mode `0700` for `.ssh` and `0600` for the private key and `authorized_keys`. The caller must own the SSH client files. Each must be a regular file with one link, readable by its owner, with no execute bits or group or other write access.

Setup reuses one Ed25519 key without a passphrase for all profiles of the same caller. It does not change personal SSH keys. It adds only the public key to the profile's `.ssh/authorized_keys`, with access limited to connections from `127.0.0.1` or `::1`. The key permits shell access and SSH forwarding, subject to server policy. Setup adds no `sudo` access. Existing accounts keep their groups.

The server must allow public-key authentication, read the profile's `.ssh/authorized_keys`, and allow PAM account checks for an account with a locked password. Do not unlock the profile password to bypass server policy.

Setup adds no shell aliases or host-key trust entries. Trust for `localhost` does not establish trust for `127.0.0.1`. At the first prompt for each host, compare the algorithm and full SHA256 fingerprint with the trusted local server public key. For example, for Ed25519:

```sh
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub
```

Trust the key only if both values match. Cancel if the key has changed or you cannot verify it, even if Dolphin offers to continue. Cancel unexpected password or key prompts and investigate. Do not disable host-key checks.

### Required SSH client settings and limits

Setup writes `~/.ssh/linux-agent-profile.conf` first. It sorts rules by profile name and records each profile's UID and GID. Example:

```sshconfig
# This file was generated by the linux-agent-profile command.
# BEGIN linux-agent-profile
# profile work 1001 1001
Match host 127.0.0.1 user work
    HostName 127.0.0.1
    Port 22
    ProxyCommand none
    IdentityFile ~/.ssh/id_ed25519_linux_agent_profile
    IdentitiesOnly yes
    IdentityAgent /dev/null
# END linux-agent-profile
```

To load the rules, setup adds this prefix to an existing `~/.ssh/config`:

```sshconfig
# BEGIN linux-agent-profile
# created=0
# This section was generated by the linux-agent-profile command.
Include linux-agent-profile.conf
Host *
# END linux-agent-profile
```

If setup creates `config`, the second line is `# created=1` and the third is `# This file was generated by the linux-agent-profile command.` Setup creates both client files with mode `0600`. Additional profiles share the prefix.

Setup and `ssh remove` preserve all bytes after the prefix. They reject ambiguous changes, edited or foreign rules, and damaged or duplicate prefixes. Setup rejects all personal `Include` directives. `ssh remove` permits them only if it can tell that the paths do not match the rules file. It does not read the included files.

System SSH client policy remains read-only. Setup reads it for validation. Neither setup nor removal creates, edits, or replaces `/etc/ssh/ssh_config`, files in `/etc/ssh/ssh_config.d`, or the Ubuntu `20-systemd-ssh-proxy.conf` drop-in or its packaged target. This client configuration is separate from the SSH server setup in Part 2.

**The rule also affects matching OpenSSH connections**, including `ssh`, `scp`, and `sftp`. It cannot guarantee that KIO uses only the dedicated key. To check which key the server accepted, compare the fingerprint in the server log with the fingerprint of `~/.ssh/id_ed25519_linux_agent_profile.pub`.

Setup accepts a limited subset of SSH client settings. Valid OpenSSH files can fail these checks:

- The caller home path can contain spaces, but it must not contain `%`, `*`, `?`, `[`, `]`, a backslash, or `${`. These characters can change OpenSSH path or pattern expansion.
- Use plain, unquoted values and simple `Host` patterns without negation. Outside the managed sections, `Match` and `Include` are unsupported in the caller config. The system `/etc/ssh/ssh_config` can include `/etc/ssh/ssh_config.d/*.conf` once, before the first `Host`. Use spaces or tabs, no `=`, and no inline comments for `Host`, `Include`, and `ProxyCommand`.
- System files and directories must belong to root and must not allow group or other users to write. Setup checks the stock Ubuntu symlink from `/etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf` to `/usr/lib/systemd/ssh_config.d/20-systemd-ssh-proxy.conf` and reads its target. Only this drop-in can use the stock systemd proxy commands for their specific non-loopback patterns. Elsewhere, only `ProxyCommand none` is supported.
- Global settings and `Host` sections that match `127.0.0.1` have stricter limits. For example, setup rejects extra `IdentityFile` or `User` directives, a different port, and `StrictHostKeyChecking` values other than `yes` or `ask`. Unsupported options can also fail in unrelated sections.
- The standard `LogLevel` values `QUIET`, `FATAL`, `ERROR`, `INFO`, `VERBOSE`, `DEBUG`, `DEBUG1`, `DEBUG2`, and `DEBUG3` are supported.
- Each caller file (`~/.ssh/config`, `~/.ssh/linux-agent-profile.conf`, and Places) is limited to 1 MiB, including changes. XML nesting is limited to 64 levels. Each physical SSH configuration line can have up to 1022 bytes before the line feed, including comments. Each system file is limited to 64 KiB and the included directory to 128 entries.

### Setup checks and failures

Close applications that can write SSH settings. Both setup modes run SSH client preflight **after** account, key, authorization, and profile directory setup. It checks the caller's paths, files, key, and proposed settings against client policy before writing either client file. A policy diagnostic identifies the source and, when available, the line and directive. Review that source locally. Do not share unredacted settings, weaken policy, or edit managed sections.

Check the reported completed and incomplete steps. Setup retains completed work. If account creation stopped before registration, inspect the account before you use `own`. If SSH client preflight fails, authorization can already be active. A later failure can leave only the rules file updated, or both files updated if final checks fail. The optional desktop step rechecks SSH settings before writing Places. A desktop failure does not roll back SSH.

Exit status `0` means success, `1` means failure (possibly partial), and `2` means incorrect usage. If the command reports a recovery path, inspect the live file and recovery file. Correct the cause and repeat the same command.

## Optional Dolphin access

### Before you enable Dolphin access

The release target is Ubuntu 26.04 with Dolphin and KIO Extras 25.12.3, KF6 KIO and KBookmarks 6.24.0, and libssh 0.11.3. Live desktop verification is pending. The optional step checks for `/usr/bin/dolphin` and the KF6 SFTP worker, not package versions. The server must support SFTP at `127.0.0.1:22`.

1. Use your normal desktop account and environment. Check that `HOME` is the home recorded for that account. Check `XDG_DATA_HOME` in that session **before** you use `sudo`. It must be unset, empty, or point to the default `~/.local/share` in your account database home. If Dolphin uses another path, skip this option. The command can check only the environment it receives.
2. Open Dolphin once. Check that `~/.local/share/user-places.xbel` exists and is the file Dolphin uses. Only this path is supported; setup does not create a separate Places file. The file must be UTF-8 XML 1.0 with an `xbel` root and KDE metadata `kde_places_version` set to `4`. Do not change the version by hand.
3. Close Dolphin and other applications that can write Places or SSH settings before setup or removal. Check the `Places:` path in the command output against your desktop path.

`setup --dolphin` and `dolphin remove` preserve the modes of `~/.local`, `~/.local/share`, and `user-places.xbel`. For example, you can keep `0775` on both directories and `0664` on the file. The caller must own all three. Each group-writable path must have the caller's primary GID, which must be nonzero. Local and system records must agree and show no other account with that primary GID or other listed group member. The group name can differ from the account name. These checks cannot detect members that the identity sources omit.

Both commands reject world-write access, extended POSIX access ACLs on these paths, and default ACLs on the two directories. The private group exception does not apply to the home directory or `.ssh`.

### Add a profile

If the caller is root, `setup --dolphin` stops before it makes any changes. From your non-root desktop account, run `setup --dolphin <profile>` with `sudo`:

```sh
sudo ./scripts/linux-agent-profile.py setup --dolphin work
```

Reopen Dolphin and look for **Profile: work** in **Places**. Setup writes the URL `sftp://work@127.0.0.1/home/work/` and `OnlyInApp=dolphin` metadata. Actual visibility and open behavior in Dolphin remain subject to the manual release checks below. Repeated setup keeps a valid managed entry, including a custom title, and does not rewrite unchanged files. Check hidden entries and groups if you cannot find it. Resolve conflicting labels or URLs before you retry.

### Transfer files

Run Dolphin as your normal user. SFTP operations use the profile's existing rights. The home URL is not a sandbox. New uploads normally have the profile UID. New local downloads normally have your UID. An overwrite can keep the old owner or replace the file. A rename on the same file system keeps ownership. A move between file systems can copy and then delete the source. Treat SFTP deletions as permanent.

## Remove caller settings offline

Before account deletion or name reuse, each affected caller must remove their bookmark and SSH rule separately. A stale bookmark can reach a different account after name reuse. Close applications that write these files. Run each applicable command directly as that caller, without `sudo`. For root's SSH settings, run `ssh remove` directly as root.

```sh
./scripts/linux-agent-profile.py dolphin remove work
./scripts/linux-agent-profile.py ssh remove work
```

- `dolphin remove <profile>` removes only the Places bookmark with the managed KDE ID for the profile name and account IDs. It leaves SSH settings in place.
- `ssh remove <profile>` removes only the managed SSH client rule. It leaves Places in place. For the last rule, it removes the prefix from `config` before it removes the rules file. It deletes `config` only if setup created it and no bytes remain after the prefix.

The commands are independent. You can run them in either order, even if one fails. Neither requires a running server, Dolphin, an SFTP worker, a profile account, a tracking record, a key, or an SSH grant. Missing entries stay absent. Neither command removes keys, revokes authorization, changes host-key trust, or deletes the profile account or its data.

## Tests

Run the disposable Ubuntu 26.04 tests with:

```sh
make test
```

Docker is required. The test uses the tracked `tests/Dockerfile` and test files. It starts a fresh Ubuntu 26.04 container and mounts the project source and tests read-only. It does not mount host account files, home directories, profile state, or the Docker socket. Test account changes occur only inside the container.

### Manual Dolphin release checks

Use a disposable KDE session with profiles and SFTP already configured. Use sanitized test data. Never run account-changing tests on the host.

- Record the target component versions. Cancel the first connection, then verify the host key and reconnect. Check that you can cancel a changed-key warning.
- With an empty agent and again with a populated agent, check the accepted client key fingerprint in the server log against the dedicated public key. Open two profiles in simultaneous tabs and check each identity.
- Upload and download nested folders with Unicode names by drag and drop and by clipboard. Check contents and UIDs. Test rename, overwrite, move, and permanent deletion.
- Check for conflicts with Dolphin open and with another writer active. Close both, retry, and reopen. Repeat setup and removal. Check for duplicates, retained customizations, hidden items, and cleanup for each caller.
