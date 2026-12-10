# Linux Agent Profile

A small CLI and scripts to manage Linux profiles for OpenCode/OpenChamber on Kubuntu with KDE Plasma and Wayland. Part 1 creates a dedicated, unprivileged account with a private home directory. It does not provide application-specific isolation for credentials, sessions, or caches, or full filesystem isolation.

## Part 1: Linux profile setup

Python 3.11 or later is required. The implementation uses the Python standard library and system account tools. It needs no third-party Python packages. Part 2 also needs the system `ssh` and `ssh-keygen` tools. Run the command with `scripts/linux-agent-profile.py`.

Run setup, own, and disown as root. Profile passwords are locked, not empty. Accounts do not expire and remain available. Each profile has a private `/home/<profile>` directory with mode `0700`. Private home directories do not isolate a profile from the full file system.

State records are stored under `/var/lib/linux-agent-profile/profiles`. They record account identity. Setup refuses an existing unmanaged account until you register it with `own`.

```sh
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py setup pet
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py disown pet
sudo ./scripts/linux-agent-profile.py own pet
```

Repeated setup keeps account IDs and existing profile files, and repairs profile settings. It also manages the SSH key files described below. `own` registers an existing regular local account by creating a tracking record. It does not run setup or change account settings or home files. `disown` removes only the tracking record. It does not delete the account, its data, or SSH keys, and it does not revoke SSH access. After disown, run `own` before setup.

Setup also creates `~/workspace` in the caller's home if it is absent.

## Part 2: Local SSH login

Part 2 uses an existing SSH server. The server must already run and listen on `127.0.0.1:22`. Setup does not install packages, start or reconfigure the server, or change its policy. A connection to port 22 proves reachability only; it does not prove profile login works.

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

From your normal shell, run setup with `sudo`, then connect as the profile:

```sh
sudo ./scripts/linux-agent-profile.py setup work
ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_linux_agent_profile work@127.0.0.1
```

When run with `sudo`, setup validates `SUDO_USER` and `SUDO_UID`. They must identify the same local account that called `sudo`. The private key stays in that account's home directory. If you run setup directly as root, the key belongs in root's home directory from the account database, normally `/root/.ssh/id_ed25519_linux_agent_profile`. Run `ssh` as the same account that ran setup.

Setup uses an Ed25519 key with no passphrase and reuses it for all profiles. It does not change your personal SSH keys. Only its public key is added to the profile's `.ssh/authorized_keys`, with access limited to connections from `127.0.0.1` or `::1`. The key keeps normal shell access and SSH forwarding, subject to server policy. The profile password stays locked, its home stays private, and it gets no `sudo` access.

If the server has custom policy, it must allow public-key authentication, read the profile's `.ssh/authorized_keys`, and allow PAM account checks for an account with a locked password. Do not unlock the profile password to bypass server policy. Setup does not add shell aliases, SSH client configuration, or host-key trust entries. The `ssh` command uses normal host-key verification. Check a new or changed host key before you trust it; do not disable host-key checks.

## Tests

Run the disposable Ubuntu 26.04 tests with:

```sh
make test
```

Docker is required. The test uses the tracked `tests/Dockerfile` and test files. It starts a fresh Ubuntu 26.04 container and mounts the project source and tests read-only. It does not mount host account files, home directories, profile state, or the Docker socket. Test account changes occur only inside the container.
