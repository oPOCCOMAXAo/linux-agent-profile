# Linux Agent Profile

A small CLI and scripts to manage Linux profiles for OpenCode/OpenChamber on Kubuntu with KDE Plasma and Wayland. Part 1 creates a dedicated, unprivileged account with a private home directory. It does not provide application-specific isolation for credentials, sessions, or caches, or full filesystem isolation.

## Part 1: Linux profile setup

Python 3.11 or later is required. The implementation uses the Python standard library and system account tools. It needs no third-party Python packages. Run the command with `scripts/linux-agent-profile.py`.

Run setup, own, and disown as root. Profile passwords are locked, not empty. Accounts do not expire and remain available. Each profile has a private `/home/<profile>` directory with mode `0700`. Private home directories do not isolate a profile from the full file system.

State records are stored under `/var/lib/linux-agent-profile/profiles`. They record account identity. Setup refuses an existing unmanaged account until you register it with `own`.

```sh
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py setup pet
sudo ./scripts/linux-agent-profile.py setup work
sudo ./scripts/linux-agent-profile.py disown pet
sudo ./scripts/linux-agent-profile.py own pet
```

Repeated setup keeps account IDs and existing home contents, and repairs profile settings. `own` registers an existing regular local account by creating a tracking record. It does not run setup or change account settings or home files. `disown` removes only the tracking record. It does not delete the account or its data. After disown, run `own` before setup.

## Tests

Run the disposable Ubuntu 26.04 tests with:

```sh
make test
```

Docker is required. The test uses the tracked `tests/Dockerfile` and test files. It starts a fresh Ubuntu 26.04 container and mounts the project source and tests read-only. It does not mount host account files, home directories, profile state, or the Docker socket. Test account changes occur only inside the container.
