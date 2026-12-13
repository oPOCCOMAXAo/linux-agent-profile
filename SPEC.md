# Linux Agent Profile

> **Specification:** This file defines what `linux-agent-profile` must do,
> even if the current implementation differs.

`linux-agent-profile` manages local Linux accounts. The **caller** is the user
who runs the command. The **profile** is the account that the command manages.

## `setup [--dolphin] <profile>`

Example: `linux-agent-profile setup --dolphin agent-profile`

### Required setup

With or without `--dolphin`, the command must:

1. Check that the required programs are available and the local SSH server
   responds at `127.0.0.1:22`.
2. If the account does not exist, create it and register it as a managed profile.
   If the account exists but is not managed, stop with an error.
3. Lock the profile password to prevent password authentication.
4. Set the profile as the owner of `/home/<profile>` and set its mode to `0700`.
5. Create these directories in the profile's home if they do not exist:
   - `/home/<profile>/workspace`
   - `/home/<profile>/.config/opencode`
6. Create or reuse the caller's dedicated `linux-agent-profile` SSH key pair.
7. Add the public key to the profile's `.ssh/authorized_keys` for local
   connections only.
8. Configure the caller's SSH client to use the dedicated key for
   `<profile>@127.0.0.1`.

### `--dolphin`

Only with `--dolphin`, add a bookmark to the caller's Dolphin Places:

- Name: `Profile: <profile>`
- URL: `sftp://<profile>@127.0.0.1/home/<profile>/`

## `own <profile>`

Register an existing local account as a managed profile. Change only the
management record. Do not run `setup`.

## `disown <profile>`

Remove only the management record. Do not delete the account or its files.
Do not revoke SSH access.
