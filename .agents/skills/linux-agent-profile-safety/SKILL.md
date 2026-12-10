---
name: linux-agent-profile-safety
description: Use for changes or reviews of Linux Agent Profile account lifecycle, privileged file access, identity checks, or SSH behavior.
---

# Linux Agent Profile safety

Repository paths in this skill are relative to the project root. Read the relevant
parts of `README.md` and `scripts/linux-agent-profile.py` before work.
All implementation functions below are in that Python file.
These instructions guide work. Linux controls and harness guards enforce
boundaries; this skill does not provide isolation.

## Account lifecycle and identity

- Keep the commands distinct:
  - `setup_account()` creates or repairs the account and its private home.
    `setup_profile()` also prepares caller key files, SSH access, and workspace.
  - `own_profile()` registers an existing regular local account only.
    It does not change account settings, passwords, groups, or home files.
  - `disown_profile()` removes the tracking record only.
    It does not delete the account or data, remove keys, or revoke SSH access.
- Preserve checks in `load_caller()`, `load_identity()`, and `match_record()`.
  Keep local and system identity agreement, numeric UID/GID checks, and
  rejection of ambiguous identities. Validate the caller's sudo identity.
  Get the caller home and primary group from the account database.
- Keep setup passwords locked, accounts available, and profile homes private
  with mode `0700`. These setup rules do not make `own` a repair command.
- Do not add privileged groups or sudo access. New profiles have a private
  primary group and no supplementary groups.
  Existing owned accounts retain their groups, including a primary GID of 0.
  Do not add a blanket rejection of existing privileged groups.
- Keep account IDs and existing data stable across repeated setup.
  `reconcile_home()` repairs only the home directory itself.
  Do not change it to move old home data or change contents recursively.

## Privileged paths and state

- Reuse `prepared_state()`, `acquire_lock()`, `read_record()`, and
  `write_record()` for the relevant state operations.
- Retain directory file descriptors, no-follow opens, owner and mode checks,
  hard-link checks, identity checks for opened files, locks, and atomic
  publication where the operation requires them.
  Do not replace these checks with path-only checks.
- Keep the deliberate `disown_profile()` exception: it can remove corrupt
  regular records, including records with bad owners, modes, or extra links.
  Trusted state directories and lock checks still apply.
  Symlinks and other nonregular records must still be rejected.
- Use the correct account identity for user-home work through `run_as()`.
  Caller files belong to the caller; profile authorization belongs to the
  profile. Retain `user_home()`, `check_user_file()`, and
  `check_user_binding()` checks. Do not expand root access to user files.

## SSH access

- Keep the dedicated caller private key in the caller's home.
  Reuse `caller_key()`, `derive_public_key()`, and `publish_file()`.
  Preserve key validation, file modes, and atomic publication.
  Do not replace personal keys or publish private key data.
- Preserve unrelated authorization entries and loopback-only access for the
  managed key. Use `authorized_key_fields()`, `authorized_data()`,
  `preflight_authorization()`, and `authorize_key()`.
  Reject conflicting options for the same key instead of removing restrictions.
- `check_ssh_server()` checks for an SSH banner within a time and data limit.
  It does not authenticate or prove that profile login works.
- Do not change server policy, unlock passwords, or disable host-key checks to
  force success. Keep the existing server requirements.

## Failure and regression work

- Distinguish preflight rejection from failure after changes begin.
  Keep the tested unchanged-data boundaries for preflight errors.
  Do not promise that every rejected command leaves all state absent.
- `setup_profile()` retains successful work for a safe retry.
  Preserve completed and incomplete step reports. Do not promise full rollback.
  A partial account without a record needs inspection before explicit `own`.
- Add focused regression tests for changed safety behavior.
  Use the existing cases in `tests/guest.sh`,
  `tests/fixtures/ssh-cases.sh`,
  `tests/fixtures/ssh-security-regressions.py`,
  `tests/fixtures/ssh-fault.py`, and
  `tests/fixtures/ssh-acceptance-extra.py`.
- Keep all account-changing experiments and tests in the guarded disposable
  container. Never run them on the host.
