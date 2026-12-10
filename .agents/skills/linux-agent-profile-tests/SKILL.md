---
name: linux-agent-profile-tests
description: Use for Linux Agent Profile integration tests, failure cases, container harness work, and required completion checks after every task, including documentation.
---

# Linux Agent Profile tests

Repository paths in this skill are relative to the project root. Read
`Makefile` and the relevant tests before work.
Keep the existing Python standard-library and POSIX `/bin/sh` test structure.
Do not add a test framework or use Bash-only shell syntax.

## Completion checks

After EVERY task, including documentation, run from the repository root:

```sh
make format
make lint
make test
```

- Keep this exact order. Run all three before the final response.
- `make format` runs `bin/ruff format .`; `make lint` runs `bin/ruff check .`.
  The paths here are relative to the repository root.
- `make test` runs `tests/linux-agent-profile.sh` through the
  Makefile, with `--disposable-ubuntu-26.04`.
  The wrapper builds `tests/Dockerfile` and tests in a fresh guest.
- Test the final formatted files. Inspect the final files after the checks.
  Fix task-related failures and repeat all three checks after corrections.
- Report each exact command and its result. Include failure or block reasons.
  Lint does not prove account or SSH behavior.
- If Docker or another prerequisite is unavailable, report the blocked check.
  Do not use an unsafe fallback or report success for a check that did not pass.
  Do not run `make install-dev-deps` automatically.
- Preserve user edits. Check for formatter changes outside the task files and
  report them.

## Disposable-container boundary

- Keep all account and SSH mutation in the guarded disposable container.
  Never directly run `tests/guest.sh`, `tests/check.sh`,
  or account-changing files in `tests/fixtures/` on the host.
- Retain validation in `tests/validate-container.sh` before startup.
  Preserve guest tokens, guest checks, mount checks, resource limits,
  timeouts, runtime network isolation, and label-checked cleanup.
  Do not bypass checks or create fake guard tokens.
- Keep only the existing source mounts: `scripts/` and
  `tests/`, both read-only, without recursive bind mounts.
  Do not mount host account files, homes, profile state, or the Docker socket
  into the guest.
- The host wrapper needs the local Docker socket at `/var/run/docker.sock`.
  This host requirement does not permit a guest socket mount.
- Preserve private namespaces, no added capabilities, nonprivileged container
  mode, and the no-new-privileges setting.
  The image build can need network access; the running guest stays isolated.
- The harness and Linux controls enforce these boundaries. This skill only
  guides the work.

## Test design

- Use `snapshot()`, `reject_unchanged()`, and `disown_regular_record()` in
  `tests/guest.sh`. Extend the existing concurrency, numeric-ID,
  pre-record failure, post-record failure, and retry cases as needed.
  Check resulting state as well as exit status.
- Keep preflight unchanged-data assertions specific to their tested boundary.
  For partial failures, verify retained work, the incomplete step, and safe
  retry. Do not require a full rollback that the command does not promise.
- Use `tests/fixtures/ssh-cases.sh` for SSH integration cases.
  Use `tests/fixtures/ssh-security-regressions.py` for identity and
  file-access regressions, `tests/fixtures/ssh-fault.py` for injected
  failures, and `tests/fixtures/ssh-acceptance-extra.py` for additional
  acceptance and failure checks.
- Reuse snapshots and fault injection. Check that the intended fault occurred.
  Cover races and retries when they affect the changed behavior.
- Keep passwords and private keys out of test output.
  Preserve the existing `no_password_output()` checks in
  `tests/guest.sh` and
  `tests/fixtures/ssh-acceptance-extra.py`.
