# Linux Agent Profile

## Scope and files

This project manages Linux account profiles and local SSH access.
It uses Python 3.11 or later, the standard library, and system account tools.
Private homes do not provide full filesystem or application isolation.

- `README.md`: supported behavior, use, SSH requirements, and test entry point.
- `scripts/linux-agent-profile.py`: CLI, account identity, state, homes, and SSH.
- `tests/`: disposable-container harness, integration tests, and fault fixtures.
- `Makefile`: format, lint, and test commands.

## Work rules

- Keep Python code standard-library only. Keep shell tests POSIX `/bin/sh`.
- Do not change dependencies or frameworks without a separate request.
- Read current files before edits. Preserve user changes and TODO comments.
- Do applicable TODO work. Ask when a TODO instruction is not clear.
- Do not do Git operations unless the user asks.
- Use short ASD-STE100 Simplified Technical English.
- Add comments only when needed to explain why code is necessary.

## Skills and boundaries

- Load `linux-agent-profile-safety` for changes or reviews of account lifecycle,
  privileged file access, identity checks, or SSH behavior.
- Load `linux-agent-profile-tests` for integration tests, failure cases, harness
  work, and the required completion checks after every task.
- Load both when the task covers both areas.
- Do not load the safety skill for unrelated documentation work.
- Never run account-changing tests or guest fixtures on the host.
  Retain the guarded disposable-container harness.
- Skills guide work. Linux controls and harness guards enforce boundaries.
  Skills do not enforce isolation.

## Required completion checks

After EVERY task, including documentation, run these commands from the
repository root in this exact order before the final response:

```sh
make format
make lint
make test
```

- Test the final formatted files. Inspect them after the checks.
- Fix task-related failures. After corrections, repeat all three checks in order.
- If a prerequisite is unavailable, report the blocked check and its cause.
  Do not use host fixtures as a fallback.
- Report exact commands and results, including failed or blocked checks.
  Never report a pass for a check that did not pass.
- Do not run `make install-dev-deps` automatically.
