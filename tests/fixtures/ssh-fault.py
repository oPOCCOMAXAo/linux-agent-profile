#!/usr/bin/python3
import errno
import os
import runpy
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

scratch = Path("/run/linux-agent-profile-tests")
if (
    not Path("/.dockerenv").is_file()
    or not os.environ.get("LAP_TEST_TOKEN")
    or not (scratch / "guest-token").is_file()
    or (scratch / "guest-token").read_text().strip() != os.environ["LAP_TEST_TOKEN"]
):
    sys.exit("FAIL: The disposable guest guard is absent.")

source, fault, profile = sys.argv[1:]
if (
    Path(source).resolve().parent != scratch / "production"
    or fault not in ("stage", "private", "authorization", "public-workspace")
    or profile != "lap_target_" + fault
    or os.environ.get("SUDO_USER") != "lap_fault_" + fault
):
    sys.exit("FAIL: Invalid SSH fault fixture arguments.")

caller_home = Path("/home") / ("lap_fault_" + fault)
private_key = caller_home / ".ssh/id_ed25519_linux_agent_profile"
public_key = private_key.with_suffix(".pub")
authorization = Path("/home") / profile / ".ssh/authorized_keys"
marker = caller_home / "fault-triggered"
real_run = subprocess.run
real_open = os.open
real_link = os.link
real_mkdir = os.mkdir
real_rename = os.rename
real_replace = os.replace


def resolved(path, directory_fd=None):
    path = Path(os.fsdecode(path))
    if not path.is_absolute() and directory_fd is not None:
        path = Path(os.readlink(f"/proc/self/fd/{directory_fd}")) / path
    return path.absolute()


def fail_publication(path, directory_fd=None):
    target = resolved(path, directory_fd)
    if (fault == "private" and target == public_key and private_key.is_file()) or (
        fault == "authorization" and target == authorization
    ):
        owner_home = (
            authorization.parent.parent if fault == "authorization" else caller_home
        )
        expected_uid = owner_home.stat().st_uid
        if (
            expected_uid == 0
            or os.getresuid() != (expected_uid,) * 3
            or 0 in os.getgroups()
        ):
            sys.exit("FAIL: SSH publication retained privileged credentials.")
        marker.write_text(fault + "\n")
        raise OSError(errno.EIO, "Injected guest SSH publication failure")


def failing_open(path, flags, mode=0o777, *, dir_fd=None):
    if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        fail_publication(path, dir_fd)
    return real_open(path, flags, mode, dir_fd=dir_fd)


def failing_mkdir(path, mode=0o777, *, dir_fd=None):
    target = resolved(path, dir_fd)
    if (
        fault == "public-workspace"
        and target.parent == caller_home / ".ssh"
        and target.name.startswith(".linux-agent-profile.")
    ):
        expected_uid = caller_home.stat().st_uid
        if (
            not private_key.is_file()
            or public_key.exists()
            or expected_uid == 0
            or os.getresuid() != (expected_uid,) * 3
            or 0 in os.getgroups()
        ):
            sys.exit("FAIL: Public staging did not follow private publication.")
        marker.write_text(fault + "\n")
        raise OSError(errno.EIO, "Injected guest SSH workspace failure")
    return real_mkdir(path, mode, dir_fd=dir_fd)


def failing_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
    fail_publication(dst, dst_dir_fd)
    return real_link(
        src,
        dst,
        src_dir_fd=src_dir_fd,
        dst_dir_fd=dst_dir_fd,
        follow_symlinks=follow_symlinks,
    )


def failing_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
    fail_publication(dst, dst_dir_fd)
    return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)


def failing_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
    fail_publication(dst, dst_dir_fd)
    return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)


def failing_run(arguments, *args, **kwargs):
    if (
        fault == "stage"
        and isinstance(arguments, (list, tuple))
        and Path(os.fsdecode(arguments[0])).name == "ssh-keygen"
        and "-t" in arguments
        and "-f" in arguments
    ):
        target = Path(os.fsdecode(arguments[arguments.index("-f") + 1]))
        if not target.is_absolute():
            target = Path(kwargs.get("cwd", os.getcwd())) / target
        target = target.resolve()
        if target == private_key or caller_home / ".ssh" not in target.parents:
            sys.exit(
                "FAIL: Key generation did not use a caller-owned staging directory."
            )
        if os.getresuid() != (caller_home.stat().st_uid,) * 3 or 0 in os.getgroups():
            sys.exit("FAIL: Staged key generation retained privileged credentials.")
        marker.write_text(fault + "\n")
        # Keep the production child credentials when the generator fails part-way.
        return real_run(
            [
                "/bin/sh",
                "-c",
                'printf "incomplete private key\\n" >"$1"; exit 71',
                "sh",
                str(target),
            ],
            *args,
            **kwargs,
        )
    return real_run(arguments, *args, **kwargs)


module = runpy.run_path(source)
scope = module["entrypoint"].__globals__
real_publish = scope["publish_file"]


def failing_publish(source_fd, source, destination_fd, destination):
    fail_publication(destination, destination_fd)
    return real_publish(source_fd, source, destination_fd, destination)


sys.argv = [source, "setup", profile]
with ExitStack() as patches:
    patches.enter_context(patch.dict(scope, publish_file=failing_publish))
    patches.enter_context(patch("os.open", side_effect=failing_open))
    patches.enter_context(patch("os.mkdir", side_effect=failing_mkdir))
    patches.enter_context(patch("os.link", side_effect=failing_link))
    patches.enter_context(patch("os.rename", side_effect=failing_rename))
    patches.enter_context(patch("os.replace", side_effect=failing_replace))
    patches.enter_context(patch("subprocess.run", side_effect=failing_run))
    sys.exit(module["entrypoint"]())
