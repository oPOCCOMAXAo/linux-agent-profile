#!/usr/bin/python3
import errno
import os
import runpy
import sys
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

source, profile = sys.argv[1:]
if Path(source).resolve().parent != scratch / "production" or profile not in (
    "lap_after",
    "lap_after_data",
):
    sys.exit("FAIL: Invalid fault fixture arguments.")

home = Path("/home") / profile
real_mkdir = os.mkdir


def failing_mkdir(path, mode=0o777, *, dir_fd=None):
    target = Path(os.fsdecode(path))
    if not target.is_absolute() and dir_fd is not None:
        target = Path(os.readlink(f"/proc/self/fd/{dir_fd}")) / target
    if target.absolute() != home:
        return real_mkdir(path, mode, dir_fd=dir_fd)
    (scratch / "after-triggered").touch()
    if profile == "lap_after_data":
        real_mkdir(path, mode, dir_fd=dir_fd)
        (home / "keep").write_text("survive a partial failure\n")
    raise OSError(errno.EIO, "Injected guest mkdir failure")


# Patch before loading the guest copy, including imports of os.mkdir by name.
sys.argv = [source, "setup", profile]
with patch("os.mkdir", side_effect=failing_mkdir):
    runpy.run_path(source, run_name="__main__")
