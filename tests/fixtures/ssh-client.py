#!/usr/bin/python3
import os
import pwd
import sys
from pathlib import Path

caller, profile, key, known_hosts, address = sys.argv[1:]
if (
    not Path("/.dockerenv").is_file()
    or not os.environ.get("LAP_TEST_TOKEN")
    or known_hosts != "/run/linux-agent-profile-ssh/known_hosts"
    or address not in ("localhost", "127.0.0.1", "::1")
):
    sys.exit("FAIL: Invalid guest SSH client arguments.")

identity = pwd.getpwnam(caller)
expected_groups = set(os.getgrouplist(caller, identity.pw_gid))
if (
    identity.pw_uid == 0
    or os.getresuid() != (identity.pw_uid,) * 3
    or os.getresgid() != (identity.pw_gid,) * 3
    or set(os.getgroups()) != expected_groups
    or 0 in os.getgroups()
):
    sys.exit("FAIL: SSH client credentials are not the invoking user's credentials.")

environment = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "HOME": identity.pw_dir,
    "USER": caller,
    "LOGNAME": caller,
}
os.execve(
    "/usr/bin/ssh",
    [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=3",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "LogLevel=ERROR",
        "-i",
        key,
        "-p",
        "22",
        f"{profile}@{address}",
        "id -u",
    ],
    environment,
)
