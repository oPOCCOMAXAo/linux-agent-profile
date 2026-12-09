#!/usr/bin/python3 -ISB

import datetime
import errno
import fcntl
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager

STATE = "/var/lib/linux-agent-profile"
PROFILES = STATE + "/profiles"
ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
TOOLS = {
    "getent": "/usr/bin/getent",
    "id": "/usr/bin/id",
    "useradd": "/usr/sbin/useradd",
    "usermod": "/usr/sbin/usermod",
    "chage": "/usr/bin/chage",
}
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
USAGE = """Usage: linux-agent-profile.py setup <profile>
       linux-agent-profile.py own <profile>
       linux-agent-profile.py disown <profile>
       linux-agent-profile.py help

setup   Create or repair a managed account and its private home.
own     Register an existing regular local account without changing it.
disown  Remove the record without changing the account or its files.

Names must match [a-z][a-z0-9_-]{0,31}; root is not allowed.
setup, own, and disown require root. Help also accepts -h and --help.
"""


class ProfileError(Exception):
    pass


class UsageError(ProfileError):
    pass


class Identity:
    def __init__(self, entry, group):
        self.password = entry[1]
        self.uid = int(entry[2])
        self.gid = int(entry[3])
        self.home = entry[5]
        self.shell = entry[6]
        self.group = group


def parse_arguments(arguments):
    if not arguments:
        raise UsageError("A command is required.")
    command = arguments[0]
    if command in ("help", "-h", "--help"):
        if len(arguments) != 1:
            raise UsageError("Help does not accept arguments.")
        return "help", None
    if command not in ("setup", "own", "disown"):
        raise UsageError("Unknown command.")
    if len(arguments) != 2:
        raise UsageError(f"{command} requires exactly one profile name.")
    profile = arguments[1]
    if profile == "root" or re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", profile) is None:
        raise UsageError("Invalid profile name.")
    return command, profile


def require_tools(command):
    names = []
    if command in ("setup", "own"):
        names.append("getent")
    if command == "setup":
        names.extend(("id", "useradd", "usermod", "chage"))
    for name in names:
        require_executable(TOOLS[name])
    if command == "setup":
        require_executable("/bin/bash")


def require_executable(path):
    try:
        metadata = os.stat(path)
    except OSError:
        raise ProfileError(f"Required executable is not available: {path}") from None
    if not stat.S_ISREG(metadata.st_mode) or not os.access(path, os.X_OK):
        raise ProfileError(f"Required executable is not available: {path}")


def run_tool(name, arguments):
    try:
        return subprocess.run(
            [TOOLS[name], *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=ENVIRONMENT,
            cwd="/",
            check=False,
        )
    except OSError:
        raise ProfileError(f"Cannot run the system {name} command.") from None


def change_account(tool, arguments, message):
    if run_tool(tool, arguments).returncode != 0:
        raise ProfileError(message)


@contextmanager
def opened_directory(path, parent_fd=None):
    fd = os.open(path, DIRECTORY_FLAGS, dir_fd=parent_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def path_metadata(path, parent_fd=None):
    try:
        return os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def check_parent(fd, path):
    metadata = os.fstat(fd)
    if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o022:
        raise ProfileError(
            f"Parent must be owned by root and not writable by group or others: {path}"
        )


def check_private_directory(fd, path):
    metadata = os.fstat(fd)
    if (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode)) != (
        0,
        0,
        0o700,
    ):
        raise ProfileError(f"State directory must be root:root with mode 0700: {path}")


def check_private_file(metadata, path, single_link=True):
    if not stat.S_ISREG(metadata.st_mode):
        raise ProfileError(f"State file must be a regular file, not a symlink: {path}")
    if (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode)) != (
        0,
        0,
        0o600,
    ):
        raise ProfileError(f"State file must be root:root with mode 0600: {path}")
    if single_link and metadata.st_nlink != 1:
        raise ProfileError(f"State file must have one link: {path}")


def check_same_file(fd, metadata, path):
    current = os.fstat(fd)
    if metadata is None or (current.st_dev, current.st_ino) != (
        metadata.st_dev,
        metadata.st_ino,
    ):
        raise ProfileError(f"Path changed during the operation: {path}")


def remove_temporary(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


@contextmanager
def temporary_file(directory, prefix):
    fd, path = tempfile.mkstemp(dir=directory, prefix=prefix)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        check_private_file(os.fstat(fd), path)
        yield fd, path
    finally:
        try:
            remove_temporary(path)
        finally:
            os.close(fd)


def initialize_state():
    temporary = tempfile.mkdtemp(dir="/var/lib", prefix=".linux-agent-profile.")
    try:
        with opened_directory(temporary) as fd:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o700)
            check_private_directory(fd, temporary)
            lock_fd = os.open(
                "lock",
                os.O_RDWR | os.O_CREAT | os.O_EXCL | FILE_FLAGS,
                0o600,
                dir_fd=fd,
            )
            try:
                os.fchown(lock_fd, 0, 0)
                os.fchmod(lock_fd, 0o600)
                check_private_file(os.fstat(lock_fd), temporary + "/lock")
                os.fsync(lock_fd)
            finally:
                os.close(lock_fd)
            os.fsync(fd)
        # A published directory contains its lock, so another initializer cannot replace it.
        if path_metadata(STATE) is None:
            try:
                os.rename(temporary, STATE)
                temporary = None
            except OSError as error:
                if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                    raise
    finally:
        if temporary is not None:
            try:
                remove_temporary(temporary + "/lock")
            finally:
                os.rmdir(temporary)


def acquire_lock(stack, state_fd):
    if path_metadata("lock", state_fd) is None:
        fd, temporary = stack.enter_context(temporary_file(STATE, ".lock."))
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            # Lock before publication; other callers must wait for the extra link to go.
            os.link(temporary, "lock", dst_dir_fd=state_fd, follow_symlinks=False)
        except FileExistsError:
            remove_temporary(temporary)
        else:
            remove_temporary(temporary)
            os.fsync(state_fd)
            check_private_file(os.fstat(fd), STATE + "/lock")
            check_same_file(fd, path_metadata("lock", state_fd), STATE + "/lock")
            return

    metadata = path_metadata("lock", state_fd)
    if metadata is None:
        raise ProfileError("The state lock disappeared.")
    check_private_file(metadata, STATE + "/lock", single_link=False)
    fd = os.open("lock", os.O_RDWR | FILE_FLAGS, dir_fd=state_fd)
    stack.callback(os.close, fd)
    check_same_file(fd, metadata, STATE + "/lock")
    check_private_file(os.fstat(fd), STATE + "/lock", single_link=False)
    fcntl.flock(fd, fcntl.LOCK_EX)
    check_same_file(fd, path_metadata("lock", state_fd), STATE + "/lock")
    check_private_file(os.fstat(fd), STATE + "/lock")


@contextmanager
def prepared_state(command):
    with ExitStack() as stack:
        for path in ("/", "/var", "/var/lib"):
            fd = stack.enter_context(opened_directory(path))
            check_parent(fd, path)
        if path_metadata(STATE) is None:
            if command == "disown":
                yield None
                return
            initialize_state()
        state_fd = stack.enter_context(opened_directory(STATE))
        check_private_directory(state_fd, STATE)
        acquire_lock(stack, state_fd)
        check_same_file(state_fd, path_metadata(STATE), STATE)
        check_private_directory(state_fd, STATE)
        if path_metadata("profiles", state_fd) is None:
            if command == "disown":
                yield None
                return
            os.mkdir("profiles", 0o700, dir_fd=state_fd)
            with opened_directory("profiles", state_fd) as fd:
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o700)
            os.fsync(state_fd)
        profiles_fd = stack.enter_context(opened_directory("profiles", state_fd))
        check_private_directory(profiles_fd, PROFILES)
        yield profiles_fd


def valid_id(value):
    return (
        re.fullmatch(rb"(0|[1-9][0-9]{0,9})", value) is not None
        and int(value) <= 4294967294
    )


def same_id(value, number):
    value = value.lstrip(b" \t\r\v\f").removeprefix(b"+")
    if re.fullmatch(rb"[0-9]+", value) is None:
        return False
    return (value.lstrip(b"0") or b"0") == str(number).encode("ascii")


def record_bytes(profile, uid, gid):
    return f"{profile}:{uid}:{gid}\n".encode("ascii")


def read_record(profiles_fd, profile):
    metadata = path_metadata(profile, profiles_fd)
    if metadata is None:
        return None
    path = PROFILES + "/" + profile
    check_private_file(metadata, path)
    fd = os.open(profile, os.O_RDONLY | FILE_FLAGS, dir_fd=profiles_fd)
    try:
        check_same_file(fd, metadata, path)
        metadata = os.fstat(fd)
        check_private_file(metadata, path)
        if not 6 <= metadata.st_size <= 55:
            raise ProfileError(f"Corrupt management record for {profile}.")
        data = b""
        while len(data) <= 55:
            part = os.read(fd, 56 - len(data))
            if not part:
                break
            data += part
        check_private_file(os.fstat(fd), path)
        check_same_file(fd, path_metadata(profile, profiles_fd), path)
    finally:
        os.close(fd)
    fields = data.removesuffix(b"\n").split(b":")
    if (
        len(fields) != 3
        or fields[0] != profile.encode("ascii")
        or not valid_id(fields[1])
        or fields[1] == b"0"
        or not valid_id(fields[2])
    ):
        raise ProfileError(f"Corrupt management record for {profile}.")
    uid, gid = int(fields[1]), int(fields[2])
    if data != record_bytes(profile, uid, gid):
        raise ProfileError(f"Corrupt management record for {profile}.")
    return uid, gid


def match_record(record, identity, profile):
    if record != (identity.uid, identity.gid):
        raise ProfileError(f"The recorded UID or GID no longer matches {profile}.")


def write_record(profiles_fd, profile, identity):
    if path_metadata(profile, profiles_fd) is not None:
        raise ProfileError(f"A management record appeared for {profile}.")
    with temporary_file(PROFILES, ".record.") as (fd, temporary):
        data = record_bytes(profile, identity.uid, identity.gid)
        offset = 0
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written == 0:
                raise ProfileError("Cannot write the management record.")
            offset += written
        os.fsync(fd)
        check_private_file(os.fstat(fd), temporary)
        if path_metadata(profile, profiles_fd) is not None:
            raise ProfileError(f"A management record appeared for {profile}.")
        os.rename(temporary, profile, dst_dir_fd=profiles_fd)
        os.fsync(profiles_fd)
    match_record(read_record(profiles_fd, profile), identity, profile)


def read_local_file(name):
    try:
        with open("/etc/" + name, "rb") as source:
            data = source.read()
    except OSError:
        raise ProfileError(f"Cannot read /etc/{name}.") from None
    if b"\0" in data:
        raise ProfileError(f"Invalid data in /etc/{name}.")
    return data


def database_entries(data, database):
    if b"\0" in data:
        raise ProfileError(f"Invalid data in the {database} database.")
    return [line.split(b":") for line in data.split(b"\n") if line]


def local_entries(database):
    return database_entries(read_local_file(database), database)


def load_uid_range():
    values = {}
    for line in read_local_file("login.defs").split(b"\n"):
        fields = line.split(b"#", 1)[0].split()
        if not fields or fields[0] not in (b"UID_MIN", b"UID_MAX"):
            continue
        if len(fields) != 2 or fields[0] in values or not valid_id(fields[1]):
            raise ProfileError("Invalid regular-user UID range in /etc/login.defs.")
        values[fields[0]] = int(fields[1])
    lower, upper = values.get(b"UID_MIN", 1000), values.get(b"UID_MAX", 60000)
    if not 0 < lower <= upper:
        raise ProfileError("Invalid regular-user UID range in /etc/login.defs.")
    return lower, upper


def system_entries(database, key=None):
    arguments = ["--", database]
    if key is not None:
        arguments.append(key)
    result = run_tool("getent", arguments)
    if (
        key is not None
        and result.returncode == 2
        and not result.stdout
        and not result.stderr
    ):
        return []
    if result.returncode != 0 or result.stderr:
        operation = "lookup" if key is not None else "enumeration"
        raise ProfileError(f"System {database} {operation} failed.")
    entries = database_entries(result.stdout, database)
    if key is not None and not entries:
        raise ProfileError(f"System {database} lookup returned no entry.")
    return entries


def check_passwd_entries(entries, expected, profile):
    fields = (0, 2, 3, 5, 6)
    if (
        len(entries) != 1
        or len(entries[0]) != 7
        or any(entries[0][field] != expected[field] for field in fields)
    ):
        raise ProfileError(
            f"System and local account identities disagree for {profile}."
        )


def check_group_entries(entries, expected, profile):
    if (
        len(entries) != 1
        or len(entries[0]) != 4
        or entries[0][0] != expected[0]
        or entries[0][2] != expected[2]
    ):
        raise ProfileError(
            f"System and local primary group identities disagree for {profile}."
        )


def load_identity(profile, uid_range):
    name = profile.encode("ascii")
    accounts = local_entries("passwd")
    matching = [entry for entry in accounts if entry[0] == name]
    if len(matching) != 1 or len(matching[0]) != 7:
        raise ProfileError(f"{profile} must be one existing local account.")
    account = matching[0]
    if (
        not valid_id(account[2])
        or not valid_id(account[3])
        or not uid_range[0] <= int(account[2]) <= uid_range[1]
    ):
        raise ProfileError(f"{profile} is not a regular local account.")
    uid, gid = int(account[2]), int(account[3])
    aliases = [
        entry for entry in accounts if len(entry) >= 3 and same_id(entry[2], uid)
    ]
    if aliases != [account]:
        raise ProfileError(f"The local UID for {profile} is ambiguous.")
    groups = local_entries("group")
    matching = [entry for entry in groups if len(entry) >= 3 and same_id(entry[2], gid)]
    if len(matching) != 1 or len(matching[0]) != 4 or not matching[0][0]:
        raise ProfileError(f"{profile} must have one local primary group.")
    group = matching[0]
    if len([entry for entry in groups if entry[0] == group[0]]) != 1:
        raise ProfileError("The local primary group name is ambiguous.")
    group = [group[0], group[1], account[3], group[3]]
    for key in (profile, str(uid)):
        check_passwd_entries(system_entries("passwd", key), account, profile)
    # These checks cannot detect remote identities that NSS does not expose.
    visible = system_entries("passwd")
    matching = [
        entry
        for entry in visible
        if entry[0] == name or (len(entry) >= 3 and same_id(entry[2], uid))
    ]
    check_passwd_entries(matching, account, profile)
    for key in (group[0], str(gid)):
        check_group_entries(system_entries("group", key), group, profile)
    visible = system_entries("group")
    matching = [
        entry
        for entry in visible
        if entry[0] == group[0] or (len(entry) >= 3 and same_id(entry[2], gid))
    ]
    check_group_entries(matching, group, profile)
    return Identity(account, group)


def check_home_path(home_fd, profile):
    check_parent(home_fd, "/home")
    metadata = path_metadata(profile, home_fd)
    if metadata is not None and not stat.S_ISDIR(metadata.st_mode):
        raise ProfileError(
            f"Home path must be a directory, not a symlink: /home/{profile}"
        )
    return metadata


def lists_member(entries, name, fields):
    return any(
        name in entry[field].split(b",")
        for entry in entries
        for field in fields
        if len(entry) > field
    )


def check_new_profile(profile, home_fd):
    name = profile.encode("ascii")
    local = {}
    for database in ("passwd", "group", "shadow", "gshadow"):
        local[database] = local_entries(database)
        if any(entry[0] == name for entry in local[database]):
            raise ProfileError(
                f"A local {database} entry already exists for {profile}."
            )
    for database in ("passwd", "group"):
        if system_entries(database, profile):
            raise ProfileError(
                f"An unmanaged system {database} entry exists for {profile}."
            )
        entries = system_entries(database)
        if any(entry[0] == name for entry in entries):
            raise ProfileError(
                f"An unmanaged system {database} entry exists for {profile}."
            )
        if database == "group" and lists_member(entries, name, (3,)):
            raise ProfileError(f"A system group already lists {profile} as a member.")
    if lists_member(local["group"], name, (3,)):
        raise ProfileError(f"A local group already lists {profile} as a member.")
    if lists_member(local["gshadow"], name, (2, 3)):
        raise ProfileError(
            f"A local group already lists {profile} as a member or administrator."
        )
    if path_metadata(profile, home_fd) is not None:
        raise ProfileError(f"An unmanaged home path already exists: /home/{profile}")


def load_shadow_state(profile, identity):
    matching = [
        entry
        for entry in local_entries("shadow")
        if entry[0] == profile.encode("ascii")
    ]
    if len(matching) != 1 or len(matching[0]) != 9:
        raise ProfileError(f"Cannot read one local shadow entry for {profile}.")
    entry = matching[0]
    if any(
        field not in (b"", b"-1") and re.fullmatch(rb"[0-9]+", field) is None
        for field in entry[2:8]
    ):
        raise ProfileError(f"Invalid local shadow settings for {profile}.")
    locked = entry[1].startswith((b"!", b"*")) and (
        identity.password == b"x" or identity.password.startswith((b"!", b"*"))
    )
    return {
        "locked": locked,
        "no_expiry": entry[7] in (b"", b"-1"),
        "no_inactive": entry[6] in (b"", b"-1"),
        "no_maximum": entry[4] in (b"", b"-1"),
        "forced_change": re.fullmatch(rb"0+", entry[2]) is not None,
    }


def verify_account_settings(profile, identity):
    if (
        identity.home != f"/home/{profile}".encode("ascii")
        or identity.shell != b"/bin/bash"
    ):
        raise ProfileError(f"Account home or shell verification failed for {profile}.")
    settings = load_shadow_state(profile, identity)
    if (
        not all(
            settings[field]
            for field in ("locked", "no_expiry", "no_inactive", "no_maximum")
        )
        or settings["forced_change"]
    ):
        raise ProfileError(
            f"Password lock or account availability verification failed for {profile}."
        )


def verify_new_groups(profile, identity):
    name = profile.encode("ascii")
    if identity.group[0] != name or identity.gid == 0:
        raise ProfileError("The new account does not have its private primary group.")
    for entries in (local_entries("passwd"), system_entries("passwd")):
        if any(
            len(entry) >= 4 and same_id(entry[3], identity.gid) and entry[0] != name
            for entry in entries
        ):
            raise ProfileError("Another account uses the new primary group.")
    groups = system_entries("group", profile)
    check_group_entries(groups, identity.group, profile)
    for group in (identity.group, groups[0]):
        if any(member != name for member in group[3].split(b",") if member):
            raise ProfileError("The new primary group has an unexpected member.")
    for entries in (local_entries("group"), system_entries("group")):
        if any(
            len(entry) >= 4
            and name in entry[3].split(b",")
            and not same_id(entry[2], identity.gid)
            for entry in entries
        ):
            raise ProfileError("The new account has an unexpected supplementary group.")
    result = run_tool("id", ["-G", "--", profile])
    memberships = result.stdout.split()
    if result.returncode != 0 or result.stderr or not memberships:
        raise ProfileError("Cannot check the new account's group memberships.")
    if any(not same_id(group, identity.gid) for group in memberships):
        raise ProfileError("The new account has an unexpected supplementary group.")


def reconcile_account(profile, identity):
    settings = load_shadow_state(profile, identity)
    arguments = []
    home = f"/home/{profile}"
    if identity.home != home.encode("ascii"):
        arguments.extend(("-d", home))
    if identity.shell != b"/bin/bash":
        arguments.extend(("-s", "/bin/bash"))
    if not settings["locked"]:
        arguments.append("-L")
    if not settings["no_expiry"]:
        arguments.extend(("-e", ""))
    if not settings["no_inactive"]:
        arguments.extend(("-f", "-1"))
    if arguments:
        change_account(
            "usermod",
            [*arguments, "--", profile],
            "Account repair failed; the account and its data were retained.",
        )
    if not settings["no_maximum"]:
        change_account(
            "chage",
            ["-M", "-1", "--", profile],
            "Password age repair failed; the account and its data were retained.",
        )
    if settings["forced_change"]:
        today = datetime.datetime.now(datetime.UTC).date().isoformat()
        change_account(
            "chage",
            ["-d", today, "--", profile],
            "Password change date repair failed; the account and its data were retained.",
        )


def reconcile_home(home_fd, profile, identity):
    if check_home_path(home_fd, profile) is None:
        os.mkdir(profile, 0o700, dir_fd=home_fd)
    with opened_directory(profile, home_fd) as fd:
        metadata = os.fstat(fd)
        if (metadata.st_uid, metadata.st_gid) != (identity.uid, identity.gid):
            os.fchown(fd, identity.uid, identity.gid)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            os.fchmod(fd, 0o700)
        check_same_file(fd, path_metadata(profile, home_fd), f"/home/{profile}")


def verify_home(home_fd, profile, identity):
    metadata = check_home_path(home_fd, profile)
    if metadata is None:
        raise ProfileError("The managed home is missing.")
    if (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode)) != (
        identity.uid,
        identity.gid,
        0o700,
    ):
        raise ProfileError("Home ownership or permission verification failed.")


def setup_profile(profiles_fd, profile, uid_range):
    with opened_directory("/") as root_fd:
        check_parent(root_fd, "/")
    with opened_directory("/home") as home_fd:
        check_home_path(home_fd, profile)
        record = read_record(profiles_fd, profile)
        if record is not None:
            identity = load_identity(profile, uid_range)
            match_record(record, identity, profile)
            reconcile_account(profile, identity)
        else:
            check_new_profile(profile, home_fd)
            change_account(
                "useradd",
                [
                    "-M",
                    "-U",
                    "-G",
                    "",
                    "-d",
                    f"/home/{profile}",
                    "-s",
                    "/bin/bash",
                    "-e",
                    "",
                    "-f",
                    "-1",
                    "-K",
                    "PASS_MAX_DAYS=-1",
                    "--",
                    profile,
                ],
                "Account creation failed. Inspect any partial account before using own.",
            )
            identity = load_identity(profile, uid_range)
            verify_account_settings(profile, identity)
            verify_new_groups(profile, identity)
            if path_metadata(profile, home_fd) is not None:
                raise ProfileError(
                    "A home path appeared before registration; inspect the untracked account."
                )
            write_record(profiles_fd, profile, identity)
        reconcile_home(home_fd, profile, identity)
        identity = load_identity(profile, uid_range)
        match_record(read_record(profiles_fd, profile), identity, profile)
        verify_account_settings(profile, identity)
        verify_home(home_fd, profile, identity)


def own_profile(profiles_fd, profile, uid_range):
    record = read_record(profiles_fd, profile)
    identity = load_identity(profile, uid_range)
    if record is None:
        write_record(profiles_fd, profile, identity)
    else:
        match_record(record, identity, profile)


def disown_profile(profiles_fd, profile):
    metadata = path_metadata(profile, profiles_fd)
    if metadata is None:
        return
    if not stat.S_ISREG(metadata.st_mode):
        raise ProfileError(
            f"State file must be a regular file, not a symlink: {PROFILES}/{profile}"
        )
    os.unlink(profile, dir_fd=profiles_fd)
    os.fsync(profiles_fd)


def interrupted(signum, frame):
    raise ProfileError(
        "Operation interrupted; inspect any partial changes before you repeat it."
    )


def main(arguments):
    os.umask(0o077)
    os.environ.update(ENVIRONMENT)
    command, profile = parse_arguments(arguments)
    if command == "help":
        print(USAGE, end="", flush=True)
        return 0
    if os.geteuid() != 0:
        raise ProfileError(f"{command} requires effective UID 0.")
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupted)
    require_tools(command)
    with prepared_state(command) as profiles_fd:
        if profiles_fd is None:
            return 0
        if command == "disown":
            disown_profile(profiles_fd, profile)
        else:
            uid_range = load_uid_range()
            if command == "setup":
                setup_profile(profiles_fd, profile, uid_range)
            else:
                own_profile(profiles_fd, profile, uid_range)
    return 0


def entrypoint():
    try:
        return main(sys.argv[1:])
    except UsageError as error:
        print(f"linux-agent-profile: {error}", file=sys.stderr)
        print(USAGE, end="", file=sys.stderr)
        return 2
    except ProfileError as error:
        print(f"linux-agent-profile: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        path = f" ({error.filename!r})" if error.filename is not None else ""
        print(
            f"linux-agent-profile: System operation failed{path}: {error.strerror or 'I/O error'}.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("linux-agent-profile: Operation interrupted.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entrypoint())
