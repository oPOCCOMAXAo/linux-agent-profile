#!/usr/bin/python3 -ISB

import base64
import binascii
import ctypes
import datetime
import errno
import fcntl
import os
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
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
    "ssh": "/usr/bin/ssh",
    "ssh-keygen": "/usr/bin/ssh-keygen",
}
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
RENAME_NOREPLACE = 1
KEY_NAME = "id_ed25519_linux_agent_profile"
KEY_COMMENT = b"linux-agent-profile"
KEY_OPTIONS = b'from="127.0.0.1,::1"'
SSH_DEADLINE = 3
USAGE = """Usage: linux-agent-profile.py setup <profile>
       linux-agent-profile.py own <profile>
       linux-agent-profile.py disown <profile>
       linux-agent-profile.py help

setup   Create or repair a profile account, caller workspace, and SSH access.
own     Register an existing regular local account without changing it.
disown  Remove the record without changing the account or its files.

Names must match [a-z][a-z0-9_-]{0,31}; root is not allowed.
setup, own, and disown require root. Help also accepts -h and --help.

setup requires ssh, ssh-keygen, and an SSH server already running on
127.0.0.1:22. The server must permit public-key authentication through
~/.ssh/authorized_keys. Its SSH and PAM account policies must permit the
password-locked profile account. setup does not repair the server or unlock
the password. A server banner does not prove that login will succeed.

Under sudo, SUDO_USER and SUDO_UID must identify the same account.
Otherwise setup uses the process user; direct root uses root. The account
database supplies the caller's home and primary group, not HOME or USER.
setup keeps caller account settings and groups unchanged. The caller and
profile must be different accounts. No sudo access is added to the profile.

The caller key is ~/.ssh/id_ed25519_linux_agent_profile, with a .pub file.
setup creates an Ed25519 key without a passphrase only if both files are
absent. It reuses a valid key and can restore a missing public file.
It rejects invalid, encrypted, mismatched, or public-only keys.
Access is limited to 127.0.0.1 and ::1; shell and forwarding remain available.
Conflicting authorization for the same key requires manual correction.
Host-key checks are unchanged. disown does not revoke SSH access.

Run sudo linux-agent-profile.py setup <profile>, then run the printed ssh
command as the caller, without sudo. setup does not test an SSH login.
"""


class ProfileError(Exception):
    pass


class UsageError(ProfileError):
    pass


class Identity:
    def __init__(self, entry, group):
        self.name = os.fsdecode(entry[0])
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
        names.extend(("id", "useradd", "usermod", "chage", "ssh", "ssh-keygen"))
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


def home_components(home):
    path = os.fsdecode(home)
    parts = path.split("/")
    if (
        not path.startswith("/")
        or len(parts) < 2
        or any(part in ("", ".", "..") for part in parts[1:])
    ):
        raise ProfileError("The account home must be a safe absolute directory path.")
    return parts[1:]


def load_caller():
    sudo = any(name.startswith("SUDO_") for name in os.environ)
    if sudo:
        name = os.environ.get("SUDO_USER", "")
        uid = os.fsencode(os.environ.get("SUDO_UID", ""))
        if not name or any(char in name for char in "\0:\r\n") or not valid_id(uid):
            raise ProfileError(
                "SUDO_USER and SUDO_UID must identify one caller account."
            )
        entries = system_entries("passwd", name)
    else:
        uid = str(os.getuid()).encode("ascii")
        entries = system_entries("passwd", uid)
        name = os.fsdecode(entries[0][0]) if len(entries) == 1 else ""
    if (
        len(entries) != 1
        or len(entries[0]) != 7
        or entries[0][0] != os.fsencode(name)
        or entries[0][2] != uid
        or not valid_id(entries[0][3])
        or system_entries("passwd", uid) != entries
        or system_entries("passwd", name) != entries
    ):
        raise ProfileError("The caller name and UID do not match one account entry.")
    matching = [
        entry
        for entry in system_entries("passwd")
        if entry[0] == entries[0][0]
        or (len(entry) >= 3 and same_id(entry[2], int(uid)))
    ]
    if matching != entries:
        raise ProfileError("The caller account identity is ambiguous.")
    matching = [
        entry
        for entry in local_entries("passwd")
        if entry[0] == entries[0][0]
        or (len(entry) >= 3 and same_id(entry[2], int(uid)))
    ]
    if matching != entries:
        raise ProfileError(
            "The caller must match one local /etc/passwd name and UID "
            "with the same system account settings."
        )
    home_components(entries[0][5])
    return Identity(entries[0], None)


def check_ssh_server():
    deadline = time.monotonic() + SSH_DEADLINE
    try:
        with socket.create_connection(("127.0.0.1", 22), timeout=SSH_DEADLINE) as peer:
            data = b""
            total = 0
            while total < 8192:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                peer.settimeout(remaining)
                part = peer.recv(min(512, 8192 - total))
                if not part:
                    break
                total += len(part)
                data += part
                while b"\n" in data:
                    line, data = data.split(b"\n", 1)
                    if line.startswith(b"SSH-"):
                        if len(line) <= 254 and re.fullmatch(
                            rb"SSH-(?:2\.0|1\.99)-[!-~]+(?: [ -~]*)?\r?", line
                        ):
                            return
                        raise ProfileError("Invalid SSH server banner on 127.0.0.1:22.")
    except OSError:
        pass
    raise ProfileError(
        "No SSH server banner on 127.0.0.1:22 within the short deadline. "
        "Start or correct the SSH server before setup."
    )


def write_all(fd, data):
    offset = 0
    while offset < len(data):
        count = os.write(fd, data[offset:])
        if count == 0:
            raise ProfileError("Cannot complete the file write.")
        offset += count


def system_error(error):
    path = f" ({error.filename!r})" if error.filename is not None else ""
    return f"System operation failed{path}: {error.strerror or 'I/O error'}."


def run_as(identity, operation, *arguments, directory_fds=()):
    for fd in directory_fds:
        metadata = os.fstat(fd)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != identity.uid
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        ):
            raise ProfileError(
                "The SSH worker requires a user-owned read-only directory."
            )
    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except BaseException:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:
        try:
            try:
                # Only checked read-only directories may cross the privilege boundary.
                for name in os.listdir("/proc/self/fd"):
                    fd = int(name)
                    if fd > 2 and fd != write_fd and fd not in directory_fds:
                        try:
                            os.close(fd)
                        except OSError as error:
                            if error.errno != errno.EBADF:
                                raise
                os.chdir("/")
                os.setgroups([])
                os.setresgid(identity.gid, identity.gid, identity.gid)
                os.setresuid(identity.uid, identity.uid, identity.uid)
                result = b"0" + operation(*arguments)
            except ProfileError as error:
                result = b"1" + str(error).encode("utf-8", "replace")
            except OSError as error:
                result = b"1" + system_error(error).encode("utf-8", "replace")
            write_all(write_fd, result[:8192])
            os._exit(0)
        finally:
            os._exit(1)
    os.close(write_fd)
    try:
        result = b""
        while len(result) <= 8192:
            part = os.read(read_fd, 8193 - len(result))
            if not part:
                break
            result += part
    finally:
        os.close(read_fd)
        _, status = os.waitpid(pid, 0)
    if status != 0 or not result or len(result) > 8192:
        raise ProfileError("The SSH file worker did not complete.")
    if result[:1] != b"0":
        raise ProfileError(result[1:].decode("utf-8", "replace"))
    return result[1:]


@contextmanager
def user_home(identity, home):
    with ExitStack() as stack:
        fd = stack.enter_context(opened_directory("/"))
        check_parent(fd, "/")
        bindings = []
        parts = home_components(home)
        for index, name in enumerate(parts):
            parent_fd = fd
            fd = stack.enter_context(opened_directory(name, parent_fd))
            metadata = os.fstat(fd)
            owners = (identity.uid,) if index == len(parts) - 1 else (0, identity.uid)
            if metadata.st_uid not in owners or stat.S_IMODE(metadata.st_mode) & 0o022:
                raise ProfileError(
                    "The account home and its parents must have safe owners "
                    "and must not be writable by group or others."
                )
            bindings.append((parent_fd, name, fd))
        yield fd
        for parent_fd, name, fd in bindings:
            check_same_file(fd, path_metadata(name, parent_fd), os.fsdecode(home))


def check_caller_home(identity):
    with user_home(identity, identity.home):
        return b""


def ensure_caller_workspace(identity):
    with user_home(identity, identity.home) as home_fd:
        metadata = path_metadata("workspace", home_fd)
        if metadata is None:
            try:
                os.mkdir("workspace", 0o700, dir_fd=home_fd)
            except FileExistsError:
                pass
            else:
                os.fsync(home_fd)
            metadata = path_metadata("workspace", home_fd)
        if metadata is None:
            raise ProfileError("The caller workspace disappeared.")
        with opened_directory("workspace", home_fd) as fd:
            check_same_file(fd, metadata, "workspace")
            if os.fstat(fd).st_uid != identity.uid:
                raise ProfileError(f"workspace must be owned by {identity.name}.")
    return b""


def check_user_file(metadata, name, identity):
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_uid != identity.uid
    ):
        raise ProfileError(
            f"{name} must be a regular, single-link file owned by {identity.name}; "
            "symlinks are not allowed."
        )


def file_version(metadata):
    if metadata is None:
        return None
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def check_user_binding(directory_fd, name, metadata):
    if file_version(path_metadata(name, directory_fd)) != file_version(metadata):
        raise ProfileError(f"SSH path changed during the operation: {name}")


def read_user_file(directory_fd, name, identity, limit=1048576):
    metadata = path_metadata(name, directory_fd)
    if metadata is None:
        return None, None
    check_user_file(metadata, name, identity)
    fd = os.open(name, os.O_RDONLY | FILE_FLAGS, dir_fd=directory_fd)
    try:
        check_same_file(fd, metadata, name)
        check_user_file(os.fstat(fd), name, identity)
        if metadata.st_size > limit:
            raise ProfileError(f"SSH file is too large: {name}")
        data = b""
        while len(data) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(data)))
            if not part:
                break
            data += part
        if len(data) > limit or file_version(os.fstat(fd)) != file_version(metadata):
            raise ProfileError(f"SSH file changed or is too large: {name}")
        check_user_binding(directory_fd, name, metadata)
        return data, metadata
    finally:
        os.close(fd)


def set_user_mode(fd, identity, mode):
    metadata = os.fstat(fd)
    if metadata.st_uid != identity.uid:
        raise ProfileError("SSH path ownership changed during the operation.")
    if metadata.st_gid != identity.gid:
        os.fchown(fd, -1, identity.gid)
    if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
        os.fchmod(fd, mode)


def fix_user_file(directory_fd, name, metadata, identity, mode):
    check_user_binding(directory_fd, name, metadata)
    fd = os.open(name, os.O_RDONLY | FILE_FLAGS, dir_fd=directory_fd)
    try:
        check_same_file(fd, metadata, name)
        check_user_file(os.fstat(fd), name, identity)
        set_user_mode(fd, identity, mode)
        os.fsync(fd)
        check_user_file(os.fstat(fd), name, identity)
        check_same_file(fd, path_metadata(name, directory_fd), name)
    finally:
        os.close(fd)


@contextmanager
def ssh_directory(home_fd, identity, create=False):
    metadata = path_metadata(".ssh", home_fd)
    if metadata is None:
        if not create:
            yield None
            return
        os.mkdir(".ssh", 0o700, dir_fd=home_fd)
        os.fsync(home_fd)
    with opened_directory(".ssh", home_fd) as fd:
        if metadata is not None:
            check_same_file(fd, metadata, ".ssh")
        if os.fstat(fd).st_uid != identity.uid:
            raise ProfileError(f".ssh must be owned by {identity.name}.")
        yield fd
        check_same_file(fd, path_metadata(".ssh", home_fd), ".ssh")


@contextmanager
def ssh_workspace(ssh_fd, identity):
    name = ".linux-agent-profile." + os.urandom(16).hex()
    os.mkdir(name, 0o700, dir_fd=ssh_fd)
    try:
        with opened_directory(name, ssh_fd) as fd:
            set_user_mode(fd, identity, 0o700)
            try:
                yield fd
            finally:
                for leaf in ("key", "key.pub", "authorized_keys"):
                    try:
                        os.unlink(leaf, dir_fd=fd)
                    except FileNotFoundError:
                        pass
    finally:
        os.rmdir(name, dir_fd=ssh_fd)


def write_user_file(directory_fd, name, data, identity, mode):
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE_FLAGS,
        mode,
        dir_fd=directory_fd,
    )
    try:
        set_user_mode(fd, identity, mode)
        write_all(fd, data)
        os.fsync(fd)
        check_user_file(os.fstat(fd), name, identity)
    finally:
        os.close(fd)


def run_keygen(directory_fd, arguments, pass_fds=()):
    try:
        # /proc pins cwd to the open directory even if its name is changed.
        result = subprocess.run(
            [TOOLS["ssh-keygen"], *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env={**ENVIRONMENT, "SSH_ASKPASS_REQUIRE": "never"},
            cwd=f"/proc/self/fd/{directory_fd}",
            pass_fds=(directory_fd, *pass_fds),
            start_new_session=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ProfileError(
            "ssh-keygen could not complete without user input."
        ) from None
    if result.returncode != 0:
        raise ProfileError(
            "ssh-keygen failed. The dedicated key must be valid and have no passphrase."
        )
    return result.stdout


def public_key(data):
    lines = data.splitlines()
    fields = lines[0].split(None, 2) if len(lines) == 1 and b"\0" not in data else []
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise ProfileError("The dedicated key must be a valid Ed25519 key.")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except (ValueError, binascii.Error):
        raise ProfileError(
            "The dedicated public key has invalid base64 data."
        ) from None
    if (
        len(blob) != 51
        or blob[:19] != b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
        or base64.b64encode(blob) != fields[1]
    ):
        raise ProfileError("The dedicated public key is not a valid Ed25519 key.")
    return b" ".join(fields[:2])


def derive_public_key(directory_fd, private):
    # Validate before mode repair, without temporary files in the caller's home.
    fd = os.memfd_create(
        "linux-agent-profile-key", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    )
    try:
        os.fchmod(fd, 0o600)
        write_all(fd, private)
        fcntl.fcntl(
            fd,
            fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_SEAL,
        )
        return public_key(
            run_keygen(
                directory_fd,
                ["-y", "-P", "", "-f", f"/proc/self/fd/{fd}"],
                pass_fds=(fd,),
            )
        )
    finally:
        os.close(fd)


def publish_file(source_fd, source, destination_fd, destination):
    # Hard-link publication can leave two links after an abrupt stop.
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise ProfileError(
            "Atomic no-replace publication requires renameat2."
        ) from None
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    if (
        renameat2(
            source_fd,
            os.fsencode(source),
            destination_fd,
            os.fsencode(destination),
            RENAME_NOREPLACE,
        )
        != 0
    ):
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), destination)
    try:
        os.fsync(destination_fd)
        os.fsync(source_fd)
    except OSError as error:
        raise ProfileError(
            f"{destination} was published; final file checks are incomplete. "
            f"{system_error(error)}"
        ) from None


def caller_key(identity, publish=False, expected=None):
    public_step_started = False
    try:
        with (
            user_home(identity, identity.home) as home_fd,
            ssh_directory(home_fd, identity, create=publish) as ssh_fd,
        ):
            if ssh_fd is None:
                return b""
            private, private_metadata = read_user_file(
                ssh_fd, KEY_NAME, identity, limit=65536
            )
            public, public_metadata = read_user_file(
                ssh_fd, KEY_NAME + ".pub", identity, limit=65536
            )
            if private is None and public is not None:
                raise ProfileError(
                    "The dedicated public key exists without its private key."
                )
            if private is None and not publish:
                return b""
            with ExitStack() as stack:
                if private is None:
                    if expected:
                        raise ProfileError(
                            "The caller private key disappeared after preflight."
                        )
                    set_user_mode(ssh_fd, identity, 0o700)
                    work_fd = stack.enter_context(ssh_workspace(ssh_fd, identity))
                    run_keygen(
                        work_fd,
                        [
                            "-q",
                            "-t",
                            "ed25519",
                            "-N",
                            "",
                            "-C",
                            KEY_COMMENT.decode(),
                            "-f",
                            "key",
                        ],
                    )
                    key = public_key(run_keygen(work_fd, ["-y", "-P", "", "-f", "key"]))
                else:
                    key = derive_public_key(ssh_fd, private)
                if public is not None and public_key(public) != key:
                    raise ProfileError(
                        "The dedicated public and private keys do not match."
                    )
                if publish and private is not None and expected != key:
                    raise ProfileError("The caller key changed after preflight.")
                check_user_binding(ssh_fd, KEY_NAME, private_metadata)
                check_user_binding(ssh_fd, KEY_NAME + ".pub", public_metadata)
                if not publish:
                    return key
                check_same_file(ssh_fd, path_metadata(".ssh", home_fd), ".ssh")
                set_user_mode(ssh_fd, identity, 0o700)
                if private is None:
                    generated, metadata = read_user_file(
                        work_fd, "key.pub", identity, 65536
                    )
                    if generated is None or public_key(generated) != key:
                        raise ProfileError("Generated SSH key verification failed.")
                    fix_user_file(work_fd, "key.pub", metadata, identity, 0o644)
                    _, metadata = read_user_file(work_fd, "key", identity, 65536)
                    fix_user_file(work_fd, "key", metadata, identity, 0o600)
                    publish_file(work_fd, "key", ssh_fd, KEY_NAME)
                else:
                    fix_user_file(ssh_fd, KEY_NAME, private_metadata, identity, 0o600)
                public_step_started = True
                if public is None:
                    if private is not None:
                        work_fd = stack.enter_context(ssh_workspace(ssh_fd, identity))
                        write_user_file(
                            work_fd,
                            "key.pub",
                            key + b" " + KEY_COMMENT + b"\n",
                            identity,
                            0o644,
                        )
                    publish_file(work_fd, "key.pub", ssh_fd, KEY_NAME + ".pub")
                else:
                    fix_user_file(
                        ssh_fd, KEY_NAME + ".pub", public_metadata, identity, 0o644
                    )
                return key
    except (OSError, ProfileError) as error:
        if not public_step_started:
            raise
        detail = system_error(error) if isinstance(error, OSError) else str(error)
        raise ProfileError(
            f"Caller private key is ready; public file step is incomplete. {detail}"
        ) from error


def authorized_key_fields(line):
    line = line.split(b"\0", 1)[0].lstrip(b" \t")
    if not line or line.startswith(b"#"):
        return None
    quoted = False
    index = 0
    while index < len(line) and (quoted or line[index] not in b" \t"):
        # OpenSSH escapes only a double quote, even after another backslash.
        if line[index : index + 2] == b'\\"':
            index += 2
            continue
        if line[index] == ord('"'):
            quoted = not quoted
        index += 1
    if quoted:
        return None
    first = line[:index]
    rest = re.split(rb"[ \t]+", line[index:].lstrip(b" \t"), maxsplit=2)
    if first == b"ssh-ed25519":
        options, key_type, blob = b"", first, rest[0]
    elif len(rest) >= 2 and rest[0] == b"ssh-ed25519":
        options, key_type, blob = first, rest[0], rest[1]
    else:
        return None
    return options, key_type, blob.translate(None, b"\r\n\v\f")


def authorized_data(data, key):
    if not key:
        return data
    wanted = key.split()
    entry = KEY_OPTIONS + b" " + key + b" " + KEY_COMMENT
    found = False
    for line in re.findall(rb"[^\n]*\n|[^\n]+$", data):
        fields = authorized_key_fields(line)
        if fields is None or list(fields[1:]) != wanted:
            continue
        if fields[0] != KEY_OPTIONS:
            raise ProfileError(
                "The same key has conflicting authorized_keys options. "
                "Correct that entry manually; setup will not remove restrictions."
            )
        found = True
    if not found:
        # Prepending keeps an existing last line without a newline byte unchanged.
        return entry + b"\n" + data
    return data


def check_authorization(identity, ssh_fd, key):
    data, _ = read_user_file(ssh_fd, "authorized_keys", identity)
    authorized_data(data or b"", key)
    return b""


def preflight_authorization(identity, profile, key):
    with opened_directory("/") as root_fd:
        check_parent(root_fd, "/")
        with opened_directory("home", root_fd) as home_fd:
            metadata = check_home_path(home_fd, profile)
            if metadata is None:
                return
            with opened_directory(profile, home_fd) as profile_fd:
                check_same_file(profile_fd, metadata, profile)
                with ssh_directory(profile_fd, identity) as ssh_fd:
                    if ssh_fd is not None:
                        authorization = path_metadata("authorized_keys", ssh_fd)
                        if authorization is not None:
                            check_user_file(authorization, "authorized_keys", identity)
                        # A home repair must not hide unsafe authorization from preflight.
                        run_as(
                            identity,
                            check_authorization,
                            identity,
                            ssh_fd,
                            key,
                            directory_fds=(ssh_fd,),
                        )
                        check_user_binding(ssh_fd, "authorized_keys", authorization)
                check_user_binding(home_fd, profile, metadata)
            check_same_file(home_fd, path_metadata("home", root_fd), "/home")


def authorize_key(identity, profile, key, publish=False):
    home = f"/home/{profile}"
    with (
        user_home(identity, home) as home_fd,
        ssh_directory(home_fd, identity, create=publish) as ssh_fd,
    ):
        if ssh_fd is None:
            return b""
        data, metadata = read_user_file(ssh_fd, "authorized_keys", identity)
        updated = authorized_data(data or b"", key)
        if not publish:
            return b""
        if not key:
            raise ProfileError("No caller public key is available for authorization.")
        set_user_mode(ssh_fd, identity, 0o700)
        if data == updated:
            fix_user_file(ssh_fd, "authorized_keys", metadata, identity, 0o600)
            return b""
        with ssh_workspace(ssh_fd, identity) as work_fd:
            write_user_file(work_fd, "authorized_keys", updated, identity, 0o600)
            check_user_binding(ssh_fd, "authorized_keys", metadata)
            check_same_file(ssh_fd, path_metadata(".ssh", home_fd), ".ssh")
            if metadata is None:
                publish_file(work_fd, "authorized_keys", ssh_fd, "authorized_keys")
            else:
                os.replace(
                    "authorized_keys",
                    "authorized_keys",
                    src_dir_fd=work_fd,
                    dst_dir_fd=ssh_fd,
                )
                try:
                    os.fsync(ssh_fd)
                except OSError as error:
                    raise ProfileError(
                        "authorized_keys was replaced; its disk sync is incomplete. "
                        f"{system_error(error)}"
                    ) from None
        return b""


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


def setup_account(profiles_fd, profile, uid_range):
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
        return identity


def preflight_profile(profiles_fd, profile, uid_range, caller):
    home = f"/home/{profile}".encode("ascii")
    if caller.home == home or caller.home.startswith(home + b"/"):
        raise ProfileError("The profile home must not contain the caller home.")
    with opened_directory("/") as root_fd:
        check_parent(root_fd, "/")
    with opened_directory("/home") as home_fd:
        check_home_path(home_fd, profile)
        record = read_record(profiles_fd, profile)
        if record is None:
            check_new_profile(profile, home_fd)
            return None
        identity = load_identity(profile, uid_range)
        match_record(record, identity, profile)
        if identity.uid == caller.uid:
            raise ProfileError("The caller and profile must be different accounts.")
        load_shadow_state(profile, identity)
        return identity


def setup_profile(profiles_fd, profile, uid_range, caller):
    completed = []
    step = "preflight"
    try:
        identity = preflight_profile(profiles_fd, profile, uid_range, caller)
        key = run_as(caller, caller_key, caller)
        if identity is not None:
            preflight_authorization(identity, profile, key)
        step = "profile account and home"
        identity = setup_account(profiles_fd, profile, uid_range)
        completed.append(step)
        step = "authorization preflight"
        run_as(identity, authorize_key, identity, profile, key)
        step = "caller key files"
        key = run_as(caller, caller_key, caller, True, key)
        completed.append(step)
        step = "profile SSH authorization"
        run_as(identity, authorize_key, identity, profile, key, True)
        completed.append(step)
        step = "caller workspace"
        run_as(caller, ensure_caller_workspace, caller)
        completed.append(step)
    except (ProfileError, OSError) as error:
        detail = system_error(error) if isinstance(error, OSError) else str(error)
        done = ", ".join(completed) or "none"
        raise ProfileError(
            f"{detail} Completed: {done}. Incomplete: {step}; later steps were not run. "
            "Successful changes were retained for a safe retry."
        ) from error


def show_setup(profile, caller):
    path = os.fsdecode(caller.home) + "/.ssh/" + KEY_NAME
    command = shlex.join(
        ["ssh", "-o", "IdentitiesOnly=yes", "-i", path, f"{profile}@localhost"]
    )
    print(
        f"Caller: {caller.name!r}\nKey: {path!r}\nProfile: {profile}\n"
        f"Run as the caller without sudo (login not tested):\n{command}",
        flush=True,
    )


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
    caller = None
    if command == "setup":
        caller = load_caller()
        run_as(caller, check_caller_home, caller)
        check_ssh_server()
    with prepared_state(command) as profiles_fd:
        if profiles_fd is None:
            return 0
        if command == "disown":
            disown_profile(profiles_fd, profile)
        else:
            uid_range = load_uid_range()
            if command == "setup":
                setup_profile(profiles_fd, profile, uid_range, caller)
            else:
                own_profile(profiles_fd, profile, uid_range)
    if command == "setup":
        show_setup(profile, caller)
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
        print(f"linux-agent-profile: {system_error(error)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("linux-agent-profile: Operation interrupted.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entrypoint())
