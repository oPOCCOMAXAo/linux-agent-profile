#!/usr/bin/python3 -ISB

import base64
import binascii
import ctypes
import datetime
import errno
import fcntl
import fnmatch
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
from xml.etree.ElementTree import TreeBuilder
from xml.parsers import expat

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
RENAME_EXCHANGE = 2
DOLPHIN_FILE_LIMIT = 1048576
DOLPHIN_RULES = "linux-agent-profile.conf"
DOLPHIN_PLACES = ".local/share/user-places.xbel"
KDE_OWNER = "http://www.kde.org"
PLACES_TAGS = {
    "xbel",
    "bookmark",
    "separator",
    "folder",
    "title",
    "info",
    "metadata",
    "kde_places_version",
    "ID",
    "OnlyInApp",
    "UDI",
    "tag",
}
KEY_NAME = "id_ed25519_linux_agent_profile"
KEY_COMMENT = b"linux-agent-profile"
KEY_OPTIONS = b'from="127.0.0.1,::1"'
SSH_DEADLINE = 3
USAGE = """Usage: linux-agent-profile.py setup <profile>
       linux-agent-profile.py setup --dolphin <profile>
       linux-agent-profile.py ssh remove <profile>
       linux-agent-profile.py dolphin remove <profile>
       linux-agent-profile.py own <profile>
       linux-agent-profile.py disown <profile>
       linux-agent-profile.py help

setup   Prepare the profile account, directories, SSH access, and SSH client files.
own     Register an existing regular local account without changing it.
disown  Remove the record without changing the account or its files.

Names must match [a-z][a-z0-9_-]{0,31}; root is not allowed.
setup, own, and disown require root. Help also accepts -h and --help.

Both setup modes prepare the profile account and home, then check SSH
authorization. They create /home/<profile>/workspace and
/home/<profile>/.config/opencode if missing, including the .config parent.
New directories have mode 0700. Next, setup prepares the caller's key files,
authorizes the key for the profile, and configures the caller's SSH client.

Close Dolphin before Places changes. Run setup --dolphin with sudo from a
non-root account to add a Places entry after account and SSH setup.
Run removal commands as the caller without sudo. dolphin remove removes
only the Places entry. ssh remove removes only managed SSH client settings.
Direct root can remove its own SSH settings. Neither command revokes access.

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
        return "help", None, False
    option = arguments[1] if len(arguments) > 1 else None
    dolphin = command == "setup" and option == "--dolphin"
    removal = command in ("ssh", "dolphin")
    if removal and option != "remove":
        raise UsageError(f"Use {command} remove <profile>.")
    if not removal and command not in ("setup", "own", "disown"):
        raise UsageError("Unknown command.")
    if len(arguments) != (3 if dolphin or removal else 2):
        raise UsageError(f"{command} requires exactly one profile name.")
    profile = arguments[-1]
    if profile == "root" or re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", profile) is None:
        raise UsageError("Invalid profile name.")
    return command, profile, dolphin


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
        if write_fd <= 2:
            original_fd = write_fd
            write_fd = fcntl.fcntl(original_fd, fcntl.F_DUPFD_CLOEXEC, 3)
            os.close(original_fd)
        pid = os.fork()
    except BaseException:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:
        try:
            try:
                # A closed standard stream can leave its number for a privileged file.
                null_fd = os.open(os.devnull, os.O_RDWR)
                for fd in range(3):
                    if fd != null_fd and fd not in directory_fds:
                        os.dup2(null_fd, fd, inheritable=False)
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


@contextmanager
def profile_directory(identity, parent_fd, parent, name):
    path = f"{parent}/{name}"
    try:
        metadata = path_metadata(name, parent_fd)
        created = metadata is None
        if created:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            metadata = path_metadata(name, parent_fd)
        if metadata is None or not stat.S_ISDIR(metadata.st_mode):
            raise ProfileError(f"Expected a directory, not a file or link: {path}")
        with opened_directory(name, parent_fd) as fd:
            check_same_file(fd, metadata, path)

            def checked_mode():
                check_same_file(fd, path_metadata(name, parent_fd), path)
                current = os.fstat(fd)
                if current.st_uid != identity.uid:
                    raise ProfileError(f"{path} must be owned by {identity.name}.")
                return stat.S_IMODE(current.st_mode)

            def check_directory():
                mode = checked_mode()
                if created and mode != 0o700:
                    raise ProfileError(f"New directory must have mode 0700: {path}")

            if created:
                if checked_mode() != 0o700:
                    os.fchmod(fd, 0o700)
                os.fsync(parent_fd)
            check_directory()
            yield fd
            check_directory()
    except OSError as error:
        raise ProfileError(f"{path}: {system_error(error)}") from error


def ensure_profile_directories(identity):
    home = os.fsdecode(identity.home)
    with (
        user_home(identity, home) as home_fd,
        profile_directory(identity, home_fd, home, "workspace"),
        profile_directory(identity, home_fd, home, ".config") as config_fd,
        profile_directory(identity, config_fd, f"{home}/.config", "opencode"),
    ):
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


def atomic_rename(source_fd, source, destination_fd, destination, flags):
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise ProfileError("Atomic file publication requires renameat2.") from None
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
            flags,
        )
        != 0
    ):
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), destination)


def publish_file(source_fd, source, destination_fd, destination):
    # Hard-link publication can leave two links after an abrupt stop.
    atomic_rename(source_fd, source, destination_fd, destination, RENAME_NOREPLACE)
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
        step = "profile directories"
        run_as(identity, ensure_profile_directories, identity)
        completed.append(step)
        step = "caller key files"
        key = run_as(caller, caller_key, caller, True, key)
        completed.append(step)
        step = "profile SSH authorization"
        run_as(identity, authorize_key, identity, profile, key, True)
        completed.append(step)
        return identity, key
    except (ProfileError, OSError) as error:
        detail = system_error(error) if isinstance(error, OSError) else str(error)
        done = ", ".join(completed) or "none"
        raise ProfileError(
            f"{detail} Completed: {done}. Incomplete: {step}; later steps were not run. "
            "Successful changes were retained for a safe retry."
        ) from error


def exchange_file(source_fd, source, destination_fd, destination):
    atomic_rename(source_fd, source, destination_fd, destination, RENAME_EXCHANGE)
    os.fsync(destination_fd)
    os.fsync(source_fd)


def dolphin_attributes(fd):
    try:
        return {name: os.getxattr(fd, name) for name in os.listxattr(fd)}
    except OSError:
        raise ProfileError("Cannot read the file attributes safely.") from None


def check_places_group(caller):
    error = "Cannot verify a private primary group for Dolphin Places."
    name = os.fsencode(caller.name)
    gid = str(caller.gid).encode("ascii")
    groups = system_entries("group", gid)
    if (
        not caller.gid
        or len(groups) != 1
        or len(groups[0]) != 4
        or not groups[0][0]
        or groups[0][2] != gid
        or groups[0][3] not in (b"", name)
        or system_entries("group", groups[0][0]) != groups
    ):
        raise ProfileError(error)
    for entries in (local_entries, system_entries):
        accounts = entries("passwd")
        if any(
            len(row) != 7 or not row[0] or not valid_id(row[2]) or not valid_id(row[3])
            for row in accounts
        ):
            raise ProfileError(error)
        matches = [
            (row[0], int(row[2]), row[3])
            for row in accounts
            if row[0] == name or int(row[2]) == caller.uid or row[3] == gid
        ]
        if matches != [(name, caller.uid, gid)]:
            raise ProfileError(error)
        visible = entries("group")
        if any(len(row) != 4 or not row[0] or not valid_id(row[2]) for row in visible):
            raise ProfileError(error)
        matches = [row for row in visible if row[0] == groups[0][0] or row[2] == gid]
        if matches != groups:
            raise ProfileError(error)


def check_places_acl(fd, attribute):
    try:
        os.getxattr(fd, attribute)
    except OSError as error:
        if error.errno == errno.ENODATA:
            return
        raise ProfileError("Cannot verify the Places ACL.") from None
    raise ProfileError("Unsafe ACL for Dolphin Places.")


def places_group_write(caller):
    verified = False

    def allowed(fd, metadata):
        nonlocal verified
        if metadata.st_gid != caller.gid:
            return False
        # Group bits can mask named grants. New files can inherit default ACLs.
        check_places_acl(fd, "system.posix_acl_access")
        if stat.S_ISDIR(metadata.st_mode):
            check_places_acl(fd, "system.posix_acl_default")
        if not verified:
            check_places_group(caller)
            verified = True
        return file_version(os.fstat(fd)) == file_version(metadata)

    return allowed


class DolphinSnapshot:
    def __init__(self, fd, caller, name, limit=DOLPHIN_FILE_LIMIT, *, group_write=None):
        self.fd = fd
        self.metadata = os.fstat(fd)
        check_user_file(self.metadata, name, caller)
        mode = stat.S_IMODE(self.metadata.st_mode)
        if (
            mode & 0o7113
            or not mode & 0o400
            or (mode & 0o020 and not (group_write and group_write(fd, self.metadata)))
        ):
            raise ProfileError(f"Unsafe file mode: {name}")
        if group_write and not mode & 0o020:
            check_places_acl(fd, "system.posix_acl_access")
        if self.metadata.st_size > limit:
            raise ProfileError(f"File is too large: {name}")
        self.attributes = dolphin_attributes(fd)
        self.data = self.read()

    def read(self):
        size = self.metadata.st_size
        data = bytearray()
        while len(data) <= size:
            part = os.pread(self.fd, min(65536, size + 1 - len(data)), len(data))
            if not part:
                break
            data.extend(part)
        if len(data) != size:
            raise ProfileError("File size changed during the operation.")
        return bytes(data)

    def check(self, parent, name, moved=False):
        current = os.fstat(self.fd)
        before = file_version(self.metadata)
        after = file_version(current)
        # A rename can change ctime. Use the new ctime for all later checks.
        if (
            (before[:-1] != after[:-1] if moved else before != after)
            or current.st_nlink != 1
            or current.st_uid != self.metadata.st_uid
            or current.st_gid != self.metadata.st_gid
            or current.st_mode != self.metadata.st_mode
            or self.attributes != dolphin_attributes(self.fd)
            or self.data != self.read()
            or file_version(os.fstat(self.fd)) != after
        ):
            raise ProfileError(f"File changed during the operation: {name}")
        check_user_binding(parent, name, current)
        self.metadata = current


def dolphin_snapshot(
    stack, caller, parent, name, limit=DOLPHIN_FILE_LIMIT, *, group_write=None
):
    metadata = path_metadata(name, parent)
    if metadata is None:
        return None
    check_user_file(metadata, name, caller)
    fd = os.open(name, os.O_RDONLY | os.O_NOATIME | FILE_FLAGS, dir_fd=parent)
    stack.callback(os.close, fd)
    check_same_file(fd, metadata, name)
    snapshot = DolphinSnapshot(fd, caller, name, limit, group_write=group_write)
    check_user_binding(parent, name, metadata)
    snapshot.check(parent, name)
    return snapshot


def check_dolphin_directory(
    parent, name, fd, caller, private=False, *, group_write=None
):
    check_same_file(fd, path_metadata(name, parent), name)
    metadata = os.fstat(fd)
    mode = stat.S_IMODE(metadata.st_mode)
    if (
        metadata.st_uid != caller.uid
        or mode & 0o002
        or (private and mode != 0o700)
        or (mode & 0o020 and not (group_write and group_write(fd, metadata)))
    ):
        raise ProfileError(f"Unsafe directory: {name}")
    if group_write and not mode & 0o020:
        check_places_acl(fd, "system.posix_acl_access")
        check_places_acl(fd, "system.posix_acl_default")


class DolphinFile:
    def __init__(self, stack, caller, home_fd, relative, remove):
        self.stack = stack
        self.caller = caller
        self.home_fd = home_fd
        self.path = os.fsdecode(caller.home) + "/" + relative
        self.remove = remove
        self.group_write = (
            places_group_write(caller) if relative == DOLPHIN_PLACES else None
        )
        *components, self.name = relative.split("/")
        self.directories = []
        self.parent = home_fd
        self.snapshot = None
        self.keys = {}
        self.peers = ()
        for name in components:
            metadata = path_metadata(name, self.parent)
            if metadata is None:
                if not remove:
                    raise ProfileError(f"Missing parent directory for {self.path!r}.")
                self.directories.append((self.parent, name, None))
                self.parent = None
                return
            fd = stack.enter_context(opened_directory(name, self.parent))
            check_same_file(fd, metadata, name)
            check_dolphin_directory(
                self.parent, name, fd, caller, group_write=self.group_write
            )
            self.directories.append((self.parent, name, fd))
            self.parent = fd
        self.snapshot = dolphin_snapshot(
            stack, caller, self.parent, self.name, group_write=self.group_write
        )
        if not remove and self.name == "config":
            for name in (KEY_NAME, KEY_NAME + ".pub"):
                key = dolphin_snapshot(stack, caller, self.parent, name, 65536)
                if key is None or (name == KEY_NAME and key.metadata.st_mode & 0o077):
                    raise ProfileError("Complete caller key setup first.")
                self.keys[name] = key
            if derive_public_key(self.parent, self.keys[KEY_NAME].data) != public_key(
                self.keys[KEY_NAME + ".pub"].data
            ):
                raise ProfileError("The dedicated caller keys do not match.")
        elif self.name == DOLPHIN_RULES:
            if self.snapshot and self.snapshot.metadata.st_mode & 0o077:
                raise ProfileError(f"Unsafe file mode: {self.name}")
        elif not remove and self.snapshot is None:
            raise ProfileError(f"Initialize Dolphin Places first: {self.path!r}")

    @property
    def data(self):
        return self.snapshot.data if self.snapshot is not None else None

    def check(self):
        with user_home(self.caller, self.caller.home) as current:
            check_same_file(self.home_fd, os.fstat(current), "caller home")
        for parent, name, fd in self.directories:
            if fd is None:
                check_user_binding(parent, name, None)
                return
            check_dolphin_directory(
                parent, name, fd, self.caller, group_write=self.group_write
            )
        for name, key in self.keys.items():
            key.check(self.parent, name)
        if self.snapshot is None:
            check_user_binding(self.parent, self.name, None)
        else:
            self.snapshot.check(self.parent, self.name)

    def stage(self, fd, data):
        write_all(fd, data)
        old = self.snapshot
        gid = old.metadata.st_gid if old else self.caller.gid
        mode = stat.S_IMODE(old.metadata.st_mode) if old else 0o600
        if os.fstat(fd).st_gid != gid:
            os.fchown(fd, -1, gid)
        os.fchmod(fd, mode)
        if old:
            inherited = dolphin_attributes(fd)
            for name, value in old.attributes.items():
                if inherited.get(name) != value:
                    try:
                        os.setxattr(fd, name, value)
                    except OSError:
                        raise ProfileError("Cannot preserve file attributes.") from None
        os.fsync(fd)
        new = DolphinSnapshot(fd, self.caller, self.name, group_write=self.group_write)
        if (
            new.data != data
            or new.metadata.st_gid != gid
            or stat.S_IMODE(new.metadata.st_mode) != mode
            or (old and new.attributes != old.attributes)
        ):
            raise ProfileError(f"Cannot verify staged file for {self.path!r}.")
        return new

    def check_files(self):
        for peer in self.peers:
            peer.check()
        self.check()

    def validate_update(self, data):
        if data == self.data:
            return
        ssh_file = self.name in ("config", DOLPHIN_RULES)
        if (data is None and (not self.remove or not ssh_file)) or (
            self.snapshot is None and (self.remove or not ssh_file)
        ):
            raise ProfileError(f"Invalid file operation: {self.path!r}")
        if data is not None and len(data) > DOLPHIN_FILE_LIMIT:
            raise ProfileError(f"File is too large: {self.path!r}")

    def publish(self, data):
        self.check()
        self.validate_update(data)
        if data == self.data:
            return
        directory = ".linux-agent-profile." + os.urandom(16).hex()
        recovery = os.path.join(os.path.dirname(self.path), directory, self.name)
        os.mkdir(directory, 0o700, dir_fd=self.parent)
        with opened_directory(directory, self.parent) as work:
            new = None
            fd = None
            old = self.snapshot
            displaced = False
            try:
                check_dolphin_directory(self.parent, directory, work, self.caller, True)
                if data is not None:
                    fd = os.open(
                        self.name,
                        os.O_RDWR | os.O_CREAT | os.O_EXCL | FILE_FLAGS,
                        0o600,
                        dir_fd=work,
                    )
                    self.stack.callback(os.close, fd)
                    new = self.stage(fd, data)
                os.fsync(work)
                os.fsync(self.parent)
                if self.name == "user-places.xbel":
                    check_dolphin_closed(self.caller.uid)
                check_dolphin_directory(self.parent, directory, work, self.caller, True)
                if new:
                    new.check(work, self.name)
                self.check_files()
                if old is None:
                    publish_file(work, self.name, self.parent, self.name)
                elif new is None:
                    publish_file(self.parent, self.name, work, self.name)
                else:
                    exchange_file(work, self.name, self.parent, self.name)
                displaced = old is not None
                fd = None
                if old:
                    old.check(work, self.name, moved=True)
                if new:
                    new.check(self.parent, self.name, moved=True)
                self.snapshot = new
                self.check()
                check_dolphin_directory(self.parent, directory, work, self.caller, True)
                if old:
                    old.check(work, self.name)
                    os.unlink(self.name, dir_fd=work)
                    displaced = False
                    os.fsync(work)
            finally:
                failure = sys.exception()
                try:
                    if displaced:
                        raise ProfileError("Cannot verify the displaced file.")
                    check_dolphin_directory(
                        self.parent, directory, work, self.caller, True
                    )
                    remaining = path_metadata(self.name, work)
                    if remaining is not None:
                        if fd is None:
                            raise ProfileError("Unexpected recovery file.")
                        check_same_file(fd, remaining, self.name)
                        check_user_file(remaining, self.name, self.caller)
                        if new:
                            new.check(work, self.name)
                        else:
                            partial = DolphinSnapshot(
                                fd, self.caller, self.name, group_write=self.group_write
                            )
                            if not data.startswith(partial.data):
                                raise ProfileError("Unexpected staging data.")
                            partial.check(work, self.name)
                        os.unlink(self.name, dir_fd=work)
                        os.fsync(work)
                    check_dolphin_directory(
                        self.parent, directory, work, self.caller, True
                    )
                    os.rmdir(directory, dir_fd=self.parent)
                    os.fsync(self.parent)
                except (ProfileError, OSError) as error:
                    cause = (
                        failure
                        if isinstance(failure, (ProfileError, OSError))
                        else error
                    )
                    detail = (
                        system_error(cause)
                        if isinstance(cause, OSError)
                        else str(cause)
                    )
                    raise ProfileError(
                        f"{detail} Stop. Check {self.path!r} and recovery path {recovery!r}."
                    ) from None
        self.check_files()


@contextmanager
def dolphin_files(caller, remove, *, ssh=True, places=True):
    if (
        (places and not caller.uid)
        or os.getresuid() != (caller.uid,) * 3
        or os.getresgid() != (caller.gid,) * 3
    ):
        raise ProfileError("File access requires the caller account.")
    with user_home(caller, caller.home) as home_fd, ExitStack() as stack:
        deadline = time.monotonic() + 3
        while True:
            try:
                fcntl.flock(home_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ProfileError(
                        "Another operation holds the caller home lock."
                    ) from None
                time.sleep(0.05)
        paths = [".ssh/config", ".ssh/" + DOLPHIN_RULES] if ssh else []
        if places:
            paths.append(DOLPHIN_PLACES)
        files = tuple(
            DolphinFile(stack, caller, home_fd, path, remove) for path in paths
        )
        for target in files:
            target.peers = tuple(peer for peer in files if peer is not target)
        try:
            files[0].check_files()
            yield files
            files[0].check_files()
        finally:
            for target in files:
                target.peers = ()


DOLPHIN_BEGIN = b"# BEGIN linux-agent-profile"
DOLPHIN_END = b"# END linux-agent-profile\n"
DOLPHIN_FILE_COMMENT = (
    b"# This file was generated by the linux-agent-profile command.\n"
)
DOLPHIN_SECTION_COMMENT = (
    b"# This section was generated by the linux-agent-profile command.\n"
)
DOLPHIN_CONFIG_ERROR = (
    "The managed SSH configuration is not valid. "
    "Check for old, damaged, or duplicate sections."
)
DOLPHIN_POLICY_ERROR = "The SSH client policy is unsafe or unsupported."
DOLPHIN_CALLER = "Caller SSH config (~/.ssh/config)"
DOLPHIN_GENERATED = "Generated SSH rules (~/.ssh/linux-agent-profile.conf)"
DOLPHIN_MAIN = "System SSH config (/etc/ssh/ssh_config)"
DOLPHIN_DIRECTORY = "System SSH drop-in directory (/etc/ssh/ssh_config.d)"
DOLPHIN_KEYWORDS = {
    word.lower().encode("ascii"): word
    for word in (
        "Host",
        "Match",
        "Include",
        "HostName",
        "Port",
        "User",
        "ProxyCommand",
        "ProxyJump",
        "ProxyUseFdpass",
        "IdentityFile",
        "IdentityAgent",
        "CertificateFile",
        "IdentitiesOnly",
        "HostKeyAlias",
        "StrictHostKeyChecking",
        "UserKnownHostsFile",
        "GlobalKnownHostsFile",
        "KnownHostsCommand",
        "HashKnownHosts",
        "GSSAPIAuthentication",
        "Compression",
        "TCPKeepAlive",
        "CheckHostIP",
        "BatchMode",
        "PasswordAuthentication",
        "KbdInteractiveAuthentication",
        "VisualHostKey",
        "AddressFamily",
        "PubkeyAuthentication",
        "ForwardAgent",
        "ForwardX11",
        "CanonicalizeHostname",
        "PermitLocalCommand",
        "ControlMaster",
        "ControlPersist",
        "ControlPath",
        "LogLevel",
        "SendEnv",
        "ServerAliveInterval",
        "ServerAliveCountMax",
        "ConnectTimeout",
        "LocalCommand",
        "RemoteCommand",
        "LocalForward",
        "RemoteForward",
        "DynamicForward",
        "SetEnv",
        "AddKeysToAgent",
        "UseKeychain",
        "IgnoreUnknown",
        "PreferredAuthentications",
        "RequestTTY",
        "UpdateHostKeys",
        "VerifyHostKeyDNS",
        "HostKeyAlgorithms",
        "PubkeyAcceptedAlgorithms",
        "Ciphers",
        "MACs",
        "KexAlgorithms",
    )
}


class DolphinSSHError(ProfileError):
    def __init__(self, message, source, reason, number=None, line=b""):
        # Keep the validator message stable. Add the location at the operation boundary.
        super().__init__(message)
        if number is not None:
            source += f", line {number}"
            token = re.match(rb"[ \t]*([A-Za-z][A-Za-z0-9]*)(?=[ \t=\r\n]|$)", line)
            keyword = token and DOLPHIN_KEYWORDS.get(token[1].lower())
            if keyword:
                source += f" ({keyword})"
        self.detail = f"{source}: {reason}."


def dolphin_config_error(source, data, offset, reason):
    number = data.count(b"\n", 0, offset) + 1
    start = data.rfind(b"\n", 0, offset) + 1
    message = DOLPHIN_CONFIG_ERROR
    if source == DOLPHIN_GENERATED:
        message = f"{DOLPHIN_RULES}: {message}"
    return DolphinSSHError(message, source, reason, number, data[start : start + 1023])


def dolphin_difference(source, data, expected):
    offset = next(
        (i for i, (a, b) in enumerate(zip(data, expected)) if a != b),
        min(len(data), len(expected)),
    )
    return dolphin_config_error(source, data, offset, "managed content differs")


def dolphin_prefix(created):
    return (
        DOLPHIN_BEGIN
        + (b"\n# created=1\n" if created else b"\n# created=0\n")
        + (DOLPHIN_FILE_COMMENT if created else DOLPHIN_SECTION_COMMENT)
        + f"Include {DOLPHIN_RULES}\nHost *\n".encode("ascii")
        + DOLPHIN_END
    )


def dolphin_rules(entries):
    lines = [DOLPHIN_FILE_COMMENT, DOLPHIN_BEGIN + b"\n"]
    for name, (uid, gid) in sorted(entries.items()):
        lines.append(
            (
                f"# profile {name} {uid} {gid}\n"
                f"Match host 127.0.0.1 user {name}\n"
                "    HostName 127.0.0.1\n"
                "    Port 22\n"
                "    ProxyCommand none\n"
                f"    IdentityFile ~/.ssh/{KEY_NAME}\n"
                "    IdentitiesOnly yes\n"
                "    IdentityAgent /dev/null\n"
            ).encode("ascii")
        )
    return b"".join(lines) + DOLPHIN_END


def unrelated_dolphin_include(arguments):
    # Do not expand tokens or read personal includes during offline removal.
    arguments = arguments.removesuffix(b"\r")
    match = re.fullmatch(rb"(?:[ \t]*=[ \t]*|[ \t]+)(.*)", arguments)
    if not match or len(arguments) > 1022:
        return False
    rules = DOLPHIN_RULES.encode("ascii")
    found = False
    for path in match[1].split():
        if path.startswith(b"#"):
            break
        if len(path) >= 2 and path[:1] in (b'"', b"'") and path[:1] == path[-1:]:
            path = path[1:-1]
        if not re.fullmatch(rb"(?:~/)?[a-zA-Z0-9_./*?+-]+", path):
            return False
        parts = [part for part in path.split(b"/") if part not in (b"", b".")]
        if not parts or b".." in parts:
            return False
        if fnmatch.fnmatchcase(rules, parts[-1]) and (
            len(parts) == 1
            or parts[-1] == rules
            or fnmatch.fnmatchcase(b".ssh", parts[-2])
        ):
            return False
        found = True
    return found


def dolphin_config_parts(config_data, rules_data, name, *, remove=False):
    entries = {}
    created = config_data is None
    suffix = config_data or b""
    included = suffix.startswith(DOLPHIN_BEGIN + b"\n")
    if included:
        created = suffix.startswith(DOLPHIN_BEGIN + b"\n# created=1\n")
        prefix = dolphin_prefix(created)
        if not suffix.startswith(prefix):
            raise dolphin_difference(DOLPHIN_CALLER, suffix, prefix)
        suffix = suffix[len(prefix) :]

    def caller_error(match, reason):
        data = config_data or b""
        offset = len(data) - len(suffix) + match.start()
        return dolphin_config_error(DOLPHIN_CALLER, data, offset, reason)

    if rules_data is not None:
        uids = set()
        for match in re.finditer(
            rb"(?m)^# profile ([a-z][a-z0-9_-]{0,31}) ([0-9]+) ([0-9]+)$", rules_data
        ):
            profile, uid, gid = match.groups()
            if (
                profile == b"root"
                or not valid_id(uid)
                or uid == b"0"
                or not valid_id(gid)
            ):
                raise dolphin_config_error(
                    DOLPHIN_GENERATED,
                    rules_data,
                    match.start(),
                    "invalid profile identity",
                )
            if int(uid) in uids:
                raise dolphin_config_error(
                    DOLPHIN_GENERATED,
                    rules_data,
                    match.start(),
                    "duplicate profile UID",
                )
            uids.add(int(uid))
            entries[profile.decode("ascii")] = int(uid), int(gid)
        # Only a byte-for-byte reproduction proves which bytes we can remove.
        expected = dolphin_rules(entries)
        if rules_data != expected:
            raise dolphin_difference(DOLPHIN_GENERATED, rules_data, expected)
        if not entries:
            raise dolphin_config_error(
                DOLPHIN_GENERATED,
                rules_data,
                len(expected) - len(DOLPHIN_END),
                "no profile rules",
            )
    conflict = re.search(
        rb"(?im)^[ \t]*#[ \t]*(?:"
        rb"(?:begin|end)[ \t]*linux[-_ ]agent[-_ ]profile"
        rb"|this (?:file|section) was generated by the linux-agent-profile "
        rb"command\.[ \t]*\r?$"
        rb")"
        rb"|^[ \t]*match[ \t=]+host[ \t]+127\.0\.0\.1[ \t]+user\b",
        suffix,
    )
    if conflict:
        raise caller_error(conflict, "conflicting managed marker or Match rule")
    for directive in re.finditer(rb"(?im)^[ \t\r]*include\b(.*)$", suffix):
        if not remove or not unrelated_dolphin_include(directive[1]):
            reason = (
                "Include can select the managed rules"
                if remove
                else "personal Include is unsupported"
            )
            raise caller_error(directive, reason)
    for marker in re.finditer(
        rb"(?im)^[ \t]*#[ \t]*profile[ \t]+(\S+)[ \t]+[0-9]+[ \t]+[0-9]+", suffix
    ):
        profile = os.fsdecode(marker[1])
        if profile == name or profile in entries:
            raise caller_error(marker, "conflicting profile marker")
    return entries, included, created, suffix


def plan_config(
    config_data: bytes | None,
    rules_data: bytes | None,
    name: str,
    binding: tuple[int, int] | None,
    remove: bool,
) -> tuple[bytes | None, bytes | None, tuple[int, int] | None]:
    if name == "root" or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name):
        raise ProfileError("Invalid profile name.")
    entries, included, created, suffix = dolphin_config_parts(
        config_data, rules_data, name, remove=remove
    )
    old = entries.get(name)
    if old is not None and binding is not None and old != binding:
        raise ProfileError("The SSH profile UID or GID has changed.")
    if remove:
        if old is None and entries:
            return config_data, rules_data, None
        entries.pop(name, None)
        if included and not entries:
            config_data = None if created and not suffix else suffix
        return config_data, dolphin_rules(entries) if entries else None, old
    if binding is None or not (
        0 < binding[0] < 4294967295 and 0 <= binding[1] < 4294967295
    ):
        raise ProfileError(DOLPHIN_CONFIG_ERROR)
    if not included and entries and entries != {name: binding}:
        raise ProfileError(
            "The SSH rules have no managed Include. Remove stale profiles first."
        )
    if old is None and any(uid == binding[0] for uid, _ in entries.values()):
        raise ProfileError("Another SSH profile has this UID.")
    entries[name] = binding
    if not included:
        config_data = dolphin_prefix(created) + suffix
    return config_data, dolphin_rules(entries), binding


def dolphin_host_matches(patterns, reject):
    for token in patterns:
        if (
            not re.fullmatch(rb"[a-zA-Z0-9_./:%*?-]{1,255}", token)
            or b"**" in token
            or b"*?" in token
            or token.count(b"*") > 4
        ):
            raise reject("unsupported host pattern")
    return any(fnmatch.fnmatchcase(b"127.0.0.1", token) for token in patterns)


DOLPHIN_SWITCHES = {
    b"hashknownhosts",
    b"gssapiauthentication",
    b"compression",
    b"tcpkeepalive",
    b"checkhostip",
    b"batchmode",
    b"passwordauthentication",
    b"kbdinteractiveauthentication",
    b"visualhostkey",
}
DOLPHIN_VALUES = {
    b"stricthostkeychecking": (b"yes", b"ask"),
    b"addressfamily": (b"any", b"inet"),
    b"pubkeyauthentication": (b"yes",),
    b"identitiesonly": (b"yes",),
    b"forwardagent": (b"no",),
    b"forwardx11": (b"no",),
    b"canonicalizehostname": (b"no",),
    b"permitlocalcommand": (b"no",),
    b"controlmaster": (b"no",),
    b"controlpersist": (b"no",),
    b"controlpath": (b"none",),
    b"identityagent": (b"/dev/null",),
    b"proxyjump": (b"none",),
    b"proxycommand": (b"none",),
    b"hostname": (b"127.0.0.1",),
    b"port": (b"22",),
    b"loglevel": (
        b"QUIET",
        b"FATAL",
        b"ERROR",
        b"INFO",
        b"VERBOSE",
        b"DEBUG",
        b"DEBUG1",
        b"DEBUG2",
        b"DEBUG3",
    ),
}


DOLPHIN_SYSTEMD = "20-systemd-ssh-proxy.conf"
DOLPHIN_PROXY_TARGETS = {
    (b".host", b"machine/.host"): b"unix/run/ssh-unix-local/socket",
    (
        b"unix/*",
        b"unix%*",
        b"vsock/*",
        b"vsock%*",
        b"vsock-mux/*",
        b"vsock-mux%*",
        b"machine/*",
        b"machine%*",
    ): b"%h",
}


def dolphin_option(key, args, active, proxy_target=None):
    if key == b"sendenv":
        return all(
            arg in (b"LANG", b"LC_*", b"TERM", b"COLORTERM", b"NO_COLOR")
            for arg in args
        )
    if not active and proxy_target and key == b"proxycommand":
        return args == [b"/usr/lib/systemd/systemd-ssh-proxy", proxy_target, b"%p"]
    if len(args) != 1:
        return False
    value = args[0]
    if key == b"loglevel":
        return value.upper() in DOLPHIN_VALUES[key]
    if key in DOLPHIN_SWITCHES:
        return value in (b"yes", b"no")
    if key in (b"serveraliveinterval", b"serveralivecountmax", b"connecttimeout"):
        return re.fullmatch(rb"(0|[1-9][0-9]{0,7})", value) is not None
    if not active and key in (
        b"user",
        b"hostname",
        b"proxyjump",
        b"identityfile",
        b"identityagent",
        b"controlpath",
        b"userknownhostsfile",
        b"globalknownhostsfile",
        b"hostkeyalias",
        b"certificatefile",
    ):
        return True
    if not active and key == b"port":
        return bool(re.fullmatch(rb"[1-9][0-9]{0,4}", value)) and int(value) <= 65535
    if not active and key in (
        b"proxyusefdpass",
        b"forwardagent",
        b"forwardx11",
        b"identitiesonly",
    ):
        return value in (b"yes", b"no")
    if not active and key == b"stricthostkeychecking":
        return value in (b"yes", b"no", b"ask", b"accept-new", b"off")
    return value in DOLPHIN_VALUES.get(key, ())


def dolphin_option_reason(key, args, active):
    if key not in DOLPHIN_KEYWORDS:
        return "unsupported keyword"
    if key == b"proxycommand":
        return "proxy command conflicts with routing policy"
    if key == b"sendenv":
        return "unsupported environment variable list"
    if len(args) != 1:
        return "unsupported argument count"
    if key == b"port" and not dolphin_option(key, args, False):
        return "invalid or unsupported port number"
    if active:
        if key in (
            b"hostname",
            b"port",
            b"user",
            b"proxyjump",
            b"proxyusefdpass",
            b"addressfamily",
            b"canonicalizehostname",
            b"controlpath",
            b"controlmaster",
            b"controlpersist",
        ):
            return "setting conflicts with loopback routing policy"
        if key in (
            b"stricthostkeychecking",
            b"userknownhostsfile",
            b"globalknownhostsfile",
            b"hostkeyalias",
            b"knownhostscommand",
            b"verifyhostkeydns",
        ):
            return "setting conflicts with host key trust policy"
        if key in (
            b"identityfile",
            b"identityagent",
            b"certificatefile",
            b"identitiesonly",
            b"pubkeyauthentication",
        ):
            return "setting conflicts with authentication policy"
    if (
        key in DOLPHIN_SWITCHES
        or key in DOLPHIN_VALUES
        or key
        in (
            b"serveraliveinterval",
            b"serveralivecountmax",
            b"connecttimeout",
            b"proxyusefdpass",
        )
    ):
        return "invalid or unsupported value"
    return "unsupported keyword"


def dolphin_policy(data, system_main=False, *, systemd=False, source=None, offset=0):
    if source is None:
        source = DOLPHIN_MAIN if system_main else DOLPHIN_CALLER

    def reject(reason):
        return DolphinSSHError(DOLPHIN_POLICY_ERROR, source, reason, number, raw)

    active = True
    include = False
    scoped = False
    proxy_target = None
    for number, raw in enumerate(data.split(b"\n"), offset + 1):
        if len(raw) > 1022:
            raise reject("line exceeds 1022 bytes")
        if re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw):
            raise reject("invalid control character")
        line = raw.removesuffix(b"\r").strip(b" \t")
        if b"\r" in line:
            raise reject("invalid carriage return")
        if not line or line.startswith(b"#"):
            continue
        # Shell quoting does not model ssh_config.
        line, marker, _ = line.partition(b"#")
        if marker and not line.endswith((b" ", b"\t")):
            raise reject("missing space before comment")
        fields = re.split(rb"[ \t]*=[ \t]*|[ \t]+", line, maxsplit=1)
        if len(fields) != 2 or not re.fullmatch(rb"[A-Za-z][A-Za-z0-9]*", fields[0]):
            raise reject("invalid directive syntax")
        key = fields[0].lower()
        if key == b"match":
            raise reject("Match is unsupported outside generated rules")
        if key in (b"host", b"include", b"proxycommand") and (marker or b"=" in line):
            raise reject("inline comments and equals signs are unsupported here")
        args = fields[1].split()
        if not args:
            raise reject("missing argument")
        if (
            key == b"loglevel"
            and len(args) == 1
            and re.fullmatch(rb'"[a-zA-Z0-9]+"', args[0])
        ):
            args[0] = args[0][1:-1]
        if any(not re.fullmatch(rb"[a-zA-Z0-9_./:%*?!@~,+-]+", arg) for arg in args):
            raise reject("unsupported argument syntax; use plain unquoted tokens")
        if key == b"host":
            scoped = True
            active = dolphin_host_matches(args, reject)
            if systemd:
                proxy_target = DOLPHIN_PROXY_TARGETS.get(tuple(args))
        elif key == b"include":
            if (
                not system_main
                or include
                or scoped
                or args != [b"/etc/ssh/ssh_config.d/*.conf"]
            ):
                raise reject(
                    "only one standard system Include before Host is supported"
                )
            include = True
        elif not dolphin_option(key, args, active, proxy_target):
            raise reject(dolphin_option_reason(key, args, active))
    return include


@contextmanager
def dolphin_system_check(source):
    try:
        yield
    except DolphinSSHError:
        raise
    except OSError:
        raise DolphinSSHError(
            "Cannot read the system SSH client policy safely.",
            source,
            "check that the path exists and the caller can read it without following links",
        ) from None
    except ProfileError:
        raise DolphinSSHError(
            DOLPHIN_POLICY_ERROR, source, "path changed during validation; retry"
        ) from None


def dolphin_system_binding(source, parent, name, metadata):
    with dolphin_system_check(source):
        check_user_binding(parent, name, metadata)


def dolphin_check_parent(directory, source):
    try:
        check_parent(directory, source)
    except ProfileError:
        raise DolphinSSHError(
            DOLPHIN_POLICY_ERROR,
            source,
            "directory must belong to root and deny write access to group and others",
        ) from None


def dolphin_system_directory(stack, *parts):
    parent = None
    source = (
        "System SSH config directory (/etc/ssh) or its parent"
        if parts[-1] == "ssh"
        else "Systemd SSH drop-in directory (/usr/lib/systemd/ssh_config.d) or its parent"
    )
    with dolphin_system_check(source):
        for part in ("/", *parts):
            directory = stack.enter_context(opened_directory(part, parent))
            dolphin_check_parent(directory, source)
            stack.callback(
                dolphin_system_binding, source, parent, part, os.fstat(directory)
            )
            parent = directory
    return parent


def dolphin_system_file(stack, parent, name, source):
    before = path_metadata(name, parent)
    if before is None or not stat.S_ISREG(before.st_mode):
        raise DolphinSSHError(DOLPHIN_POLICY_ERROR, source, "expected a regular file")
    if before.st_uid != 0 or before.st_mode & 0o022:
        raise DolphinSSHError(
            DOLPHIN_POLICY_ERROR,
            source,
            "file must belong to root and deny write access to group and others",
        )
    if before.st_nlink != 1:
        raise DolphinSSHError(DOLPHIN_POLICY_ERROR, source, "file must have one link")
    if before.st_size > 65536:
        raise DolphinSSHError(DOLPHIN_POLICY_ERROR, source, "file exceeds 64 KiB")
    fd = os.open(name, os.O_RDONLY | FILE_FLAGS, dir_fd=parent)
    try:
        check_same_file(fd, before, "system SSH configuration")
        with open(fd, "rb", closefd=False) as file:
            data = file.read(65537)
        if len(data) != before.st_size or file_version(os.fstat(fd)) != file_version(
            before
        ):
            raise DolphinSSHError(DOLPHIN_POLICY_ERROR, source, "file changed; retry")
        stack.callback(dolphin_system_binding, source, parent, name, before)
        return data
    finally:
        os.close(fd)


def dolphin_system_dropin(stack, directory, name, source):
    systemd = name == DOLPHIN_SYSTEMD
    link = path_metadata(name, directory)
    # Ubuntu links this drop-in to a packaged file. Open its fixed path separately.
    if systemd and link is not None and stat.S_ISLNK(link.st_mode):
        parts = ("usr", "lib", "systemd", "ssh_config.d")
        if (
            link.st_uid != 0
            or link.st_nlink != 1
            or os.readlink(name, dir_fd=directory) != "/" + "/".join((*parts, name))
        ):
            raise DolphinSSHError(
                DOLPHIN_POLICY_ERROR, source, "check the root-owned packaged symlink"
            )
        stack.callback(dolphin_system_binding, source, directory, name, link)
        directory = dolphin_system_directory(stack, *parts)
        source += " (packaged target)"
    with dolphin_system_check(source):
        data = dolphin_system_file(stack, directory, name, source)
        dolphin_policy(data, systemd=systemd, source=source)


def validate_dolphin_policy(
    config_data: bytes, rules_data: bytes, name: str, *, new_prefix=False
) -> None:
    entries, included, _, suffix = dolphin_config_parts(config_data, rules_data, name)
    if not included or name not in entries:
        raise ProfileError(DOLPHIN_CONFIG_ERROR)
    dolphin_policy(suffix, offset=0 if new_prefix else 6)
    with dolphin_system_check(DOLPHIN_MAIN), ExitStack() as stack:
        parent = dolphin_system_directory(stack, "etc", "ssh")
        main = dolphin_system_file(stack, parent, "ssh_config", DOLPHIN_MAIN)
        if not dolphin_policy(main, system_main=True):
            return
        with dolphin_system_check(DOLPHIN_DIRECTORY):
            metadata = path_metadata("ssh_config.d", parent)
            stack.callback(
                dolphin_system_binding,
                DOLPHIN_DIRECTORY,
                parent,
                "ssh_config.d",
                metadata,
            )
            if metadata is None:
                return
            directory = stack.enter_context(opened_directory("ssh_config.d", parent))
            dolphin_check_parent(directory, DOLPHIN_DIRECTORY)
            check_same_file(directory, metadata, "system SSH configuration")
            names = []
            with os.scandir(directory) as files:
                for index, item in enumerate(files):
                    if index >= 128:
                        raise DolphinSSHError(
                            DOLPHIN_POLICY_ERROR,
                            DOLPHIN_DIRECTORY,
                            "more than 128 entries",
                        )
                    if not item.name.startswith(".") and item.name.endswith(".conf"):
                        names.append(item.name)
        for index, filename in enumerate(sorted(names, key=os.fsencode), 1):
            source = f"System SSH drop-in #{index} (*.conf in byte order)"
            if filename == DOLPHIN_SYSTEMD:
                source = f"System SSH drop-in ({DOLPHIN_SYSTEMD})"
            with dolphin_system_check(source):
                dolphin_system_dropin(stack, directory, filename, source)


def kde_metadata(element):
    return element.findall(f"info/metadata[@owner='{KDE_OWNER}']")


def single_value(metadata, key, value):
    nodes = metadata.findall(key)
    return len(nodes) == 1 and not len(nodes[0]) and nodes[0].text == value


def parse_places(data):
    if not data:
        raise ProfileError("Open Dolphin to initialize KDE Places first.")
    if len(data) > DOLPHIN_FILE_LIMIT:
        raise ProfileError("Reduce the KDE Places file size to 1 MiB or less.")
    if b"\0" in data:
        raise ProfileError("Save KDE Places as UTF-8 XML.")

    parser = expat.ParserCreate("UTF-8", "\x1f")
    parser.namespace_prefixes = True
    tree = TreeBuilder()
    depth = 0
    starts = {}
    ends = {}

    def declaration(version, encoding, standalone):
        if version != "1.0" or (encoding or "UTF-8").upper() != "UTF-8":
            raise ProfileError("Save KDE Places as UTF-8 XML 1.0.")

    def doctype(tag, system, public, subset):
        if tag != "xbel" or system is not None or public is not None or subset:
            raise ProfileError("Use only a plain xbel document type in KDE Places.")

    def namespace(prefix, uri):
        if uri and len(uri) > 1024:
            raise ProfileError("Shorten the namespace URI in KDE Places.")

    def start(tag, attributes):
        nonlocal depth
        depth += 1
        if depth > 64:
            raise ProfileError("Reduce the XML nesting in KDE Places.")
        # Expat adds a third field only for names with an explicit prefix.
        fields = tag.split("\x1f")
        if len(fields) == 2 and fields[1] in PLACES_TAGS:
            raise ProfileError("Remove ambiguous default namespaces in KDE Places.")
        element = tree.start(tag, attributes)
        if depth == 2 and tag == "bookmark":
            starts[element] = parser.CurrentByteIndex

    def end(tag):
        nonlocal depth
        element = tree.end(tag)
        if depth == 1 or element in starts:
            ends[element] = parser.CurrentByteIndex
        depth -= 1

    parser.XmlDeclHandler = declaration
    parser.StartDoctypeDeclHandler = doctype
    parser.StartNamespaceDeclHandler = namespace
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = tree.data
    try:
        data.decode("utf-8")
        parser.Parse(data, True)
    except (UnicodeError, expat.ExpatError):
        raise ProfileError("Repair the UTF-8 XML in KDE Places.") from None
    root = tree.close()
    owners = kde_metadata(root)
    if (
        root.tag != "xbel"
        or root.get("version", "1.0") != "1.0"
        or (root.text or "").strip()
        or any((child.tail or "").strip() for child in root)
        or len(root.findall("info")) != 1
        or len(owners) != 1
        or not single_value(owners[0], "kde_places_version", "4")
    ):
        raise ProfileError("Open Dolphin to initialize a valid KDE Places file.")
    return root, starts, ends


def valid_place_name(name):
    return name != "root" and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) is not None


def place_identity(marker):
    fields = marker.split(":")
    if (
        len(fields) != 5
        or fields[:2] != ["linux-agent-profile", "v1"]
        or not valid_place_name(fields[2])
        or not valid_id(fields[3].encode())
        or fields[3] == "0"
        or not valid_id(fields[4].encode())
    ):
        raise ProfileError("Correct the managed profile ID in KDE Places.")
    return fields[2], (int(fields[3]), int(fields[4]))


def place_target(bookmark, name):
    def unreserved(match):
        char = chr(int(match[1], 16))
        if char.isascii() and (char.isalnum() or char in "-._~"):
            return char
        return match[0]

    url = bookmark.get("href", "")
    if url[:7].lower() != "sftp://":
        return False
    return (
        re.fullmatch(
            rf"{name}@127\.0\.0\.1(?::0*22)?/home/{name}/?",
            re.sub(r"%([0-9a-fA-F]{2})", unreserved, url[7:]),
        )
        is not None
    )


def find_place(root, name, binding):
    def reserved_id(element):
        fields = element.tag.split("\x1f")
        local = fields[1] if len(fields) > 1 else fields[0]
        if local.lower() != "id":
            return False
        marker = "".join(element.itertext()).strip().lower()
        return marker.startswith("linux-agent-profile:")

    markers = {element for element in root.iter() if reserved_id(element)}
    profiles = set()
    match = None
    for bookmark in root.findall("bookmark"):
        owners = kde_metadata(bookmark)
        ids = [node for owner in owners for node in owner.findall("ID")]
        if not markers.intersection(ids):
            continue
        if (
            len(owners) != 1
            or len(ids) != 1
            or len(ids[0])
            or len(bookmark.findall("info")) != 1
            or not single_value(owners[0], "OnlyInApp", "dolphin")
            or owners[0].find("tag") is not None
            or owners[0].find("UDI") is not None
            or bookmark.find(".//bookmark") is not None
        ):
            raise ProfileError("Correct ambiguous managed bookmark data in KDE Places.")
        markers.remove(ids[0])
        profile, recorded = place_identity(ids[0].text or "")
        if profile in profiles:
            raise ProfileError("Remove duplicate managed profile IDs from KDE Places.")
        profiles.add(profile)
        if not place_target(bookmark, profile):
            raise ProfileError("Restore the managed bookmark URL in KDE Places.")
        if profile == name:
            if binding is not None and recorded != binding:
                raise ProfileError("Check the profile UID and GID in KDE Places.")
            match = bookmark, recorded
        elif binding is not None and recorded[0] == binding[0]:
            raise ProfileError("Another profile in KDE Places has this UID.")
    if markers:
        raise ProfileError("Correct misplaced managed profile IDs in KDE Places.")
    for entry in root.iter():
        if match and entry is match[0]:
            continue
        if entry.tag == "bookmark" and place_target(entry, name):
            raise ProfileError("Resolve the conflicting SFTP bookmark in KDE Places.")
        if entry.tag in ("bookmark", "folder", "separator") and any(
            "".join(title.itertext()).strip() == f"Profile: {name}"
            for title in entry.findall("title")
        ):
            raise ProfileError("Rename the conflicting profile label in KDE Places.")
    return match


def plan_places(
    data: bytes, name: str, binding: tuple[int, int] | None, remove: bool
) -> tuple[bytes, tuple[int, int] | None]:
    if not valid_place_name(name):
        raise ProfileError("Invalid profile name.")
    if not remove and binding is None:
        raise ProfileError("Supply the profile UID and GID for KDE Places.")
    root, starts, ends = parse_places(data)
    match = find_place(root, name, binding)
    if match:
        bookmark, binding = match
        if not remove:
            return data, binding
        # A managed bookmark has children, so Expat points at its closing tag.
        stop = data.index(b">", ends[bookmark]) + 1
        updated = data[: starts[bookmark]] + data[stop:]
    elif remove:
        return data, None
    else:
        uid, gid = binding
        marker = f"linux-agent-profile:v1:{name}:{uid}:{gid}"
        place_identity(marker)
        entry = (
            f'<bookmark href="sftp://{name}@127.0.0.1/home/{name}/">'
            f"<title>Profile: {name}</title>"
            f'<info><metadata owner="{KDE_OWNER}">'
            f"<ID>{marker}</ID><OnlyInApp>dolphin</OnlyInApp>"
            "</metadata></info></bookmark>"
        ).encode("ascii")
        offset = ends[root]
        updated = data[:offset] + entry + data[offset:]
    result, _, _ = parse_places(updated)
    verified = find_place(result, name, binding)
    if bool(verified) == remove:
        raise ProfileError("Cannot verify the managed bookmark. Check KDE Places.")
    return updated, binding


def check_dolphin_software():
    require_executable("/usr/bin/dolphin")
    for directory in (
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib",
        "/usr/lib64",
    ):
        path = directory + "/qt6/plugins/kf6/kio/sftp.so"
        metadata = path_metadata(path)
        if (
            metadata is not None
            and stat.S_ISREG(metadata.st_mode)
            and metadata.st_size
            and os.access(path, os.R_OK)
        ):
            return
    raise ProfileError("The KF6 SFTP worker is not available. Check KIO Extras.")


def check_dolphin_closed(uid):
    uncertain = "Cannot check if Dolphin is running. Defer the Places change."
    deadline = time.monotonic() + 3
    own_pid = str(os.getpid())
    seen_self = False
    try:
        with os.scandir("/proc") as entries:
            for index, entry in enumerate(entries):
                if index >= 65536 or time.monotonic() >= deadline:
                    raise ProfileError(uncertain)
                if not entry.name.isdecimal():
                    continue
                try:
                    with open(entry.path + "/status", "rb") as source:
                        status = source.read(4096)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                name = re.match(rb"Name:\t([^\n]+)\n", status)
                ids = re.search(rb"\nUid:\t([0-9]+)\t([0-9]+)\t", status)
                if not name or not ids:
                    raise ProfileError(uncertain)
                if uid in (int(ids[1]), int(ids[2])):
                    if name[1] == b"dolphin":
                        raise ProfileError(
                            "Dolphin is running. Close Dolphin and retry."
                        )
                    if entry.name == own_pid:
                        seen_self = True
    except OSError:
        raise ProfileError(uncertain) from None
    if not seen_self:
        raise ProfileError(uncertain)


def ssh_updates(config, rules, name, binding, remove, expected_key):
    if remove != (binding is None) or (remove and expected_key is not None):
        raise ProfileError("Invalid SSH profile identity.")
    if (
        expected_key is not None
        and public_key(config.keys[KEY_NAME + ".pub"].data) != expected_key
    ):
        raise ProfileError("The caller key changed after profile authorization.")
    new_config, new_rules, recorded = plan_config(
        config.data, rules.data, name, binding, remove
    )
    config.validate_update(new_config)
    rules.validate_update(new_rules)
    if remove:
        if recorded is None and new_rules != rules.data:
            raise ProfileError("Cannot remove an unverified SSH rule.")
    else:
        if new_config is None or new_rules is None or recorded != binding:
            raise ProfileError("The SSH config profile identity does not match.")
        validate_dolphin_policy(
            new_config, new_rules, name, new_prefix=new_config != config.data
        )
    updates = [("SSH rules", rules, new_rules), ("SSH config", config, new_config)]
    if remove:
        updates.reverse()
    return updates


def file_failure(error, step, completed):
    detail = system_error(error) if isinstance(error, OSError) else str(error)
    if isinstance(error, DolphinSSHError):
        detail += " " + error.detail
    done = ", ".join(completed) or "none"
    return ProfileError(f"Completed: {done}. Incomplete: {step}. {detail}")


def update_ssh(caller, name, binding, remove, expected_key=None):
    step = "SSH paths"
    completed = []
    try:
        expansions = (b"%", b"*", b"?", b"[", b"]", b"\\", b"${")
        if not remove and any(token in caller.home for token in expansions):
            raise ProfileError(
                "The caller home must not contain SSH Include expansion characters."
            )
        step = "SSH file checks"
        with dolphin_files(caller, remove, places=False) as (config, rules):
            step = "SSH config validation"
            updates = ssh_updates(config, rules, name, binding, remove, expected_key)
            for step, target, data in updates:
                target.check_files()
                if data != target.data:
                    target.publish(data)
                completed.append(step)
            step = "SSH final file checks"
        return b""
    except (OSError, ProfileError) as error:
        raise file_failure(error, step, completed) from error


def update_dolphin(caller, name, binding, remove, expected_key=None):
    step = "Dolphin paths"
    completed = []
    try:
        if not caller.uid:
            raise ProfileError("setup --dolphin requires a non-root desktop caller.")
        if remove != (binding is None) or (remove and expected_key is not None):
            raise ProfileError("Invalid Dolphin profile identity.")
        default = os.fsdecode(caller.home) + "/.local/share"
        data_home = os.environ.get("XDG_DATA_HOME")
        if data_home and data_home.rstrip("/") != default:
            raise ProfileError("A nondefault XDG_DATA_HOME is not supported.")
        if not remove:
            step = "Dolphin and KF6 SFTP worker"
            check_dolphin_software()
        step = "Dolphin file checks"
        with dolphin_files(caller, remove, ssh=not remove) as files:
            *ssh, places = files
            if not remove:
                step = "SSH config revalidation"
                updates = ssh_updates(*ssh, name, binding, False, expected_key)
                if any(data != target.data for _, target, data in updates):
                    raise ProfileError("SSH client settings changed. Repeat setup.")
            step = "Places validation"
            if places.data is None:
                if not remove:
                    raise ProfileError(
                        "Open Dolphin once to create Places, then close it."
                    )
                new_places = None
            else:
                new_places, places_binding = plan_places(
                    places.data, name, binding, remove
                )
                if new_places is None:
                    raise ProfileError("Cannot delete the Places file.")
                places.validate_update(new_places)
                if remove and places_binding is None and new_places != places.data:
                    raise ProfileError("Cannot remove an unverified Places entry.")
                if not remove and places_binding != binding:
                    raise ProfileError("The Places and SSH config identities differ.")
            if new_places != places.data:
                step = "Places process check"
                check_dolphin_closed(caller.uid)
            step = "Places"
            places.check_files()
            if new_places != places.data:
                places.publish(new_places)
            completed.append(step)
            step = "Dolphin final file checks"
        return b""
    except (OSError, ProfileError) as error:
        raise file_failure(error, step, completed) from error


def configure_ssh(caller, profile, binding=None, expected_key=None):
    remove = binding is None
    try:
        if remove:
            update_ssh(caller, profile, None, True)
        else:
            run_as(caller, update_ssh, caller, profile, binding, False, expected_key)
    except (ProfileError, OSError) as error:
        detail = system_error(error) if isinstance(error, OSError) else str(error)
        action = "SSH removal" if remove else "Account setup complete. SSH setup"
        command = "ssh remove" if remove else "setup"
        raise ProfileError(
            f"{action} incomplete. {detail} Review retained changes. "
            f"Retry {command} {profile}."
        ) from error
    if remove:
        print("SSH client settings removed or absent.", flush=True)


def configure_dolphin(caller, profile, binding=None, expected_key=None):
    remove = binding is None
    path = os.fsdecode(caller.home) + "/" + DOLPHIN_PLACES
    print(f"Places: {path!r}", flush=True)
    try:
        if remove:
            update_dolphin(caller, profile, None, True)
        else:
            run_as(
                caller, update_dolphin, caller, profile, binding, False, expected_key
            )
    except (ProfileError, OSError) as error:
        detail = system_error(error) if isinstance(error, OSError) else str(error)
        action = (
            "Dolphin removal"
            if remove
            else "Account setup complete. SSH setup complete. Dolphin setup"
        )
        command = "dolphin remove" if remove else "setup --dolphin"
        raise ProfileError(
            f"{action} incomplete. {detail} Review retained changes. "
            f"Close Dolphin and retry {command} {profile}."
        ) from error
    result = "entry removed or absent" if remove else "configured, SFTP not tested"
    print(f"Dolphin Places: {result}. Reopen Dolphin.", flush=True)


def removal_caller(command):
    uid = os.getuid()
    if (
        os.getresuid() != (uid,) * 3
        or os.getresgid() != (os.getgid(),) * 3
        or any(name.startswith("SUDO_") for name in os.environ)
    ):
        raise ProfileError(f"Run {command} remove as the caller without sudo.")
    if command == "dolphin" and uid == 0:
        raise ProfileError("Run dolphin remove as a non-root caller without sudo.")
    caller = load_caller()
    if (caller.uid, caller.gid) != (uid, os.getgid()):
        raise ProfileError("The caller IDs do not match the account database.")
    return caller


def show_setup(profile, caller):
    path = os.fsdecode(caller.home) + "/.ssh/" + KEY_NAME
    command = shlex.join(
        ["ssh", "-o", "IdentitiesOnly=yes", "-i", path, f"{profile}@localhost"]
    )
    print(
        "Account setup complete. SSH setup complete.\n"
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
    command, profile, dolphin = parse_arguments(arguments)
    if command == "help":
        print(USAGE, end="", flush=True)
        return 0
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, interrupted)
    if command in ("ssh", "dolphin"):
        configure = configure_ssh if command == "ssh" else configure_dolphin
        configure(removal_caller(command), profile)
        return 0
    if os.geteuid() != 0:
        raise ProfileError(f"{command} requires effective UID 0.")
    require_tools(command)
    caller = None
    if command == "setup":
        caller = load_caller()
        if dolphin and not caller.uid:
            raise ProfileError("setup --dolphin requires a non-root desktop caller.")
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
                identity, key = setup_profile(profiles_fd, profile, uid_range, caller)
                binding = identity.uid, identity.gid
                configure_ssh(caller, profile, binding, key)
                show_setup(profile, caller)
                if dolphin:
                    configure_dolphin(caller, profile, binding, key)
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
        print(f"linux-agent-profile: {system_error(error)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("linux-agent-profile: Operation interrupted.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entrypoint())
