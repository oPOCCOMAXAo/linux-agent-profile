#!/usr/bin/python3
import errno
import hashlib
import io
import os
import pwd
import runpy
import signal
import stat
import subprocess
import sys
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

SCRATCH = Path("/run/linux-agent-profile-tests")
STATE = Path("/var/lib/linux-agent-profile")
GUEST = Path("/opt/linux-agent-profile")
KEY_NAME = "id_ed25519_linux_agent_profile"
CALLER = "lap_caller"
SOURCE = None
SCOPE = None


def guest_guard(source):
    token = os.environ.get("LAP_TEST_TOKEN")
    if (
        os.geteuid() != 0
        or not Path("/.dockerenv").is_file()
        or Path("/var/run/docker.sock").exists()
        or not token
        or not (SCRATCH / "guest-token").is_file()
        or (SCRATCH / "guest-token").read_text().strip() != token
        or Path(source).resolve() != GUEST / "scripts/linux-agent-profile.py"
    ):
        sys.exit("FAIL: The disposable guest guard is absent.")
    release = dict(
        line.split("=", 1)
        for line in Path("/etc/os-release").read_text().splitlines()
        if "=" in line
    )
    if (
        release.get("ID", "").strip('"') != "ubuntu"
        or release.get("VERSION_ID", "").strip('"') != "26.04"
        or {path.name for path in Path("/sys/class/net").iterdir()} != {"lo"}
    ):
        sys.exit("FAIL: An isolated Ubuntu 26.04 guest is required.")
    for path in (
        "/home",
        "/root",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/var/lib",
        "/run",
    ):
        result = subprocess.run(
            ["/usr/bin/findmnt", "-n", "-o", "TARGET", "-T", path],
            capture_output=True,
            check=True,
        )
        if result.stdout.strip() != b"/":
            sys.exit("FAIL: A guest account path has an external mount.")
    for directory in (GUEST / "scripts", GUEST / "tests"):
        result = subprocess.run(
            ["/usr/bin/findmnt", "-n", "-o", "TARGET,VFS-OPTIONS", "-T", directory],
            capture_output=True,
            check=True,
        )
        fields = result.stdout.decode().split()
        if len(fields) != 2 or fields[0] != str(directory):
            sys.exit("FAIL: A guest source mount is absent.")
        if "ro" not in fields[1].split(","):
            sys.exit("FAIL: A guest source mount is writable.")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(*extra):
    result = {}

    def visit(path):
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            result[str(path)] = None
            return
        attributes = (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_uid,
            metadata.st_gid,
            metadata.st_nlink,
        )
        # Lock access is allowed; all other change times must stay fixed.
        if path != STATE / "lock":
            attributes += (
                metadata.st_size,
                metadata.st_mtime_ns,
                metadata.st_ctime_ns,
            )
        if stat.S_ISREG(metadata.st_mode):
            attributes += (digest(path),)
        elif stat.S_ISLNK(metadata.st_mode):
            attributes += (os.readlink(path),)
        result[str(path)] = attributes
        if stat.S_ISDIR(metadata.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)

    for path in (
        Path("/etc/passwd"),
        Path("/etc/shadow"),
        Path("/etc/group"),
        Path("/etc/gshadow"),
        Path("/home"),
        Path("/root"),
        STATE,
        *extra,
    ):
        visit(path)
    return result


def file_stamp(path, *, renamed=False):
    metadata = path.stat()
    attributes = (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        metadata.st_gid,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        digest(path),
    )
    # The replacement fixture renames the original file, which can change ctime.
    return attributes if renamed else (*attributes, metadata.st_ctime_ns)


def resolved(path, directory_fd=None):
    path = Path(os.fsdecode(path))
    if not path.is_absolute() and directory_fd is not None:
        path = Path(os.readlink(f"/proc/self/fd/{directory_fd}")) / path
    return path.absolute()


def caller_environment(name):
    return {
        **os.environ,
        "SUDO_USER": name,
        "SUDO_UID": str(pwd.getpwnam(name).pw_uid),
    }


class GuestCase(unittest.TestCase):
    def command(self, *arguments, environment=None):
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=environment,
            timeout=20,
            check=False,
        )
        self.assertNotIn(b"PRIVATE KEY-----", result.stdout + result.stderr)
        return result

    def program(self, profile, caller=CALLER, command="setup"):
        return self.command(
            "/usr/bin/python3",
            "-I",
            "-B",
            str(SOURCE),
            command,
            profile,
            environment=caller_environment(caller),
        )

    def invoke(self, profile, caller=CALLER):
        with (
            patch.dict(os.environ, caller_environment(caller), clear=True),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            try:
                status = SCOPE["main"](["setup", profile])
            except (SCOPE["ProfileError"], OSError):
                return False
        return status == 0

    def unchanged(self, before, *extra):
        after = snapshot(*extra)
        changed = sorted(
            name
            for name in before.keys() | after.keys()
            if before.get(name) != after.get(name)
        )
        self.assertFalse(changed, f"Rejected setup changed these paths: {changed}")

    def unchanged_outside(self, before, selected, *extra):
        after = snapshot(*extra)
        changed = sorted(
            name
            for name in before.keys() | after.keys()
            if not any(Path(name).is_relative_to(path) for path in selected)
            and before.get(name) != after.get(name)
        )
        self.assertFalse(changed, f"Setup changed paths outside its homes: {changed}")

    def rejected(self, profile, caller=CALLER, extra=(), conflict=False):
        before = snapshot(*extra)
        result = self.program(profile, caller)
        self.unchanged(before, *extra)
        self.assertNotEqual(result.returncode, 0, "Unsafe setup succeeded.")
        self.assertTrue(result.stderr, "Unsafe setup did not report an error.")
        if conflict:
            self.assertIn(b"conflict", result.stderr.lower())

    def new_caller(self, name):
        result = self.command("/usr/sbin/useradd", "-m", "-U", "-s", "/bin/bash", name)
        self.assertEqual(result.returncode, 0, "Cannot create the guest caller.")
        return Path("/home") / name

    def new_profile(self, name, caller=CALLER):
        self.assertEqual(
            self.program(name, caller).returncode, 0, "Cannot create the guest profile."
        )
        return Path("/home") / name

    def key_pair(self, name):
        private = Path(pwd.getpwnam(name).pw_dir) / ".ssh" / KEY_NAME
        result = self.command(
            "/usr/sbin/runuser",
            "-u",
            name,
            "--",
            "/usr/bin/ssh-keygen",
            "-y",
            "-P",
            "",
            "-f",
            str(private),
        )
        self.assertEqual(result.returncode, 0, "The private key is not valid.")
        public = private.with_suffix(".pub")
        self.assertEqual(
            result.stdout.split()[:2],
            public.read_bytes().split()[:2],
            "The recovered key pair does not match.",
        )
        owner = pwd.getpwnam(name)
        for path, mode in ((private, 0o600), (public, 0o644)):
            metadata = path.lstat()
            self.assertTrue(stat.S_ISREG(metadata.st_mode))
            self.assertEqual(
                (
                    metadata.st_uid,
                    metadata.st_gid,
                    stat.S_IMODE(metadata.st_mode),
                    metadata.st_nlink,
                ),
                (owner.pw_uid, owner.pw_gid, mode, 1),
            )

    def worker_credentials(self, name):
        account = pwd.getpwnam(name)
        if (
            account.pw_uid == 0
            or os.getresuid() != (account.pw_uid,) * 3
            or os.getresgid() != (account.pw_gid,) * 3
            or os.getgroups()
        ):
            raise SCOPE["ProfileError"]("The Python worker retained root credentials.")


class CallerIdentity(GuestCase):
    def test_matching_local_caller_reaches_state_boundary(self):
        self.assertFalse(
            STATE.exists(), "Run the identity phase before state creation."
        )
        reached_state = []

        def forbidden_state(command):
            reached_state.append(command)
            raise SCOPE["ProfileError"]("The test stopped state initialization.")

        before = snapshot()
        with patch.dict(SCOPE, prepared_state=forbidden_state):
            self.assertFalse(self.invoke("lap_sr_valid_caller"))
        self.unchanged(before)
        self.assertEqual(reached_state, ["setup"])

    def test_local_caller_required_before_state(self):
        self.assertFalse(
            STATE.exists(), "Run the identity phase before state creation."
        )
        original = SCOPE["read_local_file"]
        system_entries = SCOPE["system_entries"]
        passwd = original("passwd")
        name = CALLER.encode()
        account = next(
            line.split(b":")
            for line in passwd.splitlines()
            if line.startswith(name + b":")
        )
        visible = system_entries("passwd")
        reached_state = []

        def consistent_nss(database, key=None):
            if database == "passwd":
                if key is None:
                    return visible
                if os.fsencode(key) in (account[0], account[2]):
                    return [account]
            return system_entries(database, key)

        def forbidden_state(command):
            reached_state.append(command)
            raise SCOPE["ProfileError"]("The test stopped state initialization.")

        def replaced(field, value):
            replacement = list(account)
            replacement[field] = value
            return replacement

        cases = [
            ("consistent NSS-only caller", []),
            ("local name differs", [replaced(0, b"lap_sr_other_name")]),
            ("local UID differs", [replaced(2, b"49081")]),
            ("local GID differs", [replaced(3, b"49082")]),
            ("local home differs", [replaced(5, b"/home/lap_sr_other_home")]),
            ("local shell differs", [replaced(6, b"/bin/dash")]),
            ("duplicate local entry", [account, account]),
            ("duplicate name with another UID", [account, replaced(2, b"49081")]),
            (
                "duplicate UID with another name",
                [account, replaced(0, b"lap_sr_uid_alias")],
            ),
            (
                "duplicate padded UID",
                [
                    account,
                    [
                        b"lap_sr_padded_uid",
                        account[1],
                        b"00" + account[2],
                        *account[3:],
                    ],
                ],
            ),
        ]
        without_caller = [
            line for line in passwd.splitlines() if not line.startswith(name + b":")
        ]
        for label, entries in cases:
            with self.subTest(identity=label):
                local = b"\n".join(
                    [*without_caller, *(b":".join(entry) for entry in entries), b""]
                )

                def local_read(database, local=local):
                    return local if database == "passwd" else original(database)

                reached_state.clear()
                before = snapshot()
                with patch.dict(
                    SCOPE,
                    read_local_file=local_read,
                    system_entries=consistent_nss,
                    prepared_state=forbidden_state,
                ):
                    accepted = self.invoke("lap_sr_bad_caller")
                self.unchanged(before)
                self.assertFalse(
                    accepted, "Invalid local caller identity was accepted."
                )
                self.assertFalse(
                    reached_state,
                    "Caller validation reached state initialization.",
                )


class SecurityRegressions(GuestCase):
    def test_escaped_options_and_restricted_duplicates(self):
        profile = "lap_sr_options"
        home = self.new_profile(profile)
        authorization = home / ".ssh/authorized_keys"
        public = Path("/home/lap_caller/.ssh") / (KEY_NAME + ".pub")
        key = b" ".join(public.read_bytes().split()[:2])
        managed = b'from="127.0.0.1,::1" ' + key + b" linux-agent-profile\n"
        options = []
        for count in (1, 2, 3, 4):
            # Single shell quotes keep the command from changing the parsed value.
            option = b"command=\"printf '%s' 'quote:" + b"\\" * count + b'" value\'"'
            options.append(option)
            with self.subTest(openssh_backslashes=count):
                authorization.write_bytes(option + b" " + key + b" forced-command\n")
                oracle = self.command(
                    "/usr/sbin/runuser",
                    "-u",
                    CALLER,
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    str(GUEST / "tests/fixtures/ssh-client.py"),
                    CALLER,
                    profile,
                    str(public.with_suffix("")),
                    "/run/linux-agent-profile-ssh/known_hosts",
                    "127.0.0.1",
                )
                self.assertEqual(
                    oracle.returncode, 0, "OpenSSH rejected the quote fixture."
                )
                self.assertEqual(
                    oracle.stdout,
                    b"quote:" + b"\\" * (count - 1) + b'" value',
                    "The forced command value differs from the fixture.",
                )
                self.assertEqual(
                    SCOPE["authorized_key_fields"](option + b" " + key),
                    (option, *key.split()),
                    "The option tokenizer disagrees with OpenSSH.",
                )
        options.extend(
            (b'restrict,from="127.0.0.1,::1"', b'command="false",from="127.0.0.1,::1"')
        )
        for index, option in enumerate(options):
            restricted = option + b" " + key + b" restricted\r\n"
            for order, data in (
                ("single", restricted),
                ("restricted-first", restricted + managed),
                ("restricted-last", managed + restricted),
            ):
                with self.subTest(option=index, order=order):
                    original = (
                        b"# Preserve these bytes.\n\n" + data + b"# No final newline"
                    )
                    authorization.write_bytes(original)
                    self.rejected(profile, conflict=True)
                    self.assertEqual(authorization.read_bytes(), original)

    def test_unsafe_authorization_before_home_and_account_repair(self):
        profile = "lap_sr_repair"
        home = self.new_profile(profile)
        owner = pwd.getpwnam(profile)
        authorization = home / ".ssh/authorized_keys"
        outside = SCRATCH / "ssh-security-regressions-repair-target"
        outside.write_bytes(b"Do not change this root file.\n")
        outside.chmod(0o600)
        authorization.unlink()
        authorization.symlink_to(outside)
        for kind, uid, gid, mode in (
            ("writable", owner.pw_uid, owner.pw_gid, 0o777),
            ("wrong-owner", 0, 0, 0o700),
            ("unsearchable", owner.pw_uid, owner.pw_gid, 0o000),
        ):
            with self.subTest(home=kind):
                self.assertEqual(
                    self.command(
                        "/usr/sbin/usermod",
                        "-s",
                        "/bin/dash",
                        "-e",
                        "2001-01-01",
                        "-f",
                        "1",
                        profile,
                    ).returncode,
                    0,
                )
                self.assertEqual(
                    self.command(
                        "/usr/bin/chage", "-d", "0", "-M", "1", profile
                    ).returncode,
                    0,
                )
                os.chown(home, uid, gid)
                home.chmod(mode)
                self.rejected(profile, extra=(outside,))

    def test_abrupt_private_publication_and_retry(self):
        caller, profile = "lap_sr_crash", "lap_sr_crash_target"
        home = self.new_caller(caller)
        private = home / ".ssh" / KEY_NAME
        killed = home / "worker-killed"
        publish = SCOPE["publish_file"]

        def abrupt_publication(source_fd, source, destination_fd, destination):
            target = resolved(destination, destination_fd)
            if target == private:
                self.worker_credentials(caller)
            result = publish(source_fd, source, destination_fd, destination)
            if target == private:
                if SCOPE["path_metadata"](source, source_fd) is not None:
                    raise SCOPE["ProfileError"]("Publication retained the source name.")
                killed.write_text(str(private.lstat().st_nlink))
                # SIGKILL prevents workspace cleanup after completed publication.
                os.kill(os.getpid(), signal.SIGKILL)
            return result

        with patch.dict(SCOPE, publish_file=abrupt_publication):
            completed = self.invoke(profile, caller)
        self.assertTrue(
            killed.exists(), "Completed private publication was not reached."
        )
        self.assertFalse(completed, "The killed worker reported success.")
        self.assertEqual(
            killed.read_text(), "1", "The published private key has extra links."
        )
        self.assertFalse(private.with_suffix(".pub").exists())
        before = file_stamp(private)
        result = self.program(profile, caller)
        self.assertEqual(
            result.returncode, 0, "Retry could not recover the published private key."
        )
        self.assertEqual(
            before, file_stamp(private), "Retry replaced the published private key."
        )
        self.key_pair(caller)

    def test_late_private_file_is_not_replaced(self):
        caller, profile = "lap_sr_late", "lap_sr_late_target"
        home = self.new_caller(caller)
        private = home / ".ssh" / KEY_NAME
        alternate = home / "independent-key"
        self.assertEqual(
            self.command(
                "/usr/sbin/runuser",
                "-u",
                caller,
                "--",
                "/usr/bin/ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(alternate),
            ).returncode,
            0,
        )
        expected = alternate.read_bytes()
        marker = home / "late-file-inode"
        publish = SCOPE["publish_file"]

        def late_file(source_fd, source, destination_fd, destination):
            if resolved(destination, destination_fd) == private:
                self.worker_credentials(caller)
                fd = os.open(
                    destination,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=destination_fd,
                )
                try:
                    SCOPE["write_all"](fd, expected)
                    os.fsync(fd)
                    marker.write_text(str(os.fstat(fd).st_ino))
                finally:
                    os.close(fd)
            return publish(source_fd, source, destination_fd, destination)

        with patch.dict(SCOPE, publish_file=late_file):
            completed = self.invoke(profile, caller)
        self.assertTrue(marker.exists(), "The late-file race did not run.")
        self.assertFalse(completed, "Publication did not reject the late private file.")
        self.assertTrue(
            private.read_bytes() == expected, "The late private file was overwritten."
        )
        self.assertEqual(private.stat().st_ino, int(marker.read_text()))
        self.assertFalse(private.with_suffix(".pub").exists())
        before = file_stamp(private)
        self.assertEqual(self.program(profile, caller).returncode, 0)
        self.assertEqual(
            before, file_stamp(private), "Retry replaced the late private key."
        )
        self.key_pair(caller)

    def test_late_public_file_is_not_replaced(self):
        caller, profile = "lap_sr_late_pub", "lap_sr_late_pub_target"
        home = self.new_caller(caller)
        private = home / ".ssh" / KEY_NAME
        public = private.with_suffix(".pub")
        marker = home / "late-public-stamp"
        publish = SCOPE["publish_file"]

        def late_file(source_fd, source, destination_fd, destination):
            if resolved(destination, destination_fd) == public:
                self.worker_credentials(caller)
                expected = (
                    Path(f"/proc/self/fd/{source_fd}") / os.fsdecode(source)
                ).read_bytes()
                fd = os.open(
                    destination,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o644,
                    dir_fd=destination_fd,
                )
                try:
                    SCOPE["write_all"](fd, expected)
                    os.fchmod(fd, 0o644)
                    os.fsync(fd)
                    marker.write_text(
                        f"{os.fstat(fd).st_ino}\n{hashlib.sha256(expected).hexdigest()}\n"
                    )
                finally:
                    os.close(fd)
            return publish(source_fd, source, destination_fd, destination)

        with patch.dict(SCOPE, publish_file=late_file):
            completed = self.invoke(profile, caller)
        self.assertTrue(marker.exists(), "The late public-file race did not run.")
        self.assertFalse(completed, "Publication did not reject the late public file.")
        inode, expected_digest = marker.read_text().splitlines()
        self.assertEqual(public.stat().st_ino, int(inode))
        self.assertEqual(
            digest(public), expected_digest, "The late public file changed."
        )
        before = file_stamp(private), file_stamp(public)
        self.assertEqual(self.program(profile, caller).returncode, 0)
        self.assertEqual(before, (file_stamp(private), file_stamp(public)))
        self.key_pair(caller)

    def test_arbitrary_private_hardlink_is_rejected(self):
        caller, profile = "lap_sr_links", "lap_sr_links_target"
        home = self.new_caller(caller)
        self.new_profile(profile, caller)
        private = home / ".ssh" / KEY_NAME
        os.link(private, home / "unrelated-private-link")
        self.assertEqual(private.stat().st_nlink, 2)
        self.rejected(profile, caller)

    def test_replaced_ssh_directory_cannot_write_outside(self):
        caller, profile = "lap_sr_dir", "lap_sr_dir_target"
        home = self.new_caller(caller)
        profile_home = self.new_profile(profile)
        owner = pwd.getpwnam(caller)
        outside = Path("/run/linux-agent-profile-ssh/sr-directory-target")
        outside.mkdir(mode=0o700)
        os.chown(outside, owner.pw_uid, owner.pw_gid)
        (outside / "keep").write_bytes(b"Outside directory must stay unchanged.\n")
        os.chown(outside / "keep", owner.pw_uid, owner.pw_gid)
        before = snapshot(outside)
        marker = home / "directory-replaced"
        publish = SCOPE["publish_file"]

        def replace_directory(source_fd, source, destination_fd, destination):
            if resolved(destination, destination_fd) == home / ".ssh" / KEY_NAME:
                self.worker_credentials(caller)
                os.rename(home / ".ssh", home / "original-ssh")
                (home / ".ssh").symlink_to(outside)
                marker.write_text("replaced\n")
            return publish(source_fd, source, destination_fd, destination)

        with patch.dict(SCOPE, publish_file=replace_directory):
            completed = self.invoke(profile, caller)
        self.assertTrue(marker.exists(), "The directory replacement did not run.")
        self.assertFalse(completed, "Setup accepted a replaced SSH directory.")
        self.unchanged_outside(before, (home, profile_home), outside)
        self.assertTrue((home / ".ssh").is_symlink())

    def test_replaced_authorization_cannot_write_outside(self):
        caller, profile = "lap_sr_file", "lap_sr_file_target"
        caller_home = self.new_caller(caller)
        home = self.new_profile(profile)
        owner = pwd.getpwnam(profile)
        authorization = home / ".ssh/authorized_keys"
        original = file_stamp(authorization, renamed=True)
        outside = Path("/run/linux-agent-profile-ssh/sr-file-target")
        outside.write_bytes(b"Outside file must stay unchanged.\n")
        outside.chmod(0o600)
        os.chown(outside, owner.pw_uid, owner.pw_gid)
        before = snapshot(outside)
        marker = home / "authorization-replaced"
        write = SCOPE["write_user_file"]

        def replace_authorization(directory_fd, name, data, identity, mode):
            result = write(directory_fd, name, data, identity, mode)
            if name == "authorized_keys" and identity.name == profile:
                self.worker_credentials(profile)
                os.rename(authorization, home / ".ssh/original-authorization")
                authorization.symlink_to(outside)
                marker.write_text("replaced\n")
            return result

        with patch.dict(SCOPE, write_user_file=replace_authorization):
            completed = self.invoke(profile, caller)
        self.assertTrue(marker.exists(), "The authorization replacement did not run.")
        self.assertFalse(completed, "Setup accepted replaced authorization.")
        self.unchanged_outside(before, (caller_home, home), outside)
        self.assertEqual(
            original, file_stamp(home / ".ssh/original-authorization", renamed=True)
        )
        self.assertTrue(authorization.is_symlink())

    def test_python_worker_closes_root_descriptors(self):
        identity = SCOPE["load_identity"](CALLER, SCOPE["load_uid_range"]())
        protected = SCRATCH / "ssh-security-regressions-root-descriptor"
        protected.write_bytes(b"Root-only data.\n")
        protected.chmod(0o600)
        before = snapshot(protected)
        with ExitStack() as stack:
            root_fd = os.open(SCRATCH, os.O_RDONLY | os.O_DIRECTORY)
            file_fd = os.open(protected, os.O_RDWR)
            stack.callback(os.close, root_fd)
            stack.callback(os.close, file_fd)
            os.set_inheritable(root_fd, True)
            os.set_inheritable(file_fd, True)
            stack.enter_context(SCOPE["prepared_state"]("setup"))

            def inspect_worker():
                self.worker_credentials(CALLER)
                for fd in (root_fd, file_fd):
                    try:
                        os.fstat(fd)
                    except OSError as error:
                        if error.errno == errno.EBADF:
                            continue
                        raise
                    raise SCOPE["ProfileError"]("A root descriptor remained open.")
                for name in os.listdir("/proc/self/fd"):
                    fd = int(name)
                    if fd <= 2:
                        continue
                    try:
                        metadata = os.fstat(fd)
                    except OSError as error:
                        if error.errno == errno.EBADF:
                            continue
                        raise
                    if metadata.st_uid == 0 and (
                        stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
                    ):
                        raise SCOPE["ProfileError"](
                            "A root file or state descriptor remained open."
                        )
                try:
                    os.seteuid(0)
                except PermissionError:
                    return b"closed"
                raise SCOPE["ProfileError"](
                    "The Python worker restored root privileges."
                )

            self.assertEqual(SCOPE["run_as"](identity, inspect_worker), b"closed")
            self.assertEqual(os.fstat(file_fd).st_ino, protected.stat().st_ino)
        self.unchanged(before, protected)

    def test_tracked_profile_cannot_be_its_own_caller(self):
        profile = "lap_sr_self"
        self.new_profile(profile)
        self.rejected(profile, profile)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in ("identity", "cases"):
        sys.exit("Usage: ssh-security-regressions.py <guest-script> identity|cases")
    guest_guard(sys.argv[1])
    SOURCE = Path(sys.argv[1])
    SCOPE = runpy.run_path(str(SOURCE))["main"].__globals__
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        CallerIdentity if sys.argv[2] == "identity" else SecurityRegressions
    )
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(not outcome.wasSuccessful())
