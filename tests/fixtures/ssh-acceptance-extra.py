#!/usr/bin/python3
import os
import pwd
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path


def fail(message):
    sys.exit(f"FAIL: {message}")


def run(arguments, *, env=None, timeout=15):
    return subprocess.run(
        arguments,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def no_password_output(*output):
    secrets = []
    for line in Path("/etc/shadow").read_bytes().splitlines():
        fields = line.split(b":")
        if len(fields) > 1 and len(fields[1]) > 5:
            secrets.append(fields[1])
    for data in output:
        for secret in secrets:
            if secret in data:
                fail("A command printed password data.")
        if re.search(rb"-----BEGIN .*PRIVATE KEY-----", data):
            fail("A command printed a private key.")


def guest_guard(source, tests, scratch, known_hosts):
    token = os.environ.get("LAP_TEST_TOKEN")
    if (
        os.geteuid() != 0
        or not Path("/.dockerenv").is_file()
        or Path("/var/run/docker.sock").exists()
        or not token
        or not (scratch / "guest-token").is_file()
        or (scratch / "guest-token").read_text().strip() != token
        or source.resolve()
        != Path("/opt/linux-agent-profile/scripts/linux-agent-profile.py")
        or tests.resolve() != Path("/opt/linux-agent-profile/tests")
        or scratch != Path("/run/linux-agent-profile-tests")
        or known_hosts != Path("/run/linux-agent-profile-ssh/known_hosts")
    ):
        fail("The disposable guest guard is absent.")
    for directory in (tests.parent / "scripts", tests):
        result = run(
            [
                "/usr/bin/findmnt",
                "-n",
                "-o",
                "TARGET,VFS-OPTIONS",
                "-T",
                str(directory),
            ]
        )
        fields = result.stdout.decode().split()
        if (
            result.returncode != 0
            or len(fields) != 2
            or fields[0] != str(directory)
            or "ro" not in fields[1].split(",")
        ):
            fail("A guest source mount is writable or absent.")


def fault_environment(caller):
    identity = pwd.getpwnam(caller)
    if identity.pw_uid == 0:
        fail("An SSH fault caller is root.")
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C",
        "HOME": identity.pw_dir,
        "USER": caller,
        "LOGNAME": caller,
        "LAP_TEST_TOKEN": os.environ["LAP_TEST_TOKEN"],
        "SUDO_USER": caller,
        "SUDO_UID": str(identity.pw_uid),
    }


def stash(path, destination):
    if not path.is_file() or path.is_symlink() or destination.exists():
        fail(f"Unexpected SSH fixture file: {path}")
    path.rename(destination)
    return destination


def restore(path, backup):
    if path.exists() or path.is_symlink():
        path.rename(backup.with_name("unexpected-" + backup.name))
    backup.rename(path)


def run_fault(fault, completed, incomplete, scratch, tests):
    caller = "lap_fault_" + fault
    profile = "lap_target_" + fault
    caller_home = Path("/home") / caller
    key = caller_home / ".ssh/id_ed25519_linux_agent_profile"
    public = key.with_suffix(".pub")
    marker = caller_home / "fault-triggered"
    marker_backup = stash(marker, scratch / f"extra-{fault}-marker")
    key_backup = public_backup = auth_backup = None
    auth = None
    key_bytes = None
    try:
        if fault == "stage":
            key_backup = stash(key, scratch / "extra-stage-private")
            public_backup = stash(public, scratch / "extra-stage-public")
        elif fault == "private":
            key_bytes = key.read_bytes()
            public_backup = stash(public, scratch / "extra-private-public")
        else:
            auth = Path("/home") / profile / ".ssh/authorized_keys"
            auth_backup = stash(auth, scratch / "extra-authorization")
            original = auth_backup.read_bytes()
            key_fields = public.read_bytes().split()[:2]
            kept = []
            matches = 0
            for line in original.splitlines(keepends=True):
                fields = line.split()
                if any(
                    fields[index : index + 2] == key_fields
                    for index in range(len(fields) - 1)
                ):
                    matches += 1
                else:
                    kept.append(line)
            if matches != 1:
                fail("The authorization fault key is not present exactly once.")
            auth.write_bytes(b"".join(kept))
            profile_identity = pwd.getpwnam(profile)
            os.chown(auth, profile_identity.pw_uid, profile_identity.pw_gid)
            os.chmod(auth, 0o600)

        marker.write_bytes(b"")
        caller_identity = pwd.getpwnam(caller)
        os.chown(marker, caller_identity.pw_uid, caller_identity.pw_gid)
        os.chmod(marker, 0o666)
        source_copy = scratch / "production/linux-agent-profile.py"
        result = run(
            [
                "/usr/bin/python3",
                "-I",
                "-B",
                str(tests / "fixtures/ssh-fault.py"),
                str(source_copy),
                fault,
                profile,
            ],
            env=fault_environment(caller),
            timeout=15,
        )
        no_password_output(result.stdout, result.stderr)
        expected = (
            f"Completed: {completed}. Incomplete: {incomplete}; "
            "later steps were not run."
        ).encode()
        if (
            result.returncode == 0
            or not result.stderr
            or result.stderr.count(expected) != 1
            or marker.read_bytes() != (fault + "\n").encode()
        ):
            fail(
                f"The {fault} fault did not report its completed and incomplete steps."
            )

        if fault == "stage":
            if key.exists() or public.exists():
                fail("A failed staged key generation published key data.")
        elif fault == "private":
            if key.read_bytes() != key_bytes or public.exists():
                fail("A failed public-key publication changed the private key.")
        elif auth.read_bytes() != b"".join(kept):
            fail("A failed authorization publication changed the existing grant.")
    finally:
        if auth_backup is not None:
            restore(auth, auth_backup)
        if key_backup is not None:
            restore(key, key_backup)
        if public_backup is not None:
            restore(public, public_backup)
        if marker.exists() or marker.is_symlink():
            marker.unlink()
        marker_backup.rename(marker)


def verify_fault_steps(tests, scratch):
    run_fault(
        "stage",
        "profile account and home, profile directories",
        "caller key files",
        scratch,
        tests,
    )
    run_fault(
        "private",
        "profile account and home, profile directories",
        "caller key files",
        scratch,
        tests,
    )
    run_fault(
        "authorization",
        "profile account and home, profile directories, caller key files",
        "profile SSH authorization",
        scratch,
        tests,
    )


def verify_forwarding(caller, caller_home, key, known_hosts):
    identity = pwd.getpwnam(caller)
    key_stat = key.lstat()
    host_stat = known_hosts.lstat()
    if (
        identity.pw_uid == 0
        or Path(identity.pw_dir) != caller_home
        or key.parent != caller_home / ".ssh"
        or not stat.S_ISREG(key_stat.st_mode)
        or (key_stat.st_uid, stat.S_IMODE(key_stat.st_mode), key_stat.st_nlink)
        != (identity.pw_uid, 0o600, 1)
        or not stat.S_ISREG(host_stat.st_mode)
        or (host_stat.st_uid, stat.S_IMODE(host_stat.st_mode), host_stat.st_nlink)
        != (0, 0o644, 1)
    ):
        fail("The forwarding caller key or test known_hosts file is unsafe.")

    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.bind(("127.0.0.1", 0))
    target.listen(4)
    target.settimeout(0.2)
    target_host, target_port = target.getsockname()
    response = b"lap-loopback-forward-ok\n"
    request = b"lap-loopback-forward-test\n"
    received = {}

    def serve_one():
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                connection, address = target.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(1)
                data = b""
                while len(data) < len(request):
                    part = connection.recv(len(request) - len(data))
                    if not part:
                        break
                    data += part
                if address[0] == "127.0.0.1" and data == request:
                    connection.sendall(response)
                    received["ok"] = True
                    return

    thread = threading.Thread(target=serve_one, daemon=True)
    process = None
    try:
        if target_host != "127.0.0.1":
            fail("The forwarding target is not guest loopback.")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            local_port = reservation.getsockname()[1]

        ssh_arguments = [
            "/usr/sbin/runuser",
            "-u",
            caller,
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL=C",
            f"HOME={caller_home}",
            f"USER={caller}",
            f"LOGNAME={caller}",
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
            "ExitOnForwardFailure=yes",
            "-o",
            "LogLevel=ERROR",
            "-i",
            str(key),
            "-p",
            "22",
            "-L",
            f"127.0.0.1:{local_port}:{target_host}:{target_port}",
            "-N",
            "work@localhost",
        ]
        process = subprocess.Popen(
            ssh_arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        thread.start()
        deadline = time.monotonic() + 10
        response_data = b""
        while time.monotonic() < deadline:
            if process.poll() is not None:
                fail("The loopback SSH forwarding client stopped.")
            try:
                with socket.create_connection(
                    ("127.0.0.1", local_port), timeout=0.5
                ) as client:
                    client.settimeout(0.5)
                    client.sendall(request)
                    while len(response_data) < len(response):
                        part = client.recv(len(response) - len(response_data))
                        if not part:
                            break
                        response_data += part
                    if response_data == response:
                        break
                    response_data = b""
            except OSError:
                response_data = b""
            time.sleep(0.05)
        if response_data != response or not received.get("ok"):
            fail("The managed SSH key did not forward to the guest-loopback service.")
    finally:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
        target.close()
        if thread.ident is not None:
            thread.join(timeout=1)


def verify_connection_command(source, caller, original_home, key_name):
    identity = pwd.getpwnam(caller)
    spaced_home = Path("/home/lap acceptance caller")
    if (
        Path(identity.pw_dir) != original_home
        or spaced_home.exists()
        or spaced_home.is_symlink()
    ):
        fail("The temporary space-containing caller home is unsafe.")
    original_key = original_home / ".ssh" / key_name
    original_stat = original_key.stat()
    move = run(["/usr/sbin/usermod", "-d", str(spaced_home), "-m", caller])
    if move.returncode != 0:
        no_password_output(move.stdout, move.stderr)
        fail("The guest could not create a space-containing caller home.")
    try:
        moved_identity = pwd.getpwnam(caller)
        key = spaced_home / ".ssh" / key_name
        if (
            moved_identity.pw_dir != str(spaced_home)
            or key.stat().st_ino != original_stat.st_ino
        ):
            fail("The temporary caller home move changed the managed key.")
        env = fault_environment(caller)
        result = run([str(source), "setup", "lap_output_space"], env=env)
        no_password_output(result.stdout, result.stderr)
        if result.returncode != 0:
            fail("Setup failed for the space-containing caller home.")
        lines = result.stdout.decode().splitlines()
        heading = "Run as the caller without sudo (login not tested):"
        if lines.count(heading) != 1:
            fail("Setup output has no single caller connection command.")
        index = lines.index(heading)
        if index + 2 != len(lines):
            fail("Setup output has unexpected command text.")
        tokens = shlex.split(lines[index + 1], comments=False, posix=True)
        expected = [
            "ssh",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            str(key),
            "lap_output_space@localhost",
        ]
        if tokens != expected:
            fail("Setup did not print the complete, safely quoted SSH command.")
    finally:
        current = pwd.getpwnam(caller)
        if Path(current.pw_dir) == spaced_home:
            move_back = run(
                ["/usr/sbin/usermod", "-d", str(original_home), "-m", caller]
            )
            no_password_output(move_back.stdout, move_back.stderr)
            if move_back.returncode != 0:
                fail("The original guest caller home could not be restored.")


def main():
    if len(sys.argv) != 7:
        fail("Invalid SSH acceptance fixture arguments.")
    source, tests, scratch, caller, key, known_hosts = (
        Path(sys.argv[1]),
        Path(sys.argv[2]),
        Path(sys.argv[3]),
        sys.argv[4],
        Path(sys.argv[5]),
        Path(sys.argv[6]),
    )
    guest_guard(source, tests, scratch, known_hosts)
    verify_fault_steps(tests, scratch)
    original_home = Path(pwd.getpwnam(caller).pw_dir)
    verify_forwarding(caller, original_home, key, known_hosts)
    verify_connection_command(
        source,
        caller,
        original_home,
        "id_ed25519_linux_agent_profile",
    )
    print("PASS: SSH forwarding, quoted connection command, and failure step reports")


if __name__ == "__main__":
    main()
