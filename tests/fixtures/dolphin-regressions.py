import errno
import fcntl
import importlib.util
import io
import os
import pwd
import runpy
import signal
import stat
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

GUEST = Path("/opt/linux-agent-profile")
SOURCE = GUEST / "scripts/linux-agent-profile.py"
BEGIN = b"# BEGIN linux-agent-profile"
END = b"# END linux-agent-profile"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def test_dolphin_plans(lap):
    import unittest
    import xml.etree.ElementTree as ET

    check = unittest.TestCase()
    binding = (1002, 1002)
    places = lap.plan_places

    def config(pair, name, identity, remove):
        parent, rules, found = lap.plan_config(*pair, name, identity, remove)
        return (parent, rules), found

    def reject(plan, data, case, identity=binding):
        for remove in (False, True):
            with check.assertRaises(lap.ProfileError, msg=f"{case}, remove={remove}"):
                plan(data, "work", identity, remove)

    def round_trip(plan, original):
        check.assertEqual(plan(original, "work", None, True), (original, None))
        added, found = plan(original, "work", binding, False)
        check.assertEqual(found, binding)
        check.assertEqual(plan(added, "work", binding, False), (added, binding))
        check.assertEqual(plan(added, "work", None, True), (original, binding))
        reject(plan, added, "reused UID", (1003, 1002))
        reject(plan, added, "changed GID", (1002, 1003))
        return added

    header = (
        b'<?xml version="1.0" encoding="UTF-8"?>\r\n<!DOCTYPE xbel>\r\n'
        b'<xbel version="1.0" xmlns:kdepriv="http://www.kde.org/kdepriv" '
        b'xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info" '
        b'xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks">\r\n'
    )
    home = (
        b'  <bookmark href="file:///home/caller"><title>Home</title>'
        b'<info><metadata owner="http://freedesktop.org">'
        b'<bookmark:icon name="user-home"/></metadata>'
        b'<metadata owner="http://www.kde.org"><ID>home</ID>'
        b"<isSystemItem>true</isSystemItem></metadata></info></bookmark>\r\n"
    )
    extra = (
        "  <!-- Geräte — keep spacing -->\r\n"
        "  <separator><info><metadata owner='http://www.kde.org'>"
        "<UDI>/org/freedesktop/UDisks2/block_devices/sda1</UDI>"
        "<uuid>1234-ABCD</uuid></metadata></info></separator>\r\n"
        "  <bookmark href='file:///tmp'><title>Café &amp; Thé</title>"
        "<info><metadata owner='http://www.kde.org'><ID>local</ID>"
        "<IsHidden>true</IsHidden></metadata>"
        "<metadata owner='urn:extra'><kdepriv:ID>other</kdepriv:ID>"
        "<extra xmlns='urn:extra' value='a&#32;b' /></metadata></info></bookmark>\r\n"
    ).encode()
    tail = (
        b'  <info><metadata owner="http://www.kde.org">'
        b"<GroupState-Remote-IsHidden>true</GroupState-Remote-IsHidden>"
        b"<kde_places_version>4</kde_places_version></metadata></info>\r\n</xbel>"
    )
    original = header + home + extra + tail
    added = round_trip(places, original)
    check.assertIn(extra, added)
    target = "sftp://work@127.0.0.1/home/work/"
    marker = "linux-agent-profile:v1:work:1002:1002"
    root = ET.fromstring(added)
    (item,) = root.findall(f"bookmark[@href='{target}']")
    check.assertEqual(item.findtext("title"), "Profile: work")
    (metadata,) = item.findall("info/metadata[@owner='http://www.kde.org']")
    check.assertEqual(metadata.findtext("ID"), marker)
    check.assertEqual(metadata.findtext("OnlyInApp"), "dolphin")

    custom = (
        f'<bookmark href="{target}"><title>My files</title>'
        f'<info><metadata owner="http://www.kde.org"><ID>{marker}</ID>'
        "<IsHidden>true</IsHidden><OnlyInApp>dolphin</OnlyInApp>"
        "</metadata></info></bookmark>"
    ).encode()
    moved = header + custom + extra + home + tail
    check.assertEqual(places(moved, "work", binding, False), (moved, binding))
    check.assertEqual(
        places(moved, "work", binding, True), (header + extra + home + tail, binding)
    )
    reject(places, moved.replace(b"/home/work/", b"/home/other/"), "changed target")
    reject(places, header + custom * 2 + home + tail, "duplicate ID")
    app = b"<OnlyInApp>dolphin</OnlyInApp>"
    for replacement in (
        b"",
        app * 2,
        b"<OnlyInApp>other</OnlyInApp>",
        app + b"<tag>work</tag>",
        app + b"<UDI/>",
    ):
        reject(places, moved.replace(app, replacement), f"managed {replacement!r}")
    version = b"<kde_places_version>4</kde_places_version>"
    for invalid in (
        b"</xbel>",
        tail.replace(version, b""),
        tail.replace(version, version * 2),
        tail.replace(b">4<", b">3<"),
        tail.replace(b"http://www.kde.org", b"urn:other"),
        tail.replace(b"<info>", b"<info/><info>"),
        tail.replace(b"</info>", b'<metadata owner="http://www.kde.org"/></info>'),
    ):
        reject(places, header + home + invalid, "uninitialized or ambiguous root")
    reject(
        places,
        original.replace(b"<bookmark ", b'<bookmark xmlns="urn:x" ', 1),
        "default namespace",
    )
    for tag in ("kdepriv:ID", "id"):
        fake = f"<{tag}>{marker}</{tag}>".encode()
        reject(places, original.replace(b"<ID>home</ID>", fake), tag)
    reject(places, added.replace(b">Home<", b">Profile: work<"), "duplicate title")
    for url in (
        target[:-1],
        target.replace("127.0.0.1", "127.0.0.1:22"),
        "SFTP://%77ork@127%2E0.0.1:22/h%6Fme/w%6frk",
    ):
        reject(places, original.replace(b"file:///tmp", url.encode()), url)
        equivalent = moved.replace(target.encode(), url.encode())
        check.assertEqual(
            places(equivalent, "work", binding, False), (equivalent, binding)
        )
    reject(places, moved.replace(b"/home/work/", b"/home%2Fwork/"), "encoded slash")

    doctype = b"<!DOCTYPE xbel>"
    for declaration in (
        b'<!DOCTYPE xbel SYSTEM "places.dtd">',
        b'<!DOCTYPE xbel [<!ENTITY local "Home">]>',
    ):
        reject(places, original.replace(doctype, declaration), "unsupported doctype")
    reject(places, original.replace(b"UTF-8", b"ISO-8859-1"), "unsupported encoding")
    reject(places, original.replace(b"Home", b"&missing;"), "undefined entity")
    reject(places, original.replace(b"</xbel>", b"</folder>"), "malformed XML")
    deep = b"<folder>" * 512 + b"</folder>" * 512
    reject(places, header + home + deep + tail, "XML depth")

    begin = BEGIN
    include = b"Include linux-agent-profile.conf"
    end = END
    file_comment = b"# This file was generated by the linux-agent-profile command.\n"
    section_comment = (
        b"# This section was generated by the linux-agent-profile command.\n"
    )
    hook = b"\n".join((include, b"Host *", end, b""))
    prefix = begin + b"\n# created=0\n" + section_comment + hook
    profile = b"# profile work 1002 1002"
    match = b"Match host 127.0.0.1 user work"
    key = b"IdentityFile ~/.ssh/id_ed25519_linux_agent_profile"
    agent = b"IdentityAgent /dev/null"
    round_trip(config, (b"# dolphin v2 notes\n# BEGIN personal dolphin v2\n", None))
    suffix = b"# Personal settings\r\n# No final newline"
    managed = round_trip(config, (suffix, None))
    parent, rules = managed
    check.assertEqual(parent, prefix + suffix)
    block = (
        profile + b"\n" + match + b"\n"
        b"    HostName 127.0.0.1\n"
        b"    Port 22\n"
        b"    ProxyCommand none\n"
        b"    IdentityFile ~/.ssh/id_ed25519_linux_agent_profile\n"
        b"    IdentitiesOnly yes\n"
        b"    IdentityAgent /dev/null\n"
    )
    check.assertEqual(rules, file_comment + begin + b"\n" + block + end + b"\n")
    lap.dolphin_policy(agent)
    levels = b"quiet Fatal ERROR info Verbose dEbUg Debug1 deBUG2 DeBuG3"
    for host in (b"127.0.0.1", b"unrelated.invalid"):
        for level in levels.split():
            lap.dolphin_policy(b"Host " + host + b"\n    LogLevel " + level)
    for policy in (
        b'LogLevel "ERROR"',
        b"LogLevel=INFO",
        b"LogLevel DEBUG # comment",
        b'LogLevel = "Debug1" #',
    ):
        lap.dolphin_policy(policy)
    for policy in (
        b"LogLevel INFO#",
        b"IdentityAgent none",
        b"Match all\nHashKnownHosts yes",
        b"Host * !127.0.0.1\nHashKnownHosts yes",
        b"Host unrelated.invalid\nProxyCommand false",
        b"Host *\nInclude /etc/ssh/ssh_config.d/*.conf",
    ):
        with check.assertRaises(lap.ProfileError):
            lap.dolphin_policy(
                policy, system_main=policy.startswith(b"Host *\nInclude")
            )
    for start in (b"#", b"Port 22 #", b"Port 22"):
        line = start.ljust(1022)
        lap.dolphin_policy(line + b"\n")
        with check.assertRaises(lap.ProfileError):
            lap.dolphin_policy(line + b" \n")
    for marker in (begin, end):
        for extra in (b" v3", b"-v3", b"_v3", b".v3"):
            reject(config, (marker + extra, None), f"invalid marker {marker + extra!r}")
    for invalid in (
        profile,
        match,
        include,
        prefix + parent,
        parent.replace(begin, b"# BEG linux-agent-profile"),
        parent.replace(begin, begin + b" unknown"),
        parent.replace(end, end + b" unknown"),
        parent.replace(b"\n# created=", b" created="),
        parent.replace(end + b"\n", b""),
        parent.replace(b"created=0", b"created=2"),
        parent.replace(b"created=0", b"created=01"),
        parent.replace(section_comment, b""),
        parent.replace(section_comment, file_comment),
        parent.replace(section_comment, section_comment * 2),
        parent.replace(include, b"Include other.conf"),
        parent.replace(b"Host *\n", b""),
        parent.replace(b"Host *\n", b"Host * \n"),
        parent + b"\n" + end,
        parent + b"\n" + prefix,
        parent + b"\n" + include,
        parent + b"\nInclude *.conf",
        parent + b"\nInclude personal.conf ~/.ssh/linux-agent-profile.conf",
    ):
        reject(config, (invalid, rules), "invalid parent")
    for invalid in (
        b"",
        b"# foreign file\n",
        b"Host *\n    Port 22\n",
        rules + suffix,
        rules + rules,
        rules[:-1],
        rules.replace(file_comment, b""),
        rules.replace(file_comment, section_comment),
        rules.replace(file_comment, file_comment * 2),
        begin + b"\n" + file_comment + block + end + b"\n",
        rules.replace(begin + b"\n", b""),
        rules.replace(begin, begin + b" unknown"),
        rules.replace(end, end + b" unknown"),
        rules.replace(block, b""),
        rules.replace(block, block * 2),
        rules.replace(end + b"\n", b""),
        rules.replace(b"user work", b"user other"),
        rules.replace(key, b"IdentityFile ~/.ssh/other"),
        rules.replace(agent, b"IdentityAgent none"),
    ):
        for source in (suffix, parent):
            reject(config, (source, invalid), "invalid dedicated file")

    created, created_rules = round_trip(config, (None, None))
    check.assertEqual(created, begin + b"\n# created=1\n" + file_comment + hook)
    check.assertEqual(created_rules, rules)
    for replacement in (b"", section_comment, file_comment * 2):
        reject(
            config, (created.replace(file_comment, replacement), rules), "file comment"
        )
    check.assertEqual(
        config((created + suffix, rules), "work", None, True), ((suffix, None), binding)
    )
    round_trip(config, (b"", None))
    check.assertEqual(
        config((suffix, rules), "work", binding, False), (managed, binding)
    )
    check.assertEqual(
        config((suffix, rules), "work", None, True), ((suffix, None), binding)
    )
    check.assertEqual(
        config((parent, None), "work", binding, False), (managed, binding)
    )
    check.assertEqual(
        config((parent, None), "work", None, True), ((suffix, None), None)
    )
    for pair in ((parent, None), (suffix, rules), (parent, rules + suffix)):
        with check.assertRaises(lap.ProfileError) as rejected:
            lap.validate_dolphin_policy(*pair, "work")
        check.assertIn(lap.DOLPHIN_CONFIG_ERROR, str(rejected.exception))
    both, found = config(managed, "dev_z", (1004, 1005), False)
    check.assertEqual(found, (1004, 1005))
    three, found = config(both, "dev-a", (1006, 1007), False)
    check.assertEqual(found, (1006, 1007))
    check.assertEqual(
        [line for line in three[1].splitlines() if line.startswith(b"# profile ")],
        [b"# profile dev-a 1006 1007", b"# profile dev_z 1004 1005", profile],
    )
    check.assertEqual(three[0], parent)
    check.assertEqual(both[0], parent)
    with check.assertRaisesRegex(lap.ProfileError, "no managed Include"):
        config((suffix, both[1]), "work", binding, False)
    first = both[1].index(b"# profile dev_z")
    second = both[1].index(profile)
    unsorted = both[1][:first] + block + both[1][first:second] + end + b"\n"
    reject(config, (parent, unsorted), "unsorted rules")
    reject(config, (parent, both[1].replace(b"1004", b"1002")), "duplicate UID")
    check.assertEqual(config(three, "dev-a", None, True), (both, (1006, 1007)))
    check.assertEqual(config(both, "dev_z", None, True), (managed, (1004, 1005)))

    check.assertEqual(config(three, "work", binding, False), (three, binding))
    check.assertEqual(config(three, "absent", None, True), (three, None))


def test_stock_policy(lap, caller, config_data, rules_data, name):
    stock = b"""Host .host machine/.host
    ProxyCommand /usr/lib/systemd/systemd-ssh-proxy unix/run/ssh-unix-local/socket %p
    ProxyUseFdpass yes
    CheckHostIP no
Host unix/* unix%* vsock/* vsock%* vsock-mux/* vsock-mux%* machine/* machine%*
    User root
    ProxyCommand /usr/lib/systemd/systemd-ssh-proxy %h %p
    ProxyUseFdpass yes
    CheckHostIP no
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
"""
    system_directory = lap.dolphin_system_directory

    def validate():
        def synthetic_directory(stack, *parts):
            return system_directory(stack, root.name, *parts)

        with patch.object(lap, "dolphin_system_directory", synthetic_directory):
            try:
                lap.validate_dolphin_policy(config_data, rules_data, name)
            except lap.DolphinSSHError as error:
                raise lap.ProfileError(f"{error} {error.detail}") from None
        return b""

    def reject(case, *details):
        try:
            lap.run_as(caller, validate)
        except lap.ProfileError as error:
            report = str(error)
            require("lap-private-setting" not in report, "System SSH value disclosed.")
            require(lap.DOLPHIN_POLICY_ERROR in report, f"{case}: {error}")
            for detail in details:
                require(detail in report, f"{case}: missing {detail}")
        else:
            raise AssertionError(f"Accepted {case}.")

    # The caller must traverse only trusted directories, including the fixture root.
    with TemporaryDirectory(dir="/", prefix="lap-policy-") as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        client = root / "etc/ssh/ssh_config.d"
        vendor = root / "usr/lib/systemd/ssh_config.d"
        for directory in (client, vendor):
            parent = root
            for part in directory.relative_to(root).parts:
                parent /= part
                parent.mkdir()
                parent.chmod(0o755)

        main = client.parent / "ssh_config"
        main.write_bytes(
            b"Include /etc/ssh/ssh_config.d/*.conf\n"
            b"Host *\n    SendEnv LANG LC_* COLORTERM NO_COLOR\n"
        )
        main.chmod(0o644)
        filename = "20-systemd-ssh-proxy.conf"
        link = client / filename
        target = vendor / filename
        absolute = "/usr/lib/systemd/ssh_config.d/20-systemd-ssh-proxy.conf"
        target.write_bytes(stock)
        target.chmod(0o644)
        link.symlink_to(absolute)
        lap.run_as(caller, validate)

        original = main.read_bytes()
        main.write_bytes(b"Host 127.0.0.1 #\n")
        reject("empty Host comment", "line 1 (Host)", "inline comments")
        main.write_bytes(original.replace(b"*.conf\n", b"*.conf #\n"))
        reject("empty Include comment", "line 1 (Include)", "inline comments")
        main.write_bytes(original)
        target.write_bytes(stock.replace(b" %p\n", b" %p #\n", 1))
        reject("empty proxy comment", "line 2 (ProxyCommand)", "inline comments")
        target.write_bytes(stock)

        rule = b"    ProxyJump lap-private-setting\n"
        main.write_bytes(original + rule)
        reject("main policy", "/etc/ssh/ssh_config", "line 4 ", "ProxyJump")
        main.write_bytes(original)
        dropin = client / "30-lap-private-setting.conf"
        dropin.write_bytes(b"Host *\n" + rule)
        dropin.chmod(0o644)
        reject(
            "drop-in policy",
            "System SSH drop-in #2 ",
            "line 2 (ProxyJump)",
            "loopback routing",
        )
        dropin.unlink()

        link.unlink()
        link.symlink_to("/usr/lib/systemd/ssh_config.d/other.conf")
        reject("other systemd target")
        link.unlink()
        link.symlink_to(absolute)
        os.chown(link, caller.uid, -1, follow_symlinks=False)
        reject("untrusted systemd link owner")
        os.chown(link, 0, -1, follow_symlinks=False)
        os.chown(target, caller.uid, -1)
        reject("untrusted systemd target owner")
        os.chown(target, 0, -1)
        target.chmod(0o664)
        reject("writable systemd target")
        target.chmod(0o644)

        for pattern in (b"127.*", b"* !127.0.0.1", b"unrelated.invalid"):
            target.write_bytes(
                b"Host " + pattern + b"\n"
                b"    ProxyCommand /usr/lib/systemd/systemd-ssh-proxy %h %p\n"
            )
            reject(f"systemd proxy for {pattern!r}")
        target.write_bytes(stock.replace(b" %h %p", b" %p %h"))
        reject("changed systemd proxy arguments")
        target.write_bytes(b"Match localuser nobody\n    HashKnownHosts yes\n")
        reject("unsupported system Match")
        target.write_bytes(b"Host *\n    StrictHostKeyChecking no\n")
        reject(
            "active systemd trust override",
            filename,
            "packaged target",
            "line 2 (StrictHostKeyChecking)",
        )
        target.write_bytes(stock)
        lap.run_as(caller, validate)


def test_closed_stdio(lap, caller, scratch):
    def identity(fd):
        info = os.fstat(fd)
        return info.st_dev, info.st_ino

    def worker():
        if (
            os.getresuid() != (caller.uid,) * 3
            or os.getresgid() != (caller.gid,) * 3
            or os.getgroups()
        ):
            return b"credentials"
        for name in os.listdir("/proc/self/fd"):
            try:
                current = identity(int(name))
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
                continue
            if current in protected:
                return b"leak"
        with lap.dolphin_files(caller, False) as (config, rules, places):
            if not (config.data and rules.data and places.data):
                return b"missing"
        return b"clean"

    pid = os.fork()
    if not pid:
        signal.alarm(10)
        try:
            os.closerange(0, 3)
            protected = set()
            for slot, path in enumerate((scratch, scratch / "guest-token", scratch)):
                fd = os.open(path, os.O_RDONLY)
                require(fd == slot, "The standard descriptor was not reused.")
                protected.add(identity(fd))
            result = lap.run_as(caller, worker)
            if result == b"clean":
                os._exit(0)
            if result == b"leak":
                os._exit(2)
        finally:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) == 2:
        raise AssertionError("The worker retained a privileged stdio descriptor.")
    require(status == 0, "The closed stdio check did not complete.")


def test_places_acl(lap, caller):
    places = Path(os.fsdecode(caller.home)) / lap.DOLPHIN_PLACES
    paths = places.parent.parent, places.parent, places
    modes = [stat.S_IMODE(path.stat().st_mode) for path in paths]
    getxattr = os.getxattr

    def reject(path, attribute, fail):
        target = path.stat()
        fired = False

        def read(fd, name):
            nonlocal fired
            if name != attribute or not os.path.samestat(target, os.fstat(fd)):
                return getxattr(fd, name)
            fired = True
            if fail:
                raise OSError(errno.EIO, "Injected ACL read failure")
            return b"extended ACL"

        case = f"{path}: {attribute}, read error={fail}"
        with patch.object(os, "getxattr", read):
            try:
                with lap.dolphin_files(caller, False):
                    raise AssertionError(f"Accepted {case}")
            except lap.ProfileError as error:
                require(fired, f"Rejected before ACL check: {case}")
                expected = (
                    "Cannot verify the Places ACL."
                    if fail
                    else "Unsafe ACL for Dolphin Places."
                )
                require(str(error) == expected, f"{case}: {error}")
        require(lap.file_version(path.stat()) == lap.file_version(target), case)

    try:
        for directory_mode, file_mode in ((0o775, 0o664), (0o755, 0o644)):
            for path in paths:
                path.chmod(file_mode if path == places else directory_mode)
            with lap.dolphin_files(caller, False) as files:
                original = files[2].data
            for path in paths:
                for fail in (False, True):
                    reject(path, "system.posix_acl_access", fail)
                    if path != places:
                        reject(path, "system.posix_acl_default", fail)
            require(places.read_bytes() == original, "ACL rejection changed Places.")
    finally:
        for path, mode in zip(paths, modes):
            path.chmod(mode)
        for path, mode in zip(paths, modes):
            require(stat.S_IMODE(path.stat().st_mode) == mode, f"Wrong mode: {path}")


def test_lock(lap, caller):
    flock = fcntl.flock
    blocked = False

    def observe(fd, flags):
        nonlocal blocked
        try:
            return flock(fd, flags)
        except BlockingIOError:
            blocked = True
            raise

    with lap.dolphin_files(caller, False):
        pid = os.fork()
        if not pid:
            signal.alarm(10)
            try:
                with (
                    patch.object(fcntl, "flock", observe),
                    lap.dolphin_files(caller, True),
                ):
                    pass
            except (lap.ProfileError, BlockingIOError):
                if blocked:
                    os._exit(0)
            finally:
                os._exit(1)
        _, status = os.waitpid(pid, 0)
        require(status == 0, "Removal did not detect the enrollment lock.")


def test_parent_swap(lap, caller, index):
    with lap.dolphin_files(caller, True) as files:
        target = files[index]
        path = Path(target.path)
        parent = path.parent
        moved = parent.with_name(parent.name + ".saved")
        parent.rename(moved)
        try:
            parent.mkdir(mode=0o700)
            path.write_bytes(b"Other file\n")
            try:
                target.publish(target.data + b"\n")
            except (lap.ProfileError, OSError):
                pass
            else:
                raise AssertionError("Publication accepted a different parent.")
            require(path.read_bytes() == b"Other file\n", "Replacement file changed.")
            require(
                (moved / path.name).read_bytes() == target.data,
                "Publication changed the file in the detached directory.",
            )
        finally:
            path.unlink(missing_ok=True)
            parent.rmdir()
            moved.rename(parent)


def test_snapshot(lap, caller, index):
    fired = False
    stage = lap.DolphinFile.stage

    def edit(target, fd, data):
        nonlocal fired
        new = stage(target, fd, data)
        path.write_bytes(edited)
        fired = True
        return new

    try:
        with lap.dolphin_files(caller, True) as files:
            peer = files[index]
            path = Path(peer.path)
            original = peer.data
            edited = b"!" + original[1:]
            target = files[(index + 1) % 3]
            live = Path(target.path)
            before = lap.file_version(live.stat())
            with patch.object(lap.DolphinFile, "stage", edit):
                target.publish(target.data + b"\n")
            raise AssertionError("Publication accepted a stale peer snapshot.")
    except lap.ProfileError:
        if not fired:
            raise
        require(path.read_bytes() == edited, "Publication lost an edit.")
        require(lap.file_version(live.stat()) == before, "Publication changed a file.")
    finally:
        if fired:
            path.write_bytes(original)


def test_stage_failure(lap, caller, index, operation):
    with lap.dolphin_files(caller, True) as files:
        target = files[index]
        path = Path(target.path)
        before = lap.file_version(path.stat())
        entries = set(path.parent.iterdir())
        original = getattr(os, operation)
        stage = lap.DolphinFile.stage
        fired = False

        def fail_stage(target, fd, data):
            def fail(current, *args):
                nonlocal fired
                if current == fd:
                    fired = True
                    raise OSError(errno.EIO, "Injected staging failure")
                return original(current, *args)

            with patch.object(os, operation, fail):
                return stage(target, fd, data)

        with patch.object(lap.DolphinFile, "stage", fail_stage):
            try:
                target.publish(target.data + b"\n")
            except (lap.ProfileError, OSError):
                if not fired:
                    raise
            else:
                raise AssertionError(f"Publication ignored the {operation} failure.")
        require(fired, f"The {operation} fault did not occur.")
        require(
            lap.file_version(path.stat()) == before
            and path.read_bytes() == target.data,
            f"The {operation} failure changed {path}.",
        )
        require(set(path.parent.iterdir()) == entries, "Staging data remains.")


def test_external_save(lap, caller, index, after, delete=False):
    hook = "publish_file" if delete else "exchange_file"
    publish = getattr(lap, hook)
    check = lap.DolphinSnapshot.check
    fired = False
    verified = False

    def save(*args):
        nonlocal fired
        if after:
            publish(*args)
        else:
            path.rename(saved)
        temporary.replace(path)
        fired = True
        if not after:
            publish(*args)

    def observe(snapshot, parent, name, moved=False):
        nonlocal verified
        if fired and moved and snapshot is old:
            verified = True
        return check(snapshot, parent, name, moved)

    try:
        with lap.dolphin_files(caller, True) as files:
            target = files[index]
            old = target.snapshot
            path = Path(target.path)
            original = target.data
            proposed = None if delete else original + b"\n"
            external = original + (
                b"\n<!-- external save -->\n" if index == 2 else b"\n# external save\n"
            )
            entries = set(path.parent.iterdir())
            temporary = path.with_suffix(".external")
            saved = path.with_suffix(".original")
            require(not saved.exists(), "The backup path is in use.")
            with temporary.open("xb") as stream:
                stream.write(external)
            with (
                patch.object(lap, hook, save),
                patch.object(lap.DolphinSnapshot, "check", observe),
            ):
                target.publish(proposed)
    except lap.ProfileError as error:
        if not fired:
            raise
        report = str(error)
    else:
        raise AssertionError("Publication accepted a concurrent save.")
    require(verified, f"Missing displaced file check after {hook}: {report}")
    extra = set(path.parent.iterdir()) - entries
    if not after:
        extra.remove(saved)
    require(len(extra) == 1, "Expected one recovery directory.")
    directory = extra.pop()
    recovery = directory / path.name
    require(stat.S_IMODE(directory.stat().st_mode) == 0o700, "Unsafe recovery mode.")
    require(
        str(path) in report and str(recovery) in report,
        "The diagnostic must identify the live and recovery files.",
    )
    live = external if after else proposed
    require(
        (path.read_bytes() == live if live is not None else not path.exists())
        and recovery.read_bytes() == (original if after else external),
        "Publication lost a concurrent edit or the displaced file.",
    )
    if after:
        recovery.replace(path)
    else:
        saved.replace(path)
        recovery.unlink()
    directory.rmdir()
    require(path.read_bytes() == original, "Recovery lost the original file.")
    require(set(path.parent.iterdir()) == entries, "Recovery left extra files.")


def remove(lap, command, profile):
    output = io.StringIO()
    with (
        patch.object(sys, "argv", [str(SOURCE), command, "remove", profile]),
        redirect_stderr(output),
        redirect_stdout(output),
    ):
        status = lap.entrypoint()
    return status, output.getvalue()


def test_retry(lap, caller, profile):
    with lap.dolphin_files(caller, True) as (config, rules, places):
        originals = rules.data, config.data, places.data
        paths = tuple(Path(item.path) for item in (rules, config, places))
        require(
            paths[0] == paths[1].with_name("linux-agent-profile.conf"),
            "Wrong rules path.",
        )
        clean_places, binding = lap.plan_places(places.data, profile, None, True)
        clean_config, clean_rules, found = lap.plan_config(
            config.data, rules.data, profile, None, True
        )
        require(
            binding and found == binding and clean_rules is None,
            "Expected one profile.",
        )
    clean = clean_rules, clean_config, clean_places
    parent, dedicated, _ = lap.plan_config(clean_config, None, profile, binding, False)
    added, _ = lap.plan_places(clean_places, profile, binding, False)
    enrolled = dedicated, parent, added
    require(originals == enrolled, "Expected SSH and Places enrollment.")
    labels = "SSH rules", "SSH config", "Places"
    publish = lap.DolphinFile.publish

    def snapshot():
        with lap.dolphin_files(caller, True) as (config, rules, places):
            if rules.snapshot:
                require(
                    stat.S_IMODE(rules.snapshot.metadata.st_mode) == 0o600,
                    "Unsafe rules mode.",
                )
            files = rules, config, places
            return tuple(item.data for item in files), tuple(
                lap.file_version(item.snapshot.metadata) if item.snapshot else None
                for item in files
            )

    def update(removing, command="ssh", name=profile, identity=binding):
        if removing:
            return remove(lap, command, profile)
        try:
            lap.update_ssh(caller, name, identity, False)
            if command == "dolphin":
                lap.update_dolphin(caller, name, identity, False)
        except lap.ProfileError as error:
            return 1, str(error)
        return 0, ""

    def interrupt_at(removing, boundary, command="ssh"):
        if command == "ssh":
            order = (1, 0) if removing else (0, 1)
        else:
            order = (2,) if removing else (0, 1, 2)
        before, versions = snapshot()
        desired = clean if removing else enrolled
        goal = tuple(desired[i] if i in order else before[i] for i in range(3))
        calls = []

        def interrupt(target, data):
            index = paths.index(Path(target.path))
            calls.append(index)
            if index == order[boundary]:
                if removing:
                    signal.raise_signal(signal.SIGINT)
                raise OSError(errno.EIO, "Injected enrollment failure")
            return publish(target, data)

        with patch.object(lap.DolphinFile, "publish", interrupt):
            status, report = update(removing, command)
        require(
            status == 1 and tuple(calls) == order[: boundary + 1],
            f"Unexpected publication: {report}",
        )
        done = order[:boundary]
        completed = ", ".join(labels[i] for i in done if command == "ssh") or "none"
        failed = labels[order[boundary]]
        diagnostic = f"Completed: {completed}. Incomplete: {failed}."
        if removing:
            diagnostic += " Operation interrupted"
        require(diagnostic in report, f"Missing partial result: {report}")
        partial, retained = snapshot()
        for i in range(3):
            if i in done:
                require(partial[i] == goal[i], f"Lost completed step: {labels[i]}")
            else:
                require(
                    partial[i] == before[i] and retained[i] == versions[i],
                    f"Early change: {labels[i]}",
                )
        if removing and command == "ssh" and boundary == 1:
            status, report = update(
                False, name="other_profile", identity=(binding[0] + 1, binding[1])
            )
            require(
                status == 1 and "no managed Include" in report,
                f"Unexpected enrollment with orphan rules: {report}",
            )
            require(
                snapshot() == (partial, retained), "Enrollment changed orphan rules."
            )
        status, report = update(removing, command)
        require(status == 0, f"Retry failed: {report}")
        result, final = snapshot()
        require(result == goal, "Retry did not complete all changes.")
        for i in range(3):
            if i in done or i not in order:
                require(final[i] == retained[i], f"Retry rewrote {labels[i]}.")
        status, report = update(removing, command)
        require(
            status == 0 and snapshot() == (result, final), f"Unstable repeat: {report}"
        )

    def complete(removing, command, expected):
        status, report = update(removing, command)
        require(status == 0, f"{command} failed: {report}")
        require(snapshot()[0] == expected, f"Unexpected files after {command}.")

    modes = tuple(stat.S_IMODE(path.stat().st_mode) for path in paths)
    for boundary in range(2):
        interrupt_at(True, boundary)
        interrupt_at(False, boundary)
    interrupt_at(True, 0, "dolphin")
    complete(True, "ssh", clean)
    interrupt_at(False, 2, "dolphin")

    require(
        tuple(stat.S_IMODE(path.stat().st_mode) for path in paths) == modes,
        "Retry changed file modes.",
    )
    for path, data in ((paths[0], dedicated), (paths[1], parent)):
        path.write_bytes(data.replace(BEGIN, BEGIN + b" unknown", 1))
        before = snapshot()
        for removing in (False, True):
            status, report = update(removing)
            require(
                status == 1 and "Incomplete: SSH config validation." in report,
                f"Unexpected result for an unknown SSH marker: {report}",
            )
            require(snapshot() == before, "Marker rejection changed a file.")
        path.write_bytes(data)
    before = snapshot()
    complete(False, "ssh", enrolled)
    require(snapshot() == before, "Repeat SSH setup changed a file.")

    ssh_only = dedicated, parent, clean_places
    places_only = None, clean_config, added
    for index, command, expected in (
        (0, "dolphin", ssh_only),
        (1, "dolphin", ssh_only),
        (2, "ssh", places_only),
    ):
        paths[index].chmod(0o666)
        try:
            version = lap.file_version(paths[index].stat())
            status, report = update(True, command)
            require(status == 0, f"Unrelated unsafe file blocked {command}: {report}")
            require(
                lap.file_version(paths[index].stat()) == version, "Unsafe file changed."
            )
        finally:
            paths[index].chmod(modes[index])
        require(snapshot()[0] == expected, f"{command} removed unrelated data.")
        complete(False, command, enrolled)

    stale, _ = lap.plan_places(
        clean_places, profile, (binding[0] + 1, binding[1]), False
    )
    try:
        paths[2].write_bytes(stale)
        complete(True, "ssh", (None, clean_config, stale))
        stale_version = snapshot()[1][2]
        status, report = update(False, "dolphin")
        require(
            status == 1 and "Completed: none. Incomplete: Places validation." in report,
            f"Unexpected result for a different Places identity: {report}",
        )
        before = snapshot()
        require(
            before[0] == (dedicated, parent, stale) and before[1][2] == stale_version,
            "Places validation lost SSH setup or changed the bookmark.",
        )
        status, report = update(False, "dolphin")
        require(
            status == 1 and snapshot() == before, "An identity conflict changed a file."
        )
        complete(True, "dolphin", ssh_only)
        complete(False, "dolphin", enrolled)
    finally:
        if paths[2].read_bytes() != originals[2]:
            paths[2].write_bytes(originals[2])

    for host in (b"*", b"unrelated.invalid"):
        setting = parent + b"\nHost " + host + b"\n    LogLevel "
        line = setting.count(b"\n") + 1
        for value in (
            b"lap-private-setting",
            b"ERROR lap-private-setting",
            b'"ERROR" lap-private-setting',
        ):
            paths[1].write_bytes(setting + value + b"\n")
            before = snapshot()
            status, report = update(False)
            require(
                status == 1
                and f"~/.ssh/config), line {line} (LogLevel)" in report
                and "lap-private-setting" not in report,
                "Wrong diagnostic for an invalid LogLevel.",
            )
            require(snapshot() == before, "Invalid LogLevel changed a file.")
        paths[1].write_bytes(setting + b"ERROR\r\n")
        before = snapshot()
        status, report = update(False)
        require(status == 0, "Setup rejected the corrected LogLevel.")
        require(snapshot() == before, "Setup rewrote files after LogLevel correction.")

    paths[1].write_bytes(parent + b"\nHost *\n    ProxyJump lap-private-setting\n")
    before = snapshot()
    status, report = update(False)
    parent_lines = parent.count(b"\n")
    require(
        status == 1
        and "Completed: none. Incomplete: SSH config validation." in report
        and f"~/.ssh/config), line {parent_lines + 3} (ProxyJump)" in report
        and "lap-private-setting" not in report,
        "Wrong caller diagnostic with an existing managed prefix.",
    )
    require(snapshot() == before, "Rejected caller policy changed a file.")

    personal = (
        b"\nInclude policy # personal settings\r\n"
        b'  iNcLuDe = "conf.d/*.conf" ~/.ssh/local.conf'
    )
    paths[1].write_bytes(parent + personal)
    before = snapshot()
    status, report = update(False)
    require(
        status == 1
        and "Completed: none. Incomplete: SSH config validation." in report
        and f"line {parent_lines + 2} (Include)" in report,
        f"Unexpected enrollment with personal Includes: {report}",
    )
    require(snapshot() == before, "Rejected enrollment changed a file.")
    status, report = update(True)
    require(status == 0, f"Offline removal with personal Includes failed: {report}")
    require(
        snapshot()[0] == (None, clean_config + personal, added),
        "Removal did not preserve personal Includes.",
    )
    complete(True, "dolphin", (None, clean_config + personal, clean_places))
    paths[1].write_bytes(clean_config)
    complete(False, "ssh", ssh_only)
    complete(False, "dolphin", enrolled)
    require(snapshot()[0] == originals, "The original enrollment was not restored.")


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: dolphin-regressions.py CALLER PROFILE")
    guard = runpy.run_path(str(GUEST / "tests/fixtures/ssh-security-regressions.py"))
    guard["guest_guard"](SOURCE)
    spec = importlib.util.spec_from_file_location("lap", SOURCE)
    lap = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = lap
    spec.loader.exec_module(lap)
    test_dolphin_plans(lap)
    name, profile = sys.argv[1:]
    account = pwd.getpwnam(name)
    require(account.pw_uid and account.pw_gid, "A regular caller is required.")
    with patch.dict(os.environ, SUDO_USER=name, SUDO_UID=str(account.pw_uid)):
        caller = lap.load_caller()
    config_data, rules_data, _ = lap.plan_config(
        None, None, profile, (1002, 1002), False
    )
    test_stock_policy(lap, caller, config_data, rules_data, profile)
    test_closed_stdio(lap, caller, guard["SCRATCH"])

    def worker():
        try:
            os.umask(0o077)
            for key in tuple(os.environ):
                if key.startswith("SUDO_"):
                    del os.environ[key]
            require(
                os.getresuid() == (account.pw_uid,) * 3
                and os.getresgid() == (account.pw_gid,) * 3
                and not os.getgroups(),
                "Incorrect Dolphin worker credentials.",
            )
            try:
                os.fstat(protected.fileno())
            except OSError as error:
                require(error.errno == errno.EBADF, "Cannot check the root descriptor.")
            else:
                raise AssertionError("The worker retained a root descriptor.")
            test_places_acl(lap, caller)
            test_lock(lap, caller)
            for index in range(3):
                test_snapshot(lap, caller, index)
                test_parent_swap(lap, caller, index)
                for operation in ("write", "fsync"):
                    test_stage_failure(lap, caller, index, operation)
                for after in (False, True):
                    test_external_save(lap, caller, index, after)
                    if index != 2:
                        test_external_save(lap, caller, index, after, delete=True)
            test_retry(lap, caller, profile)
        except (lap.ProfileError, OSError):
            raise
        except Exception as error:
            raise lap.ProfileError(f"{type(error).__name__}: {error}") from error
        return b"done"

    with (guard["SCRATCH"] / "guest-token").open("rb") as protected:
        require(lap.run_as(caller, worker) == b"done", "Incomplete Dolphin tests.")


if __name__ == "__main__":
    main()
