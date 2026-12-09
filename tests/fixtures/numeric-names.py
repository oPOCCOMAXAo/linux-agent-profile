#!/usr/bin/python3
import os
import sys
from pathlib import Path

scratch = Path("/run/linux-agent-profile-tests")
if (
    not Path("/.dockerenv").is_file()
    or not os.environ.get("LAP_TEST_TOKEN")
    or not (scratch / "guest-token").is_file()
    or (scratch / "guest-token").read_text().strip() != os.environ["LAP_TEST_TOKEN"]
):
    sys.exit("FAIL: The disposable guest guard is absent.")

# Account tools reject these names, but local account files can contain them.
fixtures = {
    "passwd": [
        "0:x:47020:47021:Numeric fixture:/nonexistent:/usr/sbin/nologin\n",
        "47010:x:47022:47023:Numeric fixture:/nonexistent:/usr/sbin/nologin\n",
    ],
    "group": ["0:x:47021:\n", "47011:x:47023:\n"],
    "shadow": ["0:!:20000:0:99999:7:::\n", "47010:!:20000:0:99999:7:::\n"],
    "gshadow": ["0:!::\n", "47011:!::\n"],
}
if sys.argv[1:] not in (["add"], ["remove"]):
    sys.exit("FAIL: Invalid numeric fixture command.")

replacement = {}
for database, entries in fixtures.items():
    path = Path("/etc") / database
    lines = path.read_text().splitlines(keepends=True)
    names = {entry.split(":")[0] for entry in entries}
    if sys.argv[1] == "add":
        if any(line.split(":")[0] in names for line in lines):
            sys.exit("FAIL: A numeric fixture name is already in use.")
        if database in ("passwd", "group"):
            ids = {entry.split(":")[2] for entry in entries}
            if any(line.split(":")[2] in ids for line in lines):
                sys.exit("FAIL: A numeric fixture ID is already in use.")
        replacement[path] = "".join(lines + entries)
    else:
        if any(entry not in lines for entry in entries):
            sys.exit("FAIL: A numeric fixture changed.")
        replacement[path] = "".join(line for line in lines if line not in entries)

for path, content in replacement.items():
    path.write_text(content)
