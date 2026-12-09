#!/usr/bin/python3
import os
import socket
import sys
import time
from pathlib import Path

scratch = Path("/run/linux-agent-profile-tests")
if (
    not Path("/.dockerenv").is_file()
    or not os.environ.get("LAP_TEST_TOKEN")
    or not (scratch / "guest-token").is_file()
    or (scratch / "guest-token").read_text().strip() != os.environ["LAP_TEST_TOKEN"]
):
    sys.exit("FAIL: The disposable guest guard is absent.")

deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 22), timeout=0.2) as connection:
            if connection.recv(255).startswith(b"SSH-2.0-"):
                break
    except OSError:
        pass
    time.sleep(0.05)
else:
    sys.exit("FAIL: No SSH banner on the guest loopback.")
