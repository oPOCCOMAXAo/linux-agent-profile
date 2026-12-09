#!/usr/bin/python3
import sys
from pathlib import Path

authorization, public_key = map(Path, sys.argv[1:3])
key_type, key_data = public_key.read_bytes().split()[:2]
matches = []
for line in authorization.read_bytes().splitlines():
    fields = line.split()
    for index in range(len(fields) - 1):
        if fields[index : index + 2] == [key_type, key_data]:
            matches.append((fields[:index], fields[index + 2 :]))

if len(matches) != 1:
    sys.exit("FAIL: Expected exactly one authorization for the caller key.")
options, comment = matches[0]
if options != [b'from="127.0.0.1,::1"']:
    sys.exit("FAIL: The managed authorization has incorrect restrictions.")
if "--any-comment" not in sys.argv[3:] and (
    not comment or b"linux-agent-profile" not in b" ".join(comment)
):
    sys.exit("FAIL: The managed authorization has no project comment.")
