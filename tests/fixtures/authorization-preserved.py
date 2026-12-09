#!/usr/bin/python3
import sys
from pathlib import Path

before, after, public_key = map(Path, sys.argv[1:])
key_type, key_data = public_key.read_bytes().split()[:2]
unrelated = []
for line in after.read_bytes().splitlines(keepends=True):
    fields = line.split()
    if not any(
        fields[index : index + 2] == [key_type, key_data]
        for index in range(len(fields) - 1)
    ):
        unrelated.append(line)
if b"".join(unrelated) != before.read_bytes():
    sys.exit(
        "FAIL: Setup changed unrelated keys, comments, blank lines, or the final newline."
    )
