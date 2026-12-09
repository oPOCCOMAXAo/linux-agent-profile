#!/usr/bin/python3
import sys

for filename in sys.argv[1:]:
    with open(filename, "rb") as source:
        compile(source.read(), filename, "exec")
