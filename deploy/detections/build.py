#!/usr/bin/env python3
"""Writes install-filescan.yml: the playbook with filescan.py inside it, because a
playbook stored in Provenance is a single file. Run it after changing either."""
import os
here = os.path.dirname(os.path.abspath(__file__))
def read(n):
    with open(os.path.join(here, n)) as f:
        return f.read()
code = "\n".join(("          " + l) if l else "" for l in read("filescan.py").rstrip("\n").split("\n"))
with open(os.path.join(here, "install-filescan.yml"), "w") as f:
    f.write(read("install-filescan.yml.in").replace("@@FILESCAN@@", code))
