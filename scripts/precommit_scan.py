#!/usr/bin/env python3
"""Blocks commits containing credentials. Install:
   printf '#!/bin/sh\nexec python3 scripts/precommit_scan.py\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit"""
import os, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ztag_dlp.detectors import Classification, Inspector

def git(*a):
    return subprocess.run(["git", *a], capture_output=True, check=True).stdout

bad = []
for name in git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0"):
    if not name:
        continue
    if os.path.basename(name).startswith(".env") and not name.endswith(".env.example"):
        bad.append((name, "env file"))
        continue
    text = git("show", f":{name}").decode("utf-8", "replace")
    # the detector source contains its own patterns
    if name.endswith("ztag_dlp/detectors.py"):
        continue
    text = text.replace("=replace-me", "=")   # documented placeholder
    bad += [(name, f.category) for f in Inspector().scan(text, name) if f.level == Classification.CRITICAL]
for name, category in sorted(set(bad)):
    print(f"BLOCKED: {category} in {name}. If it was ever pushed or shared, rotate it.")
sys.exit(1 if bad else 0)
