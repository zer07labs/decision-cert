#!/usr/bin/env python3
"""Refuse tracked plan and log files (CI job `no-plan-files`): `scripts/no_plan_files.py [repository]`.

This repository holds the specs, the code and their docs. A build plan, a progress or decision log, or a hand-off note
is working material and is kept elsewhere. Exit 0: none. Exit 1: some, listed. Exit 2: nothing could be checked."""

import re
import subprocess
import sys

PLAN = re.compile(
    r"^((docs/)?(external-)?plans(-archive)?/|docs/exec-plans/|docs/history/)"
    r"|(^|/)(PROGRESS|ASSUMPTIONS|DEFERRED|CHARTER|DECISIONS|HANDOFF[^/]*)\.md$"
)
SKIP = re.compile(r"(^|/)(node_modules|target|\.git|\.next|\.venv)/")


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    ls = subprocess.run(["git", "-C", root, "ls-files", "-z", "--full-name", ":/"], capture_output=True)
    files = [f for f in ls.stdout.decode("utf-8", "surrogateescape").split("\0") if f]
    if ls.returncode != 0 or not files:
        print("no tracked files to check:", ls.stderr.decode(errors="replace"), file=sys.stderr)
        return 2
    bad = [f for f in files if PLAN.search(f) and not SKIP.search(f)]
    for f in bad:
        print(f"plan or log file: {f!r}")
    if bad:
        print("Plans and logs are not kept in this repository. Remove the file; put what a reader of the specs or")
        print("a user of the packages needs in docs/ (for a format's reasons: docs/design/format-choices.md).")
        return 1
    print(f"{len(files)} files, none is a plan or log file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
