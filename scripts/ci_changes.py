#!/usr/bin/env python3
"""The `changes` job of ci.yml: does this pull request need the build jobs? A change to documents alone does not.

    python3 scripts/ci_changes.py         print `build=true` or `build=false` (and append it to $GITHUB_OUTPUT)
    python3 scripts/ci_changes.py lock    make the documents that no build reads unreadable

`build=false` only for a pull request in which every changed file is a `docs/**/*.md` that was edited or added and is
not in READS. Everything else is `build=true`: another path, a removed or renamed document, another event (main is never
filtered), an empty list, an error. If this script fails, the build jobs run too: ci.yml skips them on `false` alone.

READS lists the documents that a build job reads. Each build job runs `lock` right after its checkout, so a job that
starts to read an unlisted document fails in the pull request that adds the read. Then add the document to READS.
What `lock` can't see: a job that looks only at the names of the documents, or one that ignores a failed read.

scripts/test_ci_changes.py holds these rules and the wiring in ci.yml."""

import os
import subprocess
import sys
from pathlib import Path

READS: frozenset[str] = frozenset()


def git(*args: str) -> list[str]:
    """The NUL-separated output of a git command."""
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, text=True).stdout.split("\0")[:-1]


def needs_build() -> tuple[bool, str]:
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    if event != "pull_request":
        return True, f"event {event!r} is not filtered"
    # HEAD is the merge of the pull request into its base, so HEAD^1..HEAD is what the pull request changes.
    subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD^2"], check=True, stdout=subprocess.DEVNULL)
    fields = git("diff", "--raw", "--no-renames", "-z", "HEAD^1", "HEAD")
    if not fields:
        return True, "no changed file"
    for meta, path in zip(fields[::2], fields[1::2], strict=True):
        _, mode, _, _, status = meta.split()
        document = path.startswith("docs/") and path.endswith(".md")
        if not document or path in READS or status not in ("A", "M") or mode != "100644":
            return True, f"{status} {path!r}"
    return False, f"{len(fields) // 2} documents that no build reads"


def lock() -> None:
    os.chdir(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    documents = {p for p in git("ls-files", "-z", "docs") if p.endswith(".md")}
    if not documents or READS - documents:
        sys.exit(f"no documents to lock, or READS lists one that does not exist: {sorted(READS - documents)}")
    for p in sorted(documents - READS):
        Path(p).chmod(0)
        try:
            Path(p).read_bytes()
        except PermissionError:
            continue
        sys.exit(f"{p} can still be read, so this check would find nothing")
    print(f"{len(documents - READS)} documents locked, {len(READS)} readable")


def main() -> None:
    if sys.argv[1:] == ["lock"]:
        return lock()
    if sys.argv[1:]:
        sys.exit(__doc__)
    try:
        build, why = needs_build()
    except Exception as e:
        build, why = True, f"::warning::could not judge the change, so everything runs: {e!r}"
    print(f"{why}\nbuild={str(build).lower()}")
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as f:
            f.write(f"build={str(build).lower()}\n")


if __name__ == "__main__":
    main()
