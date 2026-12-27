#!/usr/bin/env python3
"""Tests of scripts/ci_changes.py, and of how .github/workflows/ci.yml uses it.

Each case is a throwaway git repository whose HEAD is a merge commit, as in a pull request's run."""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILTER = ROOT / "scripts/ci_changes.py"
CI = (ROOT / ".github/workflows/ci.yml").read_text()
# Jobs that take seconds and check the documents themselves, or need no build. Any other job is a build job.
ALWAYS = {"changes", "wording", "no-plan-files", "fixtures", "golden-local"}
BUILD_IF = (
    "if: ${{ !cancelled() && needs.changes.outputs.build != 'false' && "
    "(github.event_name != 'pull_request' || !github.event.pull_request.draft) }}"
)
BASE = {"docs/a.md": "a\n", "docs/design/b.md": "b\n", "docs/read.md": "r\n", "rust/lib.rs": "x\n", "README.md": "x\n"}


def git(d: str, *args: str) -> None:
    who = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")
    subprocess.run(["git", "-C", d, *who, *args], check=True, capture_output=True)


def write(d: str, files: dict[str, str | None]) -> None:
    for name, text in files.items():
        p = Path(d, name)
        if text is None:
            p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
    git(d, "add", "-A")


def run(d: str, *args: str, reads: str = "", **env: str) -> subprocess.CompletedProcess[str]:
    """The filter as CI runs it; `reads` stands in for the READS list."""
    code = FILTER.read_text()
    if reads:
        code, n = re.subn(r"(?m)^READS: .*$", f"READS = frozenset({{{reads!r}}})", code)
        assert n == 1, "one READS line"
    keep = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
    return subprocess.run(
        [sys.executable, "-", *args], input=code, cwd=d, env=keep | env, capture_output=True, text=True
    )


def build(change: dict[str, str | None], *, event: str = "pull_request", merge: bool = True, reads: str = "") -> str:
    """The `build=` line for a pull request with this change, while main moved on in code."""
    with tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q", "-b", "main")
        write(d, BASE)
        git(d, "commit", "-qm", "base")
        git(d, "switch", "-qc", "pr")
        write(d, change)
        git(d, "commit", "-qm", "change", "--allow-empty")
        if merge:
            git(d, "switch", "-q", "main")
            write(d, {"rust/other.rs": "main moved\n"})
            git(d, "commit", "-qm", "main moved")
            git(d, "merge", "-q", "--no-ff", "-m", "merge", "pr")
        r = run(d, reads=reads, GITHUB_EVENT_NAME=event, GITHUB_OUTPUT=str(Path(d, "out")))
        assert r.returncode == 0, r.stderr
        return Path(d, "out").read_text()


class Filter(unittest.TestCase):
    def test_docs_only(self) -> None:
        """OPS-1 docs-only: a pull request that only edits or adds docs/**/*.md starts no build"""
        for change in ({"docs/a.md": "2\n"}, {"docs/design/b.md": "2\n"}, {"docs/a.md": "2\n", "docs/x/new ü.md": "n\n"}):
            with self.subTest(sorted(change)):
                self.assertEqual(build(change), "build=false\n")

    def test_anything_else_builds(self) -> None:
        for path in (
            "rust/lib.rs", "README.md", "CHANGELOG.md", "spec/ERRATA.md", "fixtures/README.md", "scripts/ci_changes.py",
            ".github/workflows/ci.yml", "docs/data.json", "docs/a.md.py", "docsx/a.md", "python/docs/a.md", "new/unknown",
        ):  # fmt: skip
            with self.subTest(path):
                self.assertEqual(build({path: "2\n"}), "build=true\n")
                self.assertEqual(build({path: "2\n", "docs/a.md": "2\n"}), "build=true\n")

    def test_a_document_that_a_build_reads_builds(self) -> None:
        self.assertEqual(build({"docs/read.md": "2\n"}, reads="docs/read.md"), "build=true\n")
        self.assertEqual(build({"docs/a.md": "2\n"}, reads="docs/read.md"), "build=false\n")

    def test_a_removed_or_renamed_document_builds(self) -> None:
        self.assertEqual(build({"docs/a.md": None}), "build=true\n")
        self.assertEqual(build({"docs/a.md": None, "docs/c.md": "a\n"}), "build=true\n")

    def test_a_link_or_an_executable_document_builds(self) -> None:
        for how in ("link", "executable"):
            with self.subTest(how), tempfile.TemporaryDirectory() as d:
                git(d, "init", "-q", "-b", "main")
                write(d, BASE)
                git(d, "commit", "-qm", "base")
                git(d, "switch", "-qc", "pr")
                if how == "link":
                    Path(d, "docs/new.md").symlink_to("../rust/lib.rs")
                else:
                    Path(d, "docs/a.md").chmod(0o755)
                git(d, "add", "-A")
                git(d, "commit", "-qm", how)
                git(d, "switch", "-q", "main")
                git(d, "merge", "-q", "--no-ff", "-m", "merge", "pr")
                r = run(d, GITHUB_EVENT_NAME="pull_request")
                self.assertEqual(r.stdout.splitlines()[-1], "build=true", r.stdout)

    def test_what_it_cannot_judge_builds(self) -> None:
        self.assertEqual(build({}), "build=true\n", "an empty list")
        self.assertEqual(build({"docs/a.md": "2\n"}, merge=False), "build=true\n", "HEAD is no merge commit")
        with tempfile.TemporaryDirectory() as d:
            r = run(d, GITHUB_EVENT_NAME="pull_request")
            self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, "build=true"), "no repository")
            self.assertTrue(r.stdout.startswith("::warning::"), r.stdout)

    def test_only_a_pull_request_is_filtered(self) -> None:
        for event in ("push", "workflow_dispatch", "merge_group", ""):
            with self.subTest(event):
                self.assertEqual(build({"docs/a.md": "2\n"}, event=event), "build=true\n")


class Lock(unittest.TestCase):
    def test_an_unlisted_document_cannot_be_read_and_a_listed_one_can(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            git(d, "init", "-q")
            write(d, BASE)
            r = run(str(Path(d, "rust")), "lock", reads="docs/read.md")  # some jobs start in a subfolder
            self.assertEqual(r.returncode, 0, r.stderr)
            for name in ("docs/a.md", "docs/design/b.md"):
                with self.assertRaises(PermissionError):
                    Path(d, name).read_text()
            for name in ("docs/read.md", "README.md", "rust/lib.rs"):
                self.assertTrue(Path(d, name).read_text())

    def test_a_listed_document_that_is_gone_or_nothing_to_lock_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            git(d, "init", "-q")
            self.assertNotEqual(run(d, "lock").returncode, 0)
            write(d, BASE)
            self.assertNotEqual(run(d, "lock", reads="docs/gone.md").returncode, 0)


class Workflow(unittest.TestCase):
    parts = re.split(r"(?m)^  ([\w-]+):\n", CI.split("\njobs:\n", 1)[1])
    jobs = dict(zip(parts[1::2], parts[2::2], strict=True))

    def test_every_build_job_waits_for_the_filter_and_runs_when_it_fails(self) -> None:
        self.assertLessEqual(ALWAYS | {"rust", "python"}, set(self.jobs))
        for name in set(self.jobs) - ALWAYS:
            with self.subTest(name):
                lines = [x.strip() for x in self.jobs[name].splitlines()]
                self.assertIn("needs: changes", lines)
                self.assertIn(BUILD_IF, lines)

    def test_every_build_job_locks_the_documents_right_after_its_checkout(self) -> None:
        for name in set(self.jobs) - ALWAYS:
            with self.subTest(name):
                self.assertRegex(
                    self.jobs[name],
                    r"    steps:\n      - uses: actions/checkout@\S+\n"
                    r"      - run: python3 \"\$GITHUB_WORKSPACE/scripts/ci_changes\.py\" lock\n",
                )

    def test_the_other_jobs_never_wait_for_the_filter(self) -> None:
        for name in ALWAYS:
            with self.subTest(name):
                self.assertNotRegex(self.jobs[name], r"(?m)^    (needs|if):")

    def test_the_filter_sees_the_merge_commit_and_runs_after_its_test(self) -> None:
        job = self.jobs["changes"]
        self.assertIn("build: ${{ steps.filter.outputs.build }}", job)
        self.assertIn("fetch-depth: 2", job)
        step = "      - id: filter\n        run: python3 scripts/ci_changes.py\n"
        self.assertLess(job.index("scripts/test_ci_changes.py"), job.index(step))


if __name__ == "__main__":
    unittest.main()
