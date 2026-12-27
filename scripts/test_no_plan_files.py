#!/usr/bin/env python3
"""Tests of the `no-plan-files` CI job: each case is a throwaway git repository with one more file in it."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name("no_plan_files.py")

REFUSED = [
    "DECISIONS.md",
    "docs/DECISIONS.md",
    "PROGRESS.md",
    "python/ASSUMPTIONS.md",
    "DEFERRED.md",
    "CHARTER.md",
    "HANDOFF.md",
    "docs/HANDOFF-2026-12.md",
    "plans/next.md",
    "plans/data.json",
    "plans/ü \n.md",
    "docs/plans/next.md",
    "external-plans/next.md",
    "plans-archive/old.md",
    "docs/exec-plans/next.md",
    "docs/history/old.md",
]
ACCEPTED = [
    "README.md",
    "docs/format-choices.md",
    "docs/planning.md",
    "docs/PROGRESS.md.txt",
    "rust/src/plans.rs",
    "node_modules/x/DECISIONS.md",
    "rust/target/x/PROGRESS.md",
    "python/.venv/x/PROGRESS.md",
]


def run(*files: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["git", "init", "-q", d], check=True)
        for f in files:
            p = Path(d, f)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n")
        subprocess.run(["git", "-C", d, "add", "-Af"], check=True)
        return subprocess.run([sys.executable, str(CHECK), d], capture_output=True, text=True)


class NoPlanFiles(unittest.TestCase):
    def test_a_plan_or_log_file_is_refused(self) -> None:
        for f in REFUSED:
            with self.subTest(f):
                r = run("README.md", f)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(repr(f), r.stdout)

    def test_other_files_pass(self) -> None:
        r = run(*ACCEPTED)
        self.assertEqual((r.returncode, r.stdout), (0, f"{len(ACCEPTED)} files, none is a plan or log file\n"), r.stderr)

    def test_nothing_to_check_is_an_error(self) -> None:
        r = run()
        self.assertEqual(r.returncode, 2)
        self.assertIn("no tracked files to check", r.stderr)

    def test_a_folder_that_is_no_repository_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(CHECK), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a git repository", r.stderr)


if __name__ == "__main__":
    unittest.main()
