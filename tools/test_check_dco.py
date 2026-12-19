#!/usr/bin/env python3
"""Tests of check_dco.py: a throw-away git repository, results read from the JUnit XML."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

TOOL = Path(__file__).resolve().parent / "check_dco.py"


def git(cwd, *args, env=None):
    e = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    e.update(env or {})
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=e).stdout.strip()


class DcoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        self.n = 0
        self.base = self.commit("base", "Base Person", "base@example.org")

    def commit(self, msg, name, email, committer=None):
        self.n += 1
        (self.repo / f"f{self.n}").write_text(str(self.n))
        git(self.repo, "add", "--", ".")
        cn, ce = committer or (name, email)
        env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": cn, "GIT_COMMITTER_EMAIL": ce}
        git(self.repo, "commit", "-q", "-m", msg, env=env)
        return git(self.repo, "rev-parse", "HEAD")

    def run_tool(self):
        xml = Path(self.tmp.name) / "dco.xml"
        head = git(self.repo, "rev-parse", "HEAD")
        p = subprocess.run([sys.executable, "-I", str(TOOL), self.base, head, "--junit", str(xml)],
                           cwd=self.repo, capture_output=True, text=True)
        root = ET.parse(xml).getroot()
        cases = root.findall("./testsuite/testcase")
        failed = [c.get("name") for c in cases if c.find("failure") is not None]
        return p.returncode, len(cases), failed

    def test_signed_commit_passes(self):
        self.commit("x\n\nSigned-off-by: A B <a@example.org>", "A B", "a@example.org")
        self.assertEqual(self.run_tool(), (0, 1, []))

    def test_unsigned_commit_fails(self):
        c = self.commit("x", "A B", "a@example.org")
        self.assertEqual(self.run_tool(), (1, 1, [c]))

    def test_signoff_of_someone_else_fails(self):
        c = self.commit("x\n\nSigned-off-by: Other <o@example.org>", "A B", "a@example.org")
        self.assertEqual(self.run_tool(), (1, 1, [c]))

    def test_committer_signoff_passes(self):
        self.commit("x\n\nSigned-off-by: C D <c@example.org>", "A B", "a@example.org", ("C D", "c@example.org"))
        self.assertEqual(self.run_tool(), (0, 1, []))

    def test_bot_is_exempt(self):
        self.commit("bump", "dependabot[bot]", "1+dependabot[bot]@users.noreply.github.com")
        self.assertEqual(self.run_tool(), (0, 1, []))

    def test_one_bad_commit_among_good_ones_fails(self):
        self.commit("x\n\nSigned-off-by: A B <a@example.org>", "A B", "a@example.org")
        bad = self.commit("y", "A B", "a@example.org")
        self.assertEqual(self.run_tool(), (1, 2, [bad]))

    def test_no_commits_passes(self):
        self.assertEqual(self.run_tool(), (0, 0, []))


if __name__ == "__main__":
    unittest.main()
