#!/usr/bin/env python3
"""Checks the Developer Certificate of Origin sign-off of the commits of a pull request.

Usage: check_dco.py BASE HEAD [--junit FILE]

Every non-merge commit in BASE..HEAD must carry a `Signed-off-by: Name <email>` line (what
`git commit -s` adds) whose name and email are the author's or the committer's. A commit whose
author is a bot account (a name ending in `[bot]`, such as dependabot) is exempt, as in the DCO
app: nobody can certify for a bot. The verdict is the exit code (1 on any failure); the result is
also written as JUnit XML (one test case per commit) when --junit is given.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

SIGNOFF = re.compile(r"^Signed-off-by:[ \t]*(.+?)[ \t]*<([^<>\s]+)>[ \t]*$", re.MULTILINE | re.IGNORECASE)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def commits(base: str, head: str) -> list[str]:
    out = git("rev-list", "--no-merges", f"{base}..{head}", "--")
    return out.split()  # object names: hex only, no spaces


def judge(author: str, author_email: str, committer: str, committer_email: str, body: str):
    """Returns (status, reason); status is 'ok', 'exempt' or 'fail'."""
    if author.endswith("[bot]"):
        return "exempt", "author is a bot account"
    signers = {(n.strip().lower(), e.strip().lower()) for n, e in SIGNOFF.findall(body)}
    if not signers:
        return "fail", "no Signed-off-by line (add it with `git commit -s`)"
    ids = {(author.lower(), author_email.lower()), (committer.lower(), committer_email.lower())}
    if signers & ids:
        return "ok", "signed off"
    return "fail", "Signed-off-by does not match the author or the committer"


def inspect(commit: str):
    fields = git("show", "-s", "-z", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", commit, "--").split("\0")
    author, aemail, committer, cemail = fields[:4]
    body = "\0".join(fields[4:])
    return judge(author, aemail, committer, cemail, body)


def write_junit(path: Path, results: list[tuple[str, str, str]]) -> None:
    fails = sum(1 for _, s, _ in results if s == "fail")
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", name="dco", tests=str(len(results)), failures=str(fails))
    for commit, status, reason in results:
        case = ET.SubElement(suite, "testcase", classname="dco", name=commit)
        if status == "fail":
            ET.SubElement(case, "failure", message=reason)
        elif status == "exempt":
            ET.SubElement(case, "system-out").text = reason
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base")
    ap.add_argument("head")
    ap.add_argument("--junit", type=Path)
    args = ap.parse_args()
    results = []
    for c in commits(args.base, args.head):
        status, reason = inspect(c)
        results.append((c, status, reason))
        print(f"{c[:12]} {status}: {reason}")
    if not results:
        print("no commits to check")
    if args.junit:
        write_junit(args.junit, results)
    failed = [r for r in results if r[1] == "fail"]
    print(f"{len(results)} commit(s), {len(failed)} without a valid sign-off")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
