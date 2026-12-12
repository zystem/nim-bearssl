#!/usr/bin/env python3
"""The scheduled macOS run of the latest release (.github/workflows/macos.yml).

  macos_release.py pick    which ref to build; writes ref, sha, tag, skip to $GITHUB_OUTPUT
  macos_release.py report  after the build: a commit status on a pass, an issue on a failure

A release that has the commit status "macOS build" = success is not built again. A build that
did not run (no runner: cancelled or skipped) does nothing; the next try is in 1 hour.
A run started by hand with a release tag (RELEASE) builds that release, whatever its statuses.

Environment: GH_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL (default https://api.github.com),
GITHUB_OUTPUT, RELEASE (optional) (pick); RESULT, TAG, SHA, RUN_URL (report).
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

CONTEXT = "macOS build"


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit(f"macos_release.py: {name} is not set")
    return value


def api(method: str, path: str, body: dict | None = None):
    """One call of the GitHub REST API; None on 404."""
    url = os.environ.get("GITHUB_API_URL", "https://api.github.com") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + env("GH_TOKEN"),
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "macos-release-check",
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        sys.exit(f"macos_release.py: {method} {path}: HTTP {e.code}: {e.read()[:500]!r}")


def output(**values: str) -> None:
    with open(env("GITHUB_OUTPUT"), "a", encoding="utf-8") as f:
        for k, v in values.items():
            f.write(f"{k}={v}\n")


def pick_given(repo: str, tag: str) -> None:
    """A release named by hand (workflow_dispatch): built even if it has a pass already."""
    if api("GET", f"/repos/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}") is None:
        sys.exit(f"macos_release.py: {tag} is not a release of {repo}")
    commit = api("GET", f"/repos/{repo}/commits/{urllib.parse.quote(tag, safe='')}")
    print(f"release {tag} ({commit['sha']}) is built because it was asked for")
    output(ref=tag, sha=commit["sha"], tag=tag, skip="false")


def pick() -> None:
    repo = env("GITHUB_REPOSITORY")
    given = os.environ.get("RELEASE", "").strip()
    if given:
        pick_given(repo, given)
        return
    release = api("GET", f"/repos/{repo}/releases/latest")
    if release is None:
        print("no release yet: nothing to build")
        output(ref="", sha="", tag="", skip="true")
        return
    tag = release["tag_name"]
    sha = api("GET", f"/repos/{repo}/commits/{urllib.parse.quote(tag, safe='')}")["sha"]
    statuses = api("GET", f"/repos/{repo}/commits/{sha}/statuses?per_page=100") or []
    passed = [s for s in statuses if s["context"] == CONTEXT and s["state"] == "success"]
    print(f"latest release {tag} ({sha}); passing macOS runs recorded: {len(passed)}")
    output(ref=tag, sha=sha, tag=tag, skip="true" if passed else "false")


def open_issue(repo: str, title: str) -> int | None:
    page = 1
    while True:
        issues = api("GET", f"/repos/{repo}/issues?state=open&per_page=100&page={page}") or []
        for issue in issues:
            if issue["title"] == title and "pull_request" not in issue:
                return issue["number"]
        if len(issues) < 100:
            return None
        page += 1


def report() -> None:
    repo = env("GITHUB_REPOSITORY")
    result, tag, sha, run_url = env("RESULT"), env("TAG"), env("SHA"), env("RUN_URL")
    if result == "success":
        api("POST", f"/repos/{repo}/statuses/{sha}", {
            "state": "success", "context": CONTEXT, "target_url": run_url,
            "description": f"{tag} built and tested on macOS (Apple silicon)",
        })
        print(f"{tag} passed on macOS; not built again")
    elif result == "failure":
        title = f"macOS build of {tag} failed"
        number = open_issue(repo, title)
        if number is not None:
            print(f"issue #{number} is open already")
        else:
            issue = api("POST", f"/repos/{repo}/issues", {
                "title": title,
                "body": f"`nimble test_asan` or `nimble test` of {tag} failed on macOS "
                        f"(Apple silicon): {run_url}. The run is repeated every hour "
                        "until one passes.",
            })
            print(f"opened issue #{issue['number']}")
        sys.exit(1)
    else:
        print(f"the macOS job ended as '{result}' (no runner, most likely): "
              "the next try is in 1 hour")


if __name__ == "__main__":
    commands = {"pick": pick, "report": report}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit("usage: macos_release.py pick|report")
    commands[sys.argv[1]]()
