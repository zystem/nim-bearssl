"""Runs `nimble test_dudect` for HOURS hours (env, a number; fractions allowed).

The seconds go to the Nim task through DUDECT_SECONDS; the task and tests/ct/dudect.nim report the
time that really ran. A script, so that the workflow step calls one program and the hours are
checked (never an empty or negative value).
"""

import os
import subprocess
import sys


def main() -> int:
    raw = os.environ.get("HOURS", "")
    try:
        hours = float(raw)
    except ValueError:
        print(f"HOURS is not a number: {raw!r}", file=sys.stderr)
        return 2
    if not 0 < hours <= 5.5:
        print(f"HOURS must be above 0 and at most 5.5 (a GitHub-hosted job ends after 6 hours), got {hours}", file=sys.stderr)
        return 2
    env = dict(os.environ, DUDECT_SECONDS=str(int(hours * 3600)))
    return subprocess.run(["nimble", "--useSystemNim", "test_dudect"], env=env, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
