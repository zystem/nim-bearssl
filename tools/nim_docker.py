"""Runs a CI task of this project inside the Nim image of zystem/nim-pkg.

    python3 -I tools/nim_docker.py coverage|timecop|dudect

The image is the FROM line of .github/nim/Dockerfile (one place, by digest; Renovate updates it).
The script builds that file and runs itself inside the image with the same task (`--inside`), so
the Nim that a job uses never comes from nim-lang.org or the distribution. The programs run with
an argument list, never through a shell. dudect takes HOURS from the environment, as
.github/scripts/run_dudect.py does.
"""

import argparse
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / ".github" / "nim" / "Dockerfile"
TAG = "nim-bearssl-ci:local"
DEPS = ["nimble", "--useSystemNim", "install", "-y", "--depsOnly"]
TASKS = {
    "coverage": ["python3", "-I", "tools/coverage.py", "--threshold", "80", "--junit", "build/junit/coverage.xml"],
    "timecop": ["nimble", "--useSystemNim", "test_timecop"],
    "dudect": ["python3", "-I", ".github/scripts/run_dudect.py"],
}


def image_line() -> str:
    lines = [ln.strip() for ln in DOCKERFILE.read_text().splitlines() if ln.startswith("FROM ")]
    if len(lines) != 1 or "@sha256:" not in lines[0] or "ghcr.io/zystem/nim:" not in lines[0]:
        sys.exit(f"{DOCKERFILE} must have exactly one FROM ghcr.io/zystem/nim:<version>-alpine@sha256:<digest>")
    return lines[0]


def inside(task: str) -> int:
    for cmd in (DEPS, TASKS[task]):
        print("+", " ".join(cmd), flush=True)
        code = subprocess.run(cmd, check=False).returncode
        if code != 0:
            return code
    return 0


def outside(task: str) -> int:
    print(image_line(), flush=True)
    build = ["docker", "build", "--quiet", "-f", str(DOCKERFILE), "-t", TAG, str(DOCKERFILE.parent)]
    if subprocess.run(build, check=False).returncode != 0:
        return 1
    env = ["-e", "HOME=/tmp/home"]
    if "HOURS" in os.environ:
        env += ["-e", f"HOURS={os.environ['HOURS']}"]
    run = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", *env,
           "-v", f"{ROOT}:/app", "-w", "/app", TAG,
           "python3", "-I", "tools/nim_docker.py", "--inside", task]
    return subprocess.run(run, check=False).returncode


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("task", choices=sorted(TASKS))
    ap.add_argument("--inside", action="store_true", help="run the task here (used inside the image)")
    args = ap.parse_args()
    return inside(args.task) if args.inside else outside(args.task)


if __name__ == "__main__":
    sys.exit(main())
