#!/usr/bin/env python3
"""Installs the Nim compiler for linux x86-64 from nim-lang.org, after a SHA-256 check.

  python3 tools/install_nim.py [--dest DIR] [--from FILE]

The archive and its hash are pinned below. --from takes an archive that is on the disk already (its
hash is checked all the same). With GITHUB_PATH set (GitHub Actions) the bin directory is added to
the path of the next steps. Standard library only; no shell.
"""

import argparse
import hashlib
import os
import pathlib
import sys
import tarfile
import tempfile
import urllib.request

VERSION = "2.4.0"
URL = f"https://nim-lang.org/download/nim-{VERSION}-linux_x64.tar.xz"
SHA256 = "23c1c83d9031c498a2b3ad0bce153b8905710d04eb5922cf8ebd8f9d12125743"
# nim-lang.org refuses Python's default User-Agent (HTTP 403); a request that names itself is served.
USER_AGENT = "nim-bearssl-ci (+https://github.com/zystem/nim-bearssl)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest", type=pathlib.Path, default=pathlib.Path.home() / ".local" / "nim")
    ap.add_argument("--from", dest="archive", type=pathlib.Path, help="an archive already on the disk")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        archive = args.archive
        if archive is None:
            archive = pathlib.Path(tmp) / "nim.tar.xz"
            req = urllib.request.Request(URL, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp, open(archive, "wb") as f:
                while chunk := resp.read(1 << 20):
                    f.write(chunk)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != SHA256:
            sys.exit(f"install_nim.py: SHA-256 of {archive} is {digest}, expected {SHA256}")
        args.dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive) as tar:
            tar.extractall(args.dest, filter="data")

    bin_dir = args.dest / f"nim-{VERSION}" / "bin"
    if not (bin_dir / "nim").is_file():
        sys.exit(f"install_nim.py: {bin_dir / 'nim'} is missing after the unpack")
    print(f"Nim {VERSION} installed in {bin_dir}")
    github_path = os.environ.get("GITHUB_PATH")
    if github_path:
        with open(github_path, "a", encoding="utf-8") as f:
            f.write(f"{bin_dir}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
