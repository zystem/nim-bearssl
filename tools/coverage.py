#!/usr/bin/env python3
"""Statement coverage of the Nim wrapper code (bearssl/*.nim, not bearssl/abi and not the C sources).

Usage: coverage.py [--threshold PERCENT] [--junit FILE] [--workdir DIR]

Builds tests/test_all.nim with gcc and `--coverage`, runs it, reads the counters with
`gcov --json-format`, and maps the C lines of the generated code back to the .nim files (Nim writes
#line directives). Only files of bearssl/ outside abi/ and csources/ count: they hold the
statements that this project writes; bearssl/abi is declarations made by regenerate.py, and the C
code of BearSSL is another project's. A file with no executable statement (re-exports, importc
declarations) has nothing to count and is listed as such.

The verdict is the exit code (1 below the threshold, or when the tests fail) and the JUnit XML:
one case for each file and one for the total. The mapping of C lines to Nim lines is the one gcov
gives; a line of a template or a generic is counted at its use, so the number is a measure, not an
exact count of Nim statements.
"""
import argparse
import collections
import json
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent


def run(args, **kw):
    return subprocess.run(args, check=False, **kw)


def build_and_test(work: Path) -> int:
    nimcache = work / "nimcache"
    cmd = ["nim", "c", "--cc:gcc", "--mm:orc", "-d:release", "--lineDir:on", "--passC:--coverage",
           "--passL:--coverage", "--skipParentCfg", "--skipUserCfg", "--verbosity:0", f"--outdir:{work}",
           f"--nimcache:{nimcache}", "-r", "tests/test_all.nim"]
    return run(cmd, cwd=ROOT).returncode


def counters(nimcache: Path) -> dict:
    lines = collections.defaultdict(dict)
    for gcda in sorted(nimcache.glob("*.gcda")):
        p = run(["gcov", "--json-format", "--stdout", str(gcda)], cwd=nimcache, capture_output=True)
        if p.returncode != 0:
            raise SystemExit(f"gcov failed on {gcda.name}: {p.stderr.decode(errors='replace')[:200]}")
        for chunk in p.stdout.splitlines():
            if not chunk.strip():
                continue
            for f in json.loads(chunk).get("files", []):
                path = Path(f["file"])
                full = (path if path.is_absolute() else nimcache / path).resolve()
                for l in f["lines"]:
                    cur = lines[full].get(l["line_number"], 0)
                    lines[full][l["line_number"]] = max(cur, l["count"])
    return lines


def counted(path: Path) -> bool:
    try:
        rel = path.relative_to(ROOT)
    except ValueError:
        return False
    parts = rel.parts
    return (len(parts) == 2 and parts[0] == "bearssl" and rel.suffix == ".nim")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--threshold", type=float, default=80.0)
    ap.add_argument("--junit", type=Path)
    ap.add_argument("--workdir", type=Path, default=ROOT / "build" / "coverage")
    args = ap.parse_args()
    work = args.workdir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    rc = build_and_test(work)
    if rc != 0:
        print(f"the tests failed (exit {rc}); no coverage is reported", file=sys.stderr)
        return 1
    lines = counters(work / "nimcache")
    report = []
    for path in sorted(p for p in lines if counted(p)):
        total = len(lines[path])
        hit = sum(1 for c in lines[path].values() if c > 0)
        report.append((str(path.relative_to(ROOT)), total, hit))
    # modules with no executable statement: listed, not counted
    empty = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "bearssl").glob("*.nim")
                   if p.resolve() not in lines)
    total = sum(t for _, t, _ in report)
    hit = sum(h for _, _, h in report)
    pct = 100.0 * hit / total if total else 0.0
    for name, t, h in report:
        print(f"{name}: {h}/{t} lines ({100.0 * h / t:.1f}%)")
    print(f"no executable statement (not counted): {', '.join(empty) if empty else 'none'}")
    print(f"total: {hit}/{total} lines ({pct:.1f}%), threshold {args.threshold:.1f}%")
    ok = total > 0 and pct >= args.threshold
    if args.junit:
        root = ET.Element("testsuites")
        suite = ET.SubElement(root, "testsuite", name="coverage", tests=str(len(report) + 1),
                              failures="0" if ok else "1")
        for name, t, h in report:
            case = ET.SubElement(suite, "testcase", classname="coverage", name=name)
            ET.SubElement(case, "system-out").text = f"{h}/{t}"
        case = ET.SubElement(suite, "testcase", classname="coverage", name="total")
        ET.SubElement(case, "system-out").text = f"{hit}/{total} {pct:.1f}%"
        if not ok:
            ET.SubElement(case, "failure", message=f"{pct:.1f}% is below {args.threshold:.1f}%")
        args.junit.parent.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(root).write(args.junit, encoding="utf-8", xml_declaration=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
