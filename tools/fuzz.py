#!/usr/bin/env python3
"""Builds and runs the libFuzzer targets of fuzz/ (clang, ASan, UBSan, LSan).

  python3 tools/fuzz.py [--seconds N] [--targets pem secp256r1] [--out build/fuzz]

For each target it
  1. builds fuzz/fuzz_<target>.nim through C with clang (-fsanitize=fuzzer,address,undefined);
  2. replays the corpus (fuzz/corpus/<target>) and the saved crashes (fuzz/regression/<target>),
     one run of each input;
  3. fuzzes for --seconds, starting from the same inputs; new inputs go to <out>/corpus/<target>.
Results go to <out>/junit/fuzz.xml (JUnit: one test case for the replay and one for the fuzzing of
each target; the log of each run is in the case) and a crash is left in <out>/artifacts/<target>/.
The exit code is the verdict: 1 if a case failed, or if a result file could not be written.

Leaks are checked (detect_leaks=1); nothing is suppressed and no limit is raised to get a pass.
Only the Python standard library is used; clang and nim run with an argument list, never a shell.
"""

import argparse
import os
import pathlib
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = ["pem", "secp256r1"]
MAX_LEN = "4096"


def build(target: str, out: pathlib.Path) -> pathlib.Path:
    binary = out / target
    cmd = [
        "nim", "c", "--skipParentCfg", "--skipUserCfg", "--verbosity:0",
        "--cc:clang", "--clang.exe:clang-18", "--clang.linkerexe:clang-18", "--mm:orc", "-d:useMalloc", "-d:release", "--debugger:native", "--noMain:on",
        "--passC:-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined "
        "-fno-omit-frame-pointer",
        "--passL:-fsanitize=fuzzer,address,undefined",
        f"--nimcache:{out / 'nimcache' / target}", f"-o:{binary}",
        str(ROOT / "fuzz" / f"fuzz_{target}.nim"),
    ]
    subprocess.run(cmd, check=True, cwd=ROOT)
    return binary


def nonempty(d: pathlib.Path) -> bool:
    return d.is_dir() and any(p.is_file() and p.name != ".gitkeep" for p in d.iterdir())


def run_case(name: str, cmd: list[str], log: pathlib.Path, artifacts: pathlib.Path) -> dict:
    env = dict(os.environ,
               ASAN_OPTIONS="detect_leaks=1:detect_stack_use_after_return=1:abort_on_error=0",
               UBSAN_OPTIONS="print_stacktrace=1")
    started = time.monotonic()
    with open(log, "wb") as f:
        proc = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, env=env, cwd=ROOT)
    crashes = sorted(p.name for p in artifacts.iterdir()) if artifacts.is_dir() else []
    tail = log.read_text(errors="replace").splitlines()[-40:]
    return {"name": name, "time": time.monotonic() - started, "code": proc.returncode,
            "crashes": crashes, "log": "\n".join(tail)}


def junit(cases: list[dict], path: pathlib.Path) -> None:
    root = ET.Element("testsuites")
    failed = sum(1 for c in cases if c["code"] != 0 or c["crashes"])
    suite = ET.SubElement(root, "testsuite", name="fuzz", tests=str(len(cases)), failures=str(failed),
                          errors="0", skipped="0", time=f"{sum(c['time'] for c in cases):.1f}")
    for c in cases:
        tc = ET.SubElement(suite, "testcase", classname="fuzz", name=c["name"], time=f"{c['time']:.1f}")
        if c["code"] != 0 or c["crashes"]:
            msg = f"exit code {c['code']}; crash files: {', '.join(c['crashes']) or 'none'}"
            ET.SubElement(tc, "failure", message=msg).text = c["log"]
        else:
            ET.SubElement(tc, "system-out").text = c["log"]
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=int, default=60, help="fuzzing time for each target (default 60)")
    ap.add_argument("--targets", nargs="+", default=TARGETS, choices=TARGETS)
    ap.add_argument("--out", type=pathlib.Path, default=ROOT / "build" / "fuzz")
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    cases = []
    for target in args.targets:
        binary = build(target, out)
        seeds, regression = ROOT / "fuzz" / "corpus" / target, ROOT / "fuzz" / "regression" / target
        work, artifacts = out / "corpus" / target, out / "artifacts" / target
        work.mkdir(parents=True, exist_ok=True)
        artifacts.mkdir(parents=True, exist_ok=True)
        inputs = [str(d) for d in (seeds, regression) if nonempty(d)]
        common = [str(binary), f"-max_len={MAX_LEN}", f"-artifact_prefix={artifacts}/"]
        cases.append(run_case(f"{target}-replay", common + ["-runs=0"] + inputs,
                              out / f"{target}-replay.log", artifacts))
        if cases[-1]["code"] == 0 and not cases[-1]["crashes"]:
            cases.append(run_case(f"{target}-fuzz", common + [f"-max_total_time={args.seconds}",
                                                             "-print_final_stats=1", str(work)] + inputs,
                                  out / f"{target}-fuzz.log", artifacts))
        for c in cases[-2:]:
            print(f"{c['name']}: exit {c['code']}, crashes {c['crashes'] or 'none'}, {c['time']:.0f}s")
    xml = out / "junit" / "fuzz.xml"
    junit(cases, xml)
    print(f"results: {xml}")
    return 1 if any(c["code"] != 0 or c["crashes"] for c in cases) else 0


if __name__ == "__main__":
    sys.exit(main())
