mode = ScriptMode.Verbose

packageName   = "bearssl"
version       = "0.3.1.4"
author        = "Status Research & Development GmbH"
description   = "BearSSL wrapper"
license       = "MIT or Apache License 2.0"
skipDirs      = @["tests"]

requires "nim >= 2.2.12",
         "unittest2 >= 0.3.0"

let nimc = getEnv("NIMC", "nim") # Which nim compiler to use
let lang = getEnv("NIMLANG", "c") # Which backend (c/cpp/js)
let flags = getEnv("NIMFLAGS", "") # Extra flags for the compiler
let verbose = getEnv("V", "") notin ["", "0"]
let platform = getEnv("PLATFORM", "")
let testArguments = [
  "-d:debug",
  "-d:release",
]

from std/os import quoteShell
from std/strutils import join, replace

let cfg =
  " --styleCheck:usages --styleCheck:error" &
  (if verbose: "" else: " --verbosity:0") &
  " --skipParentCfg --skipUserCfg --outdir:build -f " &
  quoteShell("--nimcache:build/nimcache/$projectName")

proc build(args, path: string) =
  exec nimc & " " & lang & " " & cfg & " " & flags & " " & args & " " & path

# Each run writes its results as JUnit XML (unittest2's --xml) to build/junit/; tools/check_junit
# reads them with an XML parser, so a run that ended early (no file, or one not closed) fails even
# when its exit code was 0.
var junitFiles: seq[string]

proc runXml(args, path, tag: string) =
  mkDir("build/junit")
  let xml = "build/junit/" & tag & ".xml"
  rmFile(xml)
  junitFiles.add xml
  build args & " -r", path & " " & quoteShell("--xml:" & xml)

proc checkJunit() =
  build "-r", "tools/check_junit " & junitFiles.join(" ")
  junitFiles.setLen(0)

task test, "Run all tests":
  for args in testArguments:
    for mm in ["refc", "orc"]:
      runXml args & " --mm:" & mm, "tests/test_all", "test_all-" & args.replace("-d:", "") & "-" & mm
  checkJunit()

task test_asan, "Run all tests with ASAN":
  if platform != "x86":
    # https://clang.llvm.org/docs/AddressSanitizer.html
    # LeakSanitizer is on where ASan has it (Linux): a leak fails the run. Apple's ASan has no
    # LeakSanitizer and stops when asked for it, so there the run says that leaks were not checked.
    when defined(linux):
      putEnv("ASAN_OPTIONS", "detect_leaks=1:detect_stack_use_after_return=1")
    else:
      echo "test_asan: leaks are not checked on this system (no LeakSanitizer); the Linux run checks them"
      putEnv("ASAN_OPTIONS", "detect_stack_use_after_return=1")
    # https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html
    putEnv("UBSAN_OPTIONS", "print_stacktrace=1")
    let asanArgs =
      " --mm:orc -d:useMalloc --cc:clang --debugger:native" &
      " --passC:-fsanitize=address,undefined" &
      " --passL:-fsanitize=address,undefined" &
      " --passC:-fno-sanitize-recover=undefined" &
      " --passC:-fno-sanitize-merge" &
      " --passC:-fno-omit-frame-pointer"
    for args in testArguments:
      runXml args & asanArgs, "tests/test_all", "test_all-asan-" & args.replace("-d:", "")
    checkJunit()

# Constant-time tests (Linux with Valgrind; tests/ct). TIMECOP marks the secret of each primitive
# as undefined for Valgrind's memcheck: a branch or an index that depends on it is an error. The
# verdict is the JUnit XML that tools/run_timecop writes; nothing is skipped when Valgrind is
# missing, the run fails and says so.
task test_timecop, "Run the TIMECOP constant-time tests under Valgrind":
  mkDir("build/junit")
  let xml = "build/junit/ct-timecop.xml"
  rmFile(xml)
  # optimised and with debug info, as a release is, so that the frames name file and line
  build "-d:release --passC:-g --debugger:native --mm:orc", "tests/ct/timecop.nim"
  build "", "tools/run_timecop.nim"
  exec quoteShell("build/run_timecop") & " " & quoteShell("build/timecop") & " " & quoteShell(xml)
  junitFiles.add xml
  checkJunit()

# dudect: a statistical timing test of the same primitives. A short run is a smoke test (the control
# must show a leak); the long run (hours) is the scheduled job of .github/workflows/constant-time.yml
# and never runs on a laptop. DUDECT_SECONDS sets the time; the report says how much really ran.
task test_dudect, "Run the dudect timing tests (DUDECT_SECONDS, default 120)":
  mkDir("build/junit")
  let xml = "build/junit/ct-dudect.xml"
  rmFile(xml)
  build "-d:release --passC:-g --mm:orc", "tests/ct/dudect.nim"
  exec quoteShell("build/dudect") & " " & quoteShell("--seconds=" & getEnv("DUDECT_SECONDS", "120")) &
       " " & quoteShell("--junit=" & xml)
  junitFiles.add xml
  checkJunit()
