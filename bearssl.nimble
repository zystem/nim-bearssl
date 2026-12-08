mode = ScriptMode.Verbose

packageName   = "bearssl"
version       = "0.3.1.3"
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
