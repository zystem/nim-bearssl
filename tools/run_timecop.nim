## Runs every case of tests/ct/ct_cases.nim under Valgrind (TIMECOP) and writes the verdict as
## JUnit XML.
##
## Usage: run_timecop TIMECOP_EXE JUNIT_FILE
##
## For each case Valgrind runs `TIMECOP_EXE CASE` with memcheck's XML output, and that XML is read
## with an XML parser. A case passes when memcheck reports no error. `control-leaky-compare` leaks
## on purpose and must be reported (an "uninitialised value" error): a run that does not see it
## fails, because then it cannot see a real leak either. Without Valgrind the run says so and
## fails; nothing is skipped in silence.

import std/[os, osproc, streams, strutils, xmlparser, xmltree]
import timecop_filter

const cases = ["aes128-gcm-encrypt", "aes256-gcm-encrypt", "aes256-gcm-decrypt-check-tag",
               "chacha20-poly1305-encrypt", "chacha20-poly1305-decrypt", "hmac-sha256",
               "hkdf-sha256", "x25519", "ecdsa-p256-sign", "control-leaky-compare"]
const control = "control-leaky-compare"
const valgrindErrorCode = 99  # --error-exitcode: memcheck reported errors; the XML says which

proc valgrindVersion(): string =
  let exe = findExe("valgrind")
  if exe.len == 0: return ""
  let p = startProcess(exe, args = ["--version"], options = {poStdErrToStdOut})
  result = p.outputStream.readAll.strip
  discard p.waitForExit
  p.close

when isMainModule:
  if paramCount() != 2: quit "usage: run_timecop TIMECOP_EXE JUNIT_FILE", 2
  let exe = absolutePath(paramStr(1))
  let junit = paramStr(2)
  let ver = valgrindVersion()
  if ver.len == 0:
    quit "run_timecop: valgrind is not installed; TIMECOP did not run", 1
  let work = getTempDir() / ("timecop-" & $getCurrentProcessId())
  createDir work
  var
    suite = newElement("testsuite")
    failed = 0
    dropped: array[rules.len, int]
  suite.attrs = {"name": "timecop (" & ver & ")", "tests": $cases.len}.toXmlAttributes
  for name in cases:
    let xmlFile = work / (name & ".xml")
    let p = startProcess(findExe("valgrind"),
      args = ["--tool=memcheck", "--error-exitcode=" & $valgrindErrorCode, "--track-origins=yes", "--xml=yes",
              "--xml-file=" & xmlFile, "--", exe, name],
      options = {poStdErrToStdOut})
    let output = p.outputStream.readAll
    let code = p.waitForExit
    p.close
    var problem = ""
    if not fileExists(xmlFile):
      problem = "valgrind wrote no XML (exit " & $code & "): " & output.strip
    else:
      var kinds: seq[string]
      for e in parseErrors(loadXml(xmlFile)):
        let ri = matchRule(e)
        if ri >= 0: inc dropped[ri]
        else: kinds.add e.kind
      if name == control:
        if kinds.len == 0:
          problem = "the control leaks on purpose and was not reported: this run cannot see leaks"
      elif kinds.len > 0:
        problem = $kinds.len & " memcheck errors (" & kinds.join(", ") & "); see " & xmlFile
      elif code != 0 and code != valgrindErrorCode:
        problem = "exit code " & $code & ": " & output.strip
    echo (if problem.len == 0: "ok    " else: "FAIL  "), name, (if problem.len > 0: ": " & problem else: "")
    let tc = newElement("testcase")
    tc.attrs = {"name": name, "classname": "timecop"}.toXmlAttributes
    if problem.len > 0:
      inc failed
      let f = newElement("failure")
      f.attrs = {"message": problem}.toXmlAttributes
      tc.add f
    suite.add tc
  # a rule that dropped nothing is stale: the code it described has changed
  for ri, r in rules:
    echo "dropped ", dropped[ri], " expected errors by rule ", r.name, ": ", r.reason
    if dropped[ri] == 0:
      inc failed
      echo "FAIL  rule ", r.name, " dropped nothing: it is stale"
      let tc = newElement("testcase")
      tc.attrs = {"name": "rule " & r.name, "classname": "timecop"}.toXmlAttributes
      let f = newElement("failure")
      f.attrs = {"message": "the rule dropped no error"}.toXmlAttributes
      tc.add f
      suite.add tc
  suite.attrs = {"name": "timecop (" & ver & ")", "tests": $cases.len, "failures": $failed}.toXmlAttributes
  let root = newElement("testsuites")
  root.add suite
  createDir parentDir(absolutePath(junit))
  writeFile(junit, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" & $root & "\n")
  echo "timecop: ", cases.len, " cases, ", failed, " failed (", ver, ")"
  if failed > 0: quit 1
