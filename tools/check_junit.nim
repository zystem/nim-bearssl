## Checks the JUnit XML that the test runs wrote (unittest2's --xml).
##
## Usage: check_junit FILE...
##
## Each FILE must exist and parse (a run that ended early leaves it missing or unclosed), have the
## root <testsuites>, hold at least one test case, and have no failure, error or skipped case.
## Prints one line per file and a total; exits 1 if anything is wrong.

import std/[os, xmlparser, xmltree, strutils]

proc check(path: string): tuple[cases: int, problems: seq[string]] =
  if not fileExists(path):
    return (0, @["missing"])
  var root: XmlNode
  try:
    root = loadXml(path)
  except CatchableError as e:
    return (0, @["not valid XML (the run did not finish?): " & e.msg.splitLines[0]])
  if root.tag != "testsuites":
    return (0, @["root element is <" & root.tag & ">, not <testsuites>"])
  for suite in root.findAll("testsuite"):
    for tc in suite.findAll("testcase"):
      inc result.cases
      for bad in ["failure", "error", "skipped"]:
        if tc.child(bad) != nil:
          result.problems.add bad & ": " & suite.attr("name") & " / " & tc.attr("name")
  if result.cases == 0:
    result.problems.add "no test case"

when isMainModule:
  let files = commandLineParams()
  if files.len == 0: quit "usage: check_junit FILE...", 2
  var total, bad = 0
  for f in files:
    let (cases, problems) = check(f)
    total += cases
    echo f, ": ", cases, " cases: ", (if problems.len == 0: "ok" else: "FAIL")
    for p in problems: echo "  ", p
    if problems.len > 0: inc bad
  echo "junit: ", files.len, " files, ", total, " cases, ", bad, " with problems"
  if bad > 0: quit 1
