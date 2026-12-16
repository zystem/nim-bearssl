## TIMECOP: runs one case of ct_cases.nim with its secret marked undefined for Valgrind's memcheck.
## A branch or a memory index that depends on the secret makes memcheck report an error. Run it
## through tools/run_timecop, which starts Valgrind on each case and reads its XML.
##
## Usage: timecop CASE      (must run under Valgrind; says so and exits 3 when it does not)

import std/os
import ct_cases

when isMainModule:
  if paramCount() != 1: quit "usage: timecop CASE", 2
  let i = caseByName(paramStr(1))
  if i < 0: quit "unknown case " & paramStr(1), 2
  if ctOnValgrind() == 0: quit "timecop: not running under Valgrind; nothing was checked", 3
  var sec = validSecret(fixedSeed)
  ctSecret(addr sec[0], 64)
  cases[i].run(sec)
