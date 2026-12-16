## The TIMECOP filter (tools/timecop_filter.nim) drops exactly the two named patterns and nothing
## else. Its inputs are memcheck XML fragments, checked as parsed values.

import std/xmlparser
import unittest2
import ../tools/timecop_filter

{.used.}

proc report(frames: openArray[(string, string, int)], kind = "UninitCondition"): string =
  result = "<valgrindoutput><error><kind>" & kind & "</kind><stack>"
  for (fn, file, line) in frames:
    result.add "<frame><fn>" & fn & "</fn><file>" & file & "</file><line>" & $line & "</line></frame>"
  result.add "</stack></error></valgrindoutput>"

proc classify(frames: openArray[(string, string, int)]): int =
  let errs = parseErrors(parseXml(report(frames)))
  doAssert errs.len == 1
  matchRule(errs[0])

suite "TIMECOP filter":
  test "the key check and the k rejection loop are dropped":
    check classify([("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 89)]) == 0
    check classify([("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 92)]) == 0
    check classify([("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 121)]) == 1
    check classify([("br_i31_rshift", "i31_rshift.c", 35),
                    ("br_ecdsa_i31_bits2int", "ecdsa_i31_bits.c", 45),
                    ("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 120)]) == 1

  test "another line of the signing code is a finding":
    check classify([("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 140)]) == -1
    check classify([("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 130)]) == -1

  test "a callee that is not a listed helper is a finding":
    check classify([("br_i31_modpow", "i31_modpow.c", 60),
                    ("br_ecdsa_i31_sign_raw", "ecdsa_i31_sign_raw.c", 120)]) == -1

  test "an error elsewhere is a finding":
    check classify([("br_gcm_run", "gcm.c", 10)]) == -1
    check classify([("main", "x.c", 1)]) == -1

  test "kinds and frames are read as values":
    let errs = parseErrors(parseXml(report([("f", "a.c", 3), ("g", "b.c", 4)], "UninitValue")))
    check errs[0].kind == "UninitValue"
    check errs[0].frames.len == 2
    check errs[0].frames[1].file == "b.c"
    check errs[0].frames[1].line == 4
