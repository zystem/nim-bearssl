## What TIMECOP (tools/run_timecop.nim) may drop from memcheck's report, and nothing else.
##
## BearSSL's ECDSA signing branches on secret-derived data in two places that are not leaks of the
## key in practice. Each is named here with its reason, matched by the innermost frame that is in
## BearSSL's own signing code (file and line) and the helpers it calls there. Any other error is a
## finding. `run_timecop` prints how many errors each rule dropped and fails when a rule dropped
## none (the code changed, the rule is stale).

import std/[strutils, xmltree]

type
  Frame* = object
    fn*, file*: string
    line*: int
  MemError* = object
    kind*: string
    frames*: seq[Frame]  ## innermost first

  Rule* = object
    name*: string
    reason*: string
    file*: string        ## the frame in BearSSL's signing code that the error is attributed to
    lines*: seq[int]
    helpers*: seq[string]  ## files of the helpers that may be above that frame

const rules* = [
  Rule(name: "ecdsa-key-check",
       reason: "the private key is checked for being non-zero and below the curve order; for a " &
               "valid key the answer is always yes, so the branch does not depend on its value",
       file: "ecdsa_i31_sign_raw.c", lines: @[89, 92], helpers: @[]),
  Rule(name: "ecdsa-k-rejection",
       reason: "RFC 6979 rejection sampling of k: a candidate that is 0 or not below the order " &
               "(probability about 2^-32 for P-256) is thrown away and the loop repeats; " &
               "the bit length of a candidate only changes with that probability, and a rejected " &
               "k is never used",
       file: "ecdsa_i31_sign_raw.c", lines: @[120, 121, 124],
       helpers: @["i31_rshift.c", "ecdsa_i31_bits.c", "i31_decode.c"])]

proc parseErrors*(root: XmlNode): seq[MemError] =
  ## The errors of a memcheck XML report.
  for e in root.findAll("error"):
    var m: MemError
    let k = e.child("kind")
    m.kind = if k != nil: k.innerText else: "unknown"
    let st = e.child("stack")
    if st != nil:
      for f in st.findAll("frame"):
        var fr: Frame
        for (tag, dst) in [("fn", addr fr.fn), ("file", addr fr.file)]:
          let c = f.child(tag)
          if c != nil: dst[] = c.innerText
        let l = f.child("line")
        if l != nil:
          try: fr.line = parseInt(l.innerText) except ValueError: discard
        m.frames.add fr
    result.add m

proc matchRule*(e: MemError): int =
  ## Index into `rules` of the rule that drops this error, or -1.
  for ri, r in rules:
    for i, f in e.frames:
      if f.file == r.file:
        var ok = f.line in r.lines
        for j in 0 ..< i:
          if e.frames[j].file notin r.helpers: ok = false
        if ok: return ri
        break
  -1
