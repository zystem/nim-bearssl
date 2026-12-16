## dudect: a statistical constant-time test (Reparaz, Balasch, Verbauwhede, "Dude, is my code
## constant time?"). For each case of ct_cases.nim it times the primitive on two classes of secret
## input, a fixed one and fresh random ones, in random order, and runs Welch's t-test on the two
## timings (the raw ones and 20 crops that drop the slowest measurements, as dudect does). A
## difference of the two classes that is large for the number of measurements (|t| above 10) is a
## leak that depends on the secret.
##
## Usage: dudect --seconds=N --junit=FILE [--case=NAME]
##
## The time is shared between the cases in turns of 2000 measurements. The run measures its own
## time (monotonic clock, only the time spent in timed batches counts) and reports it, never the
## time that was asked for. `control-leaky-compare` leaks on purpose and must show |t| above 10;
## if it does not, the run cannot see a leak and fails. A statistical test on a shared machine can
## be noisy: a case over the limit is reported with its t and number of measurements and fails the
## run; it is not retried until it passes.

import std/[algorithm, math, monotimes, os, parseopt, strutils, times, xmltree]
import ct_cases

const
  batch = 2000
  crops = 20
  limit = 10.0     ## |t| above this is a leak (dudect's own threshold)
  minForControl = 20000

type
  Stat = object
    n: array[2, int]
    mean, m2: array[2, float]
  CaseState = object
    stats: array[crops + 1, Stat]     ## [0] raw, [1..] cropped
    thresholds: array[crops, float]
    measured: int
    ready: bool
    maxT: float

proc push(s: var Stat, cls: int, x: float) =
  inc s.n[cls]
  let d = x - s.mean[cls]
  s.mean[cls] += d / float(s.n[cls])
  s.m2[cls] += d * (x - s.mean[cls])

proc t(s: Stat): float =
  if s.n[0] < 2 or s.n[1] < 2: return 0.0
  let v0 = s.m2[0] / float(s.n[0] - 1)
  let v1 = s.m2[1] / float(s.n[1] - 1)
  let den = sqrt(v0 / float(s.n[0]) + v1 / float(s.n[1]))
  if den == 0.0: 0.0 else: (s.mean[0] - s.mean[1]) / den

var rngState = 0x9E3779B97F4A7C15'u64
proc rnd(): uint64 =
  rngState = rngState xor (rngState shl 13)
  rngState = rngState xor (rngState shr 7)
  rngState = rngState xor (rngState shl 17)
  rngState

proc randomSecret(): Secret =
  for i in 0 ..< 64: result[i] = byte(rnd() and 0xff)
  result[0] = 0              # a valid ECDSA key: below the curve order
  result[1] = result[1] or 1 # and not zero

proc runBatch(ci: int, st: var CaseState): float =
  ## Times `batch` runs; returns the seconds spent. Preparing the inputs is not timed.
  var
    classes: array[batch, int]
    secrets = newSeq[Secret](batch)
    times: array[batch, float]
  let fixedSecret = validSecret(fixedSeed)
  for i in 0 ..< batch:
    classes[i] = int(rnd() and 1)
    secrets[i] = if classes[i] == 0: fixedSecret else: randomSecret()
  let t0 = getMonoTime()
  for i in 0 ..< batch:
    let a = getMonoTime()
    cases[ci].run(secrets[i])
    let b = getMonoTime()
    times[i] = float(inNanoseconds(b - a))
  result = float(inNanoseconds(getMonoTime() - t0)) / 1e9
  if not st.ready:
    # the thresholds of the crops come from the first batch: quantile 1 - 0.5^(10 (i+1) / crops)
    var sorted = @times
    sorted.sort()
    for i in 0 ..< crops:
      let q = 1.0 - pow(0.5, 10.0 * float(i + 1) / float(crops))
      st.thresholds[i] = sorted[min(batch - 1, int(q * float(batch)))]
    st.ready = true
    return  # the first batch only sets the thresholds (and warms the caches)
  for i in 0 ..< batch:
    st.stats[0].push(classes[i], times[i])
    for c in 0 ..< crops:
      if times[i] < st.thresholds[c]:
        st.stats[c + 1].push(classes[i], times[i])
  inc st.measured, batch
  var m = 0.0
  for s in st.stats:
    if min(s.n[0], s.n[1]) > 500:
      m = max(m, abs(t(s)))
  st.maxT = m

when isMainModule:
  var seconds = 0
  var junit = ""
  var only = ""
  var p = initOptParser(commandLineParams())
  for kind, key, val in p.getopt:
    if kind == cmdLongOption:
      case key
      of "seconds": seconds = parseInt(val)
      of "junit": junit = val
      of "case": only = val
      else: quit "unknown option --" & key, 2
  if seconds <= 0 or junit.len == 0: quit "usage: dudect --seconds=N --junit=FILE [--case=NAME]", 2
  var todo: seq[int]
  for i in 0 ..< cases.len:
    if only.len == 0 or cases[i].name == only: todo.add i
  if todo.len == 0: quit "unknown case " & only, 2
  var states = newSeq[CaseState](cases.len)
  var spent = 0.0  # seconds really spent in timed batches
  let wall0 = getMonoTime()
  var lastBeat = 0.0
  while float(inNanoseconds(getMonoTime() - wall0)) / 1e9 < float(seconds):
    for ci in todo:
      spent += runBatch(ci, states[ci])
    # a line every ten minutes: a runner that kills a silent step (Buildbot) sees that the run lives
    let elapsed = float(inNanoseconds(getMonoTime() - wall0)) / 1e9
    if elapsed - lastBeat >= 600.0:
      lastBeat = elapsed
      var worst = 0.0
      for ci in todo:
        if not cases[ci].leaky: worst = max(worst, states[ci].maxT)
      echo "dudect: ", formatFloat(elapsed / 3600.0, ffDecimal, 2), " of ", formatFloat(float(seconds) / 3600.0, ffDecimal, 2),
           " hours; highest |t| of the cases that must not leak: ", formatFloat(worst, ffDecimal, 1)
      stdout.flushFile
  let wall = float(inNanoseconds(getMonoTime() - wall0)) / 1e9
  var suite = newElement("testsuite")
  var failed = 0
  for ci in todo:
    let st = states[ci]
    let leaky = cases[ci].leaky
    var problem = ""
    if leaky:
      if st.measured < minForControl:
        problem = "only " & $st.measured & " measurements: too few to judge the control"
      elif st.maxT <= limit:
        problem = "the control leaks on purpose and showed |t| = " & formatFloat(st.maxT, ffDecimal, 1) &
                  ": this run cannot see leaks"
    elif st.measured == 0:
      problem = "no measurement was made"
    elif st.maxT > limit:
      problem = "|t| = " & formatFloat(st.maxT, ffDecimal, 1) & " after " & $st.measured &
                " measurements: the time depends on the secret"
    echo (if problem.len == 0: "ok    " else: "FAIL  "), cases[ci].name, ": max |t| ",
         formatFloat(st.maxT, ffDecimal, 1), " over ", st.measured, " measurements",
         (if problem.len > 0: " - " & problem else: "")
    let tc = newElement("testcase")
    tc.attrs = {"name": cases[ci].name, "classname": "dudect"}.toXmlAttributes
    let so = newElement("system-out")
    so.add newText("max |t| " & formatFloat(st.maxT, ffDecimal, 2) & ", measurements " & $st.measured)
    tc.add so
    if problem.len > 0:
      inc failed
      let f = newElement("failure")
      f.attrs = {"message": problem}.toXmlAttributes
      tc.add f
    suite.add tc
  suite.attrs = {"name": "dudect", "tests": $todo.len, "failures": $failed,
                 "time": formatFloat(spent, ffDecimal, 1)}.toXmlAttributes
  let root = newElement("testsuites")
  root.add suite
  createDir parentDir(absolutePath(junit))
  writeFile(junit, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" & $root & "\n")
  echo "dudect: ", todo.len, " cases, ", failed, " failed; ", formatFloat(spent / 3600.0, ffDecimal, 4),
       " hours spent in timed batches (", formatFloat(wall / 3600.0, ffDecimal, 4), " hours wall clock)"
  if failed > 0: quit 1
