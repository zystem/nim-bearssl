## The version of the package moves with the BearSSL commit in bearssl/csources (see
## bearssl/csources.versions for why). Needs git and a checkout of this repository.

import std/[os, osproc, strutils]
import unittest2

const root = currentSourcePath.parentDir.parentDir

type Entry = tuple[version, commit: string]

proc versionParts(v: string): seq[int] =
  for p in v.split('.'):
    result.add parseInt(p)

proc newer(a, b: string): bool =
  ## true when version `a` is above `b` (numeric parts; a missing part is 0)
  let (x, y) = (versionParts(a), versionParts(b))
  for i in 0 ..< max(x.len, y.len):
    let p = if i < x.len: x[i] else: 0
    let q = if i < y.len: y[i] else: 0
    if p != q: return p > q
  false

proc entries(): seq[Entry] =
  for line in lines(root / "bearssl" / "csources.versions"):
    let s = line.strip
    if s.len == 0 or s.startsWith('#'): continue
    let f = s.splitWhitespace
    doAssert f.len == 2, "a line is `version commit`: " & s
    result.add (f[0], f[1])

proc nimbleVersion(): string =
  for line in lines(root / "bearssl.nimble"):
    let s = line.strip
    if s.startsWith("version") and '=' in s:
      return s.split('=', 1)[1].strip.strip(chars = {'"'})
  doAssert false, "no version in bearssl.nimble"

proc git(args: string): string =
  let (output, code) = execCmdEx("git -C " & quoteShell(root) & " " & args)
  doAssert code == 0, "git " & args & " failed: " & output
  output.strip

proc recordedCommit(): string =
  ## the commit this checkout's tree records for bearssl/csources (the gitlink), staged changes
  ## included: `160000 <sha> 0\tbearssl/csources`
  git("ls-files --stage -- bearssl/csources").splitWhitespace[1]

suite "bearssl/csources.versions":
  test "versions rise and no BearSSL commit is listed twice":
    let e = entries()
    check e.len > 0
    for i in 1 ..< e.len:
      check newer(e[i].version, e[i - 1].version)
      for j in 0 ..< i:
        check e[i].commit != e[j].commit
    for x in e:
      check x.commit.len == 40 and x.commit.allCharsInSet(HexDigits)

  test "the last line is the BearSSL commit of bearssl/csources":
    check entries()[^1].commit == recordedCommit()

  test "the version in bearssl.nimble is not below the last line's version":
    # equal when the C code has just moved; above it for a release of the wrapper alone
    let v = nimbleVersion()
    check v == entries()[^1].version or newer(v, entries()[^1].version)

  test "the checked-out BearSSL is the recorded one":
    # a submodule left at another commit builds other C sources than the package says
    check git("-C bearssl/csources rev-parse HEAD") == recordedCommit()
