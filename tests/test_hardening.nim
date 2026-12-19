## Nim-BearSSL
## Copyright (c) 2026 Status Research & Development GmbH
## Licensed under either of
##  * Apache License, version 2.0, ([LICENSE-APACHE](LICENSE-APACHE))
##  * MIT license ([LICENSE-MIT](LICENSE-MIT))
## at your option.
## This file may not be copied, modified, or distributed except according to
## those terms.

# The compiled C code carries the hardening flags set in bearssl/abi/csources.nim. The C compiler
# itself says so: __SSP_STRONG__ is defined with -fstack-protector-strong, _FORTIFY_SOURCE is the
# level that was set.

import unittest2
import ../bearssl/abi/csources

{.emit: """
static int br_test_ssp_strong(void) {
#ifdef __SSP_STRONG__
  return 1;
#else
  return 0;
#endif
}
static int br_test_fortify(void) {
#ifdef _FORTIFY_SOURCE
  return _FORTIFY_SOURCE;
#else
  return 0;
#endif
}
""".}

proc sspStrong(): cint {.importc: "br_test_ssp_strong", nodecl.}
proc fortify(): cint {.importc: "br_test_fortify", nodecl.}

const hardened = (defined(gcc) or defined(clang)) and
                 (defined(linux) or defined(macosx) or defined(bsd))

suite "hardening flags":
  test "stack protector":
    when hardened:
      check sspStrong() == 1
    else:
      check true  # not applied on this target; csources.nim says where it is

  test "fortified libc calls on an optimised Linux build":
    when hardened and defined(linux) and (defined(release) or defined(danger)):
      check fortify() == 2
    else:
      check true  # needs optimisation and glibc; csources.nim says when
