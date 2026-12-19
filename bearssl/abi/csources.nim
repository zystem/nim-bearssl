## Nim-BearSSL
## Copyright (c) 2018-2026 Status Research & Development GmbH
## Licensed under either of
##  * Apache License, version 2.0, ([LICENSE-APACHE](LICENSE-APACHE))
##  * MIT license ([LICENSE-MIT](LICENSE-MIT))
## at your option.
## This file may not be copied, modified, or distributed except according to
## those terms.

import
  std/[os, strutils]

export os

# For each bearssl header file, we create one nim module that compilers the
# C file related to that module. Some C "modules" have dependencies - the Nim
# modules make sure to import these dependencies so that the correct C source
# files get compiled transitively.
#
# The header-like content is generated from the headers by `regenerate.py`.
#
# For historical reasons, some functions and types are exposed with a "Br"
# prefix - these have been marked deprecated.
#
# Some functions take a length as input - in bearssl, `csize_t` is used for this
# purpose - wrappers do the same

static: doAssert sizeof(csize_t) == sizeof(int)

# The sources are used as they are: the BearSSL fork (zystem/BearSSL, from
# 36bfe17) has the vtable wrappers and the `memcpy` of misaligned unions that
# were applied here as `csources.patch` before.
const bearssl = currentSourcePath.rsplit({DirSep, AltSep}, 2)[0] & "/"

const
  bearPath* = bearssl & "csources/"
  bearIncPath* = bearPath & "inc/"
  bearSrcPath* = bearPath & "src/"
  bearToolsPath* = bearPath & "tools/"

# Include folders need to be avalable to all consumers of bearssl

# quoteShell is not defined when compiling to bare metal
when not defined(`any`) and not defined(standalone):
  {.passc: "-I" & quoteShell(currentSourcePath.rsplit({DirSep, AltSep}, 1)[0]).}
  {.passc: "-I" & quoteShell(bearSrcPath)}
  {.passc: "-I" & quoteShell(bearIncPath)}
  {.passc: "-I" & quoteShell(bearToolsPath)}
else:
  {.passc: "-I\"" & currentSourcePath.rsplit({DirSep, AltSep}, 1)[0] & "\"".}
  {.passc: "-I\"" & bearSrcPath & "\""}
  {.passc: "-I\"" & bearIncPath & "\""}
  {.passc: "-I\"" & bearToolsPath & "\""}

# Hardening of the compiled C code (gcc and clang on Linux, macOS and the BSDs): the stack protector
# for functions with arrays or address-taken locals, format-string checks, and on Linux, in an
# optimised build, fortified libc calls (_FORTIFY_SOURCE needs optimisation; glibc warns without).
# The flags apply to every C file of the program that imports bearssl. A user's own
# `--passC:-fstack-protector-all` and the like still work. Not applied on Windows (MinGW needs
# libssp for the protector), with MSVC, or on bare metal.
when (defined(gcc) or defined(clang)) and
     (defined(linux) or defined(macosx) or defined(bsd)) and
     not defined(`any`) and not defined(standalone):
  {.passc: "-fstack-protector-strong -Wformat -Wformat-security".}
  when defined(linux) and (defined(release) or defined(danger)):
    {.passc: "-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2".}

template currentSourceDir*(): string =
  # TODO https://github.com/nim-lang/Nim/issues/19558
  # parentDir breaks cross compilation  e.g. from linux to windows
  (bearssl & "abi/").rsplit({DirSep, AltSep}, 1)[0]
