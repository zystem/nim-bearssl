## libFuzzer target: secp256r1_i31_vrfy_raw (bearssl/secp256r1_verify), the fork's own C code that
## reads a signature and a public key it does not control.
##
## Input: byte 0, bit 7 clear: raw mode. Bytes 1, 2, 3 are the hash length, the signature length and
## the key selector (even: a 65-byte key, odd: that many bytes); the rest fills the hash, the
## signature and the key in turn, each in a buffer of exactly its length (so ASan sees a read past
## its end). Checks: the answer is 0 or 1, is the same on a second call, is 0 for an odd signature
## length or a key of the wrong length, and is 1 only if BearSSL's own br_ecdsa_i31_vrfy_raw says 1
## too (a differential check: the fork's patch must never accept more than the original).
## Byte 0, bit 7 set: signed mode. A hash from the input is signed with a fixed key; the signature
## must verify, and the same signature with one byte changed must not.

import ../bearssl/[secp256r1_verify, ec, hash]

proc NimMain() {.importc, cdecl.}
proc abort() {.importc, cdecl, header: "<stdlib.h>".}
proc malloc(n: csize_t): pointer {.importc, cdecl, header: "<stdlib.h>".}
proc free(p: pointer) {.importc, cdecl, header: "<stdlib.h>".}

const keyBytes = [byte 0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a, 0x79, 0x88, 0x97, 0xa6, 0xb5, 0xc4,
                  0xd3, 0xe2, 0xf1, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
                  0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x11]

var
  sk: EcPrivateKey
  pk: EcPublicKey
  skBuf: array[keyBytes.len, byte]
  pkBuf: array[EC_KBUF_PUB_MAX_SIZE, byte]

proc check(cond: bool, what: string) =
  if not cond:
    stderr.writeLine "secp256r1 invariant failed: " & what
    abort()

proc exact(data: ptr UncheckedArray[byte], size, off, n: int): pointer =
  ## A fresh buffer of exactly n bytes (malloc(1) when n is 0), filled from data[off..], zero after
  ## the end of the input.
  result = malloc(csize_t(max(n, 1)))
  let p = cast[ptr UncheckedArray[byte]](result)
  for i in 0 ..< max(n, 1):
    p[i] = if off + i < size and i < n: data[off + i] else: 0

proc LLVMFuzzerInitialize(argc: ptr cint, argv: ptr pointer): cint {.exportc, cdecl.} =
  NimMain()
  skBuf = keyBytes
  sk = EcPrivateKey(curve: cint(EC_secp256r1), x: addr skBuf[0], xlen: csize_t(skBuf.len))
  check(ecComputePub(ecGetDefault(), addr pk, addr pkBuf[0], addr sk) != 0, "the fixed key is refused")
  check(pk.qlen == 65, "the public key is not 65 bytes")
  0

proc rawMode(data: ptr UncheckedArray[byte], size: int) =
  if size < 4:
    return
  let
    hashLen = int(data[1])
    sigLen = int(data[2])
    qSel = int(data[3])
    qLen = if qSel mod 2 == 0: 65 else: qSel
  var off = 4
  let h = exact(data, size, off, hashLen)
  off += hashLen
  let s = exact(data, size, off, sigLen)
  off += sigLen
  let q = exact(data, size, off, qLen)
  var key = EcPublicKey(curve: cint(EC_secp256r1), q: cast[ptr byte](q), qlen: csize_t(qLen))
  let
    res = secp256r1_i31_vrfy_raw(h, uint(hashLen), addr key, s, uint(sigLen))
    again = secp256r1_i31_vrfy_raw(h, uint(hashLen), addr key, s, uint(sigLen))
    original = ecdsaI31VrfyRaw(addr ecPrimeI31, h, csize_t(hashLen), addr key, s, csize_t(sigLen))
  check(res <= 1, "the answer is neither 0 nor 1: " & $res)
  check(res == again, "two calls gave different answers")
  if sigLen mod 2 == 1 or qLen != 65:
    check(res == 0, "a signature or a key of a wrong length was accepted")
  if res == 1:
    check(original == 1, "accepted what BearSSL's own verify refuses")
  free(h)
  free(s)
  free(q)

proc signedMode(data: ptr UncheckedArray[byte], size: int) =
  let h = exact(data, size, 3, 32)
  var sig: array[64, byte]
  let n = ecdsaI31SignRaw(addr ecPrimeI31, cast[ConstPtrHashClass](addr sha256Vtable), h,
                          addr sk, addr sig[0])
  check(n == 64, "the signature has " & $n & " bytes")
  check(secp256r1_i31_vrfy_raw(h, 32, addr pk, addr sig[0], 64) == 1, "a good signature was refused")
  let at = (if size > 1: int(data[1]) else: 0) mod 64
  let flip = (if size > 2: byte(data[2]) else: 1) or 1
  sig[at] = sig[at] xor flip
  check(secp256r1_i31_vrfy_raw(h, 32, addr pk, addr sig[0], 64) == 0, "a changed signature was accepted")
  free(h)

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte], size: csize_t): cint {.exportc, cdecl.} =
  if size < 1:
    return 0
  try:
    if (data[0] and 0x80) != 0:
      signedMode(data, int(size))
    else:
      rawMode(data, int(size))
  except Defect, CatchableError:
    stderr.writeLine "secp256r1: " & getCurrentExceptionMsg()
    abort()
  0
