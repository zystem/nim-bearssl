## The primitives that the constant-time tests (TIMECOP under Valgrind, dudect) exercise, through
## this wrapper. Each case takes 64 secret bytes `sec` and uses them as the secret input (a key, a
## scalar, a plaintext); every other input is a public constant. What the primitive returns and is
## sent in the clear (ciphertext, tag, signature, a verdict) is declassified with `publish`, so
## that Valgrind does not stop on a branch the protocol itself makes on public data.
##
## `control-leaky-compare` leaks on purpose (it stops at the first byte that differs): a run that
## does not see the leak in it cannot be trusted to see one in anything else.

import std/[os, strutils]
import ../../bearssl/[hash, hmac, kdf, ec, aead, blockx]

const hdr = currentSourcePath.rsplit({DirSep, AltSep}, 1)[0] & "/ct_valgrind.h"

proc ctSecret*(p: pointer; n: csize_t) {.importc: "ct_secret", header: hdr, cdecl.}
proc ctPublic*(p: pointer; n: csize_t) {.importc: "ct_public", header: hdr, cdecl.}
proc ctOnValgrind*(): cint {.importc: "ct_on_valgrind", header: hdr, cdecl.}

type
  Secret* = array[64, byte]
  Case* = object
    name*: string
    leaky*: bool  ## a control that must be seen to leak
    run*: proc(sec: var Secret) {.nimcall.}

proc publish(p: pointer, n: int) {.inline.} = ctPublic(p, csize_t n)

const
  iv12 = [byte 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
  aad8 = [byte 0x61, 0x61, 0x64, 0x20, 0x64, 0x61, 0x74, 0x61]
  pub32 = [byte 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed,
            0xfe, 0x0f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff, 0x00]

proc gcmEncrypt(sec: var Secret, keyLen: int) =
  var
    keys: AesCtCtrKeys
    ctx: GcmContext
    msg: array[32, byte]
    tag: array[16, byte]
  for i in 0 ..< 32: msg[i] = sec[keyLen + i mod (64 - keyLen)]
  aesCtCtrInit(keys, unsafeAddr sec[0], csize_t keyLen)
  gcmInit(ctx, cast[ConstPtrPtrBlockCtrClass](addr keys.vtable), ghashCtmul)
  gcmReset(ctx, unsafeAddr iv12[0], 12)
  gcmAadInject(ctx, unsafeAddr aad8[0], 8)
  gcmFlip(ctx)
  gcmRun(ctx, 1, addr msg[0], 32)
  gcmGetTag(ctx, addr tag[0])
  publish(addr msg[0], 32)
  publish(addr tag[0], 16)

proc gcmDecryptCheck(sec: var Secret) =
  var
    keys: AesCtCtrKeys
    ctx: GcmContext
    buf: array[32, byte] = pub32
    tag: array[16, byte]
  aesCtCtrInit(keys, unsafeAddr sec[0], 32)
  gcmInit(ctx, cast[ConstPtrPtrBlockCtrClass](addr keys.vtable), ghashCtmul)
  gcmReset(ctx, unsafeAddr iv12[0], 12)
  gcmAadInject(ctx, unsafeAddr aad8[0], 8)
  gcmFlip(ctx)
  gcmRun(ctx, 0, addr buf[0], 32)
  # the tag the sender sent is public, the one computed here depends on the key: the comparison
  # inside gcmCheckTag must not branch on it; only its verdict is declassified
  var verdict = gcmCheckTag(ctx, unsafeAddr tag[0])
  publish(addr verdict, 4)

proc chachaPoly(sec: var Secret, encrypt: bool) =
  var
    buf: array[32, byte]
    tag: array[16, byte]
  for i in 0 ..< 32: buf[i] = if encrypt: sec[32 + i] else: pub32[i]
  poly1305CtmulRun(unsafeAddr sec[0], unsafeAddr iv12[0], addr buf[0], 32, unsafeAddr aad8[0], 8,
                   addr tag[0], chacha20CtRun, if encrypt: 1 else: 0)
  publish(addr buf[0], 32)  # ciphertext when encrypting; decrypting, the plaintext stays secret
  if encrypt:
    publish(addr tag[0], 16)

proc hmacSha256(sec: var Secret) =
  var
    kc: HmacKeyContext
    ctx: HmacContext
    outBuf: array[32, byte]
  hmacKeyInit(kc, addr sha256Vtable, unsafeAddr sec[0], 32)
  hmacInit(ctx, kc, 32)
  hmacUpdate(ctx, unsafeAddr sec[32], 32)
  discard hmacOut(ctx, addr outBuf[0])
  publish(addr outBuf[0], 32)

proc hkdfSha256(sec: var Secret) =
  var
    hc: HkdfContext
    okm: array[42, byte]
  hkdfInit(hc, addr sha256Vtable, unsafeAddr pub32[0], 32)
  hkdfInject(hc, unsafeAddr sec[0], 32)
  hkdfFlip(hc)
  discard hkdfProduce(hc, unsafeAddr aad8[0], 8, addr okm[0], 42)
  publish(addr okm[0], 42)

proc x25519(sec: var Secret) =
  var u: array[32, byte] = pub32
  u[31] = u[31] and 0x7f
  discard ecGetDefault().mul(addr u[0], 32, unsafeAddr sec[0], 32, cint(EC_curve25519))
  publish(addr u[0], 32)

proc ecdsaP256Sign(sec: var Secret) =
  var
    sig: array[64, byte]
    sk = EcPrivateKey(curve: cint(EC_secp256r1), x: addr sec[0], xlen: 32)
  discard ecdsaI31SignRaw(cast[ConstPtrEcImpl](ecGetDefault()), addr sha256Vtable,
                          unsafeAddr pub32[0], addr sk, addr sig[0])
  publish(addr sig[0], 64)

proc validSecret*(seed: byte): Secret =
  ## A secret that is valid for every case (an ECDSA private key must be below the curve order, so
  ## the first byte is 0). dudect uses validSecret(fixedSeed) as its fixed class.
  for i in 0 ..< 64:
    result[i] = byte((int(seed) * 131 + i * 17 + 5) and 0xff)
  result[0] = 0
  result[1] = result[1] or 1

const fixedSeed* = 7'u8

var burnSink: uint64

proc burn() {.noinline.} =
  ## Work that the compiler cannot drop (it writes a global): each byte that matches costs this,
  ## so the leak does not depend on how the compiler turns the loop below into code.
  var x = burnSink + 0x9E3779B97F4A7C15'u64
  for _ in 0 ..< 64:
    x = x xor (x shl 13)
    x = x xor (x shr 7)
    x = x xor (x shl 17)
  burnSink = x

proc leakyCompare(sec: var Secret) =
  # compares with the fixed class of dudect: that class runs the whole loop, the random one stops
  # at the first byte
  let reference = validSecret(fixedSeed)
  var same = true
  for i in 0 ..< 32:
    if sec[i] != reference[i]:
      same = false
      break
    burn()
  var v = cint(same)
  publish(addr v, 4)

let cases* = [
  Case(name: "aes128-gcm-encrypt", run: proc(s: var Secret) = gcmEncrypt(s, 16)),
  Case(name: "aes256-gcm-encrypt", run: proc(s: var Secret) = gcmEncrypt(s, 32)),
  Case(name: "aes256-gcm-decrypt-check-tag", run: gcmDecryptCheck),
  Case(name: "chacha20-poly1305-encrypt", run: proc(s: var Secret) = chachaPoly(s, true)),
  Case(name: "chacha20-poly1305-decrypt", run: proc(s: var Secret) = chachaPoly(s, false)),
  Case(name: "hmac-sha256", run: hmacSha256),
  Case(name: "hkdf-sha256", run: hkdfSha256),
  Case(name: "x25519", run: x25519),
  Case(name: "ecdsa-p256-sign", run: ecdsaP256Sign),
  Case(name: "control-leaky-compare", leaky: true, run: leakyCompare)]

proc caseByName*(name: string): int =
  for i, c in cases:
    if c.name == name: return i
  -1
