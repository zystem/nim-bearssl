## Runs the Wycheproof vectors (tests/wycheproof/, pinned in tests/wycheproof/LOCK) against the
## wrapper: ECDSA P-256 (raw r||s, both this fork's patched verify and BearSSL's own, and DER),
## HMAC-SHA-256 and HKDF-SHA-256.
##
## `valid` must succeed and `invalid` must be refused. `acceptable` needs a decision recorded in
## `decisions` below for each of its flags; a vector with none fails the run (never a silent pass).
## A vector that is not run is counted with its reason in `skipped`, and each test prints how many
## ran, were accepted, were refused as expected and were skipped.

import std/[json, os, sets, strutils, tables]
import unittest2
import ../bearssl/[hash, hmac, kdf, ec, secp256r1_verify, aead, blockx]

{.used.}

const dir = currentSourcePath.rsplit({DirSep, AltSep}, 1)[0] & "/wycheproof"

# An empty input is passed as a pointer to this byte with length 0, never as NULL: BearSSL's C code
# does memcpy(x, p, 0), and a NULL there is undefined behaviour that UBSan stops on.
var dummyByte: byte
let noData = addr dummyByte

type
  Tally = object
    ran, accepted, refused, skipped, deviations: int
    skipReasons: Table[string, int]
    failures: seq[string]

# BearSSL's br_ecdsa_vrfy_raw takes a raw signature of any even length and accepts r and s padded
# with leading zeros (Wycheproof: "incorrect size of signature", invalid). This fork's own
# secp256r1_i31_vrfy_raw refuses them, and is tested without a table.
const stockRawDeviations = toHashSet([121, 123, 125, 127, 129, 131, 133, 135, 145, 147, 149, 151])

# BearSSL's DER decoder (br_ecdsa_asn1_to_raw) accepts some non-DER encodings: a missing leading 0
# of s (6), a long-form length of the sequence (8), and r or s with leading zeros (84, 128).
const stockDerDeviations = toHashSet([6, 8, 84, 128])

# BearSSL's br_gcm_reset takes an IV of length 0 and gives a result; GCM needs at least one byte
# (Wycheproof "0 size IV is not valid", invalid). Reported to the BearSSL project.
const gcmDeviations = toHashSet([311, 312, 313, 314, 315, 316])

# Decisions on `acceptable` vectors: flag -> whether the wrapper must accept (a vector with several
# flags is accepted only if every decided flag says so). Only X25519 has such vectors: Wycheproof
# calls every one `acceptable` because RFC 7748 lets an implementation refuse low-order points and
# an all-zero shared secret. BearSSL's c25519 multiplication does the computation of RFC 7748 and
# returns the result, so the decision is to accept, and to give the shared value Wycheproof lists.
const decisions = {
  "Ktv": true, "Twist": true, "SpecialPublicKey": true, "SmallPublicKey": true,
  "LowOrderPublic": true, "ZeroSharedSecret": true, "NonCanonicalPublic": true,
  "EdgeCaseShared": true, "EdgeCaseMultiplication": true,
}.toTable

proc unhex(s: string): seq[byte] =
  doAssert s.len mod 2 == 0, "odd hex string"
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[2 * i .. 2 * i + 1]))

proc `$`(t: Tally): string =
  result = "ran " & $t.ran & ", accepted " & $t.accepted & ", refused " & $t.refused &
           ", skipped " & $t.skipped & ", known deviations " & $t.deviations
  for reason, n in t.skipReasons:
    result.add "; skipped " & $n & ": " & reason

proc skip(t: var Tally, reason: string) =
  inc t.skipped
  t.skipReasons[reason] = t.skipReasons.getOrDefault(reason) + 1

proc record(t: var Tally, tcId: int, expected: string, flags: JsonNode, accepted: bool, what: string,
            known: HashSet[int] = initHashSet[int]()) =
  ## `known`: vectors on which BearSSL's own C code is known to differ from Wycheproof (see the
  ## tables below). They are counted, never passed silently: each must still differ, and a known
  ## deviation that is gone fails the run, so the table cannot go stale.
  inc t.ran
  if accepted: inc t.accepted else: inc t.refused
  var mustAccept: bool
  case expected
  of "valid":
    mustAccept = true
  of "invalid":
    mustAccept = false
  of "acceptable":
    var decided = false
    mustAccept = true
    for f in flags:
      if f.getStr in decisions:
        decided = true
        mustAccept = mustAccept and decisions[f.getStr]
    if not decided:
      t.failures.add "tcId " & $tcId & ": acceptable with no recorded decision (" & $flags & ")"
      return
  else:
    t.failures.add "tcId " & $tcId & ": unknown result " & expected
    return
  if tcId in known:
    if accepted == mustAccept:
      t.failures.add "tcId " & $tcId & ": a known deviation is gone, remove it from the table"
    else:
      inc t.deviations
    return
  if accepted != mustAccept:
    t.failures.add "tcId " & $tcId & " (" & what & "): " & expected & " but " &
                   (if accepted: "accepted" else: "refused") & ", flags " & $flags

proc sha256(data: openArray[byte]): array[32, byte] =
  var ctx: Sha256Context
  sha256Init(ctx)
  if data.len > 0:
    sha256Update(ctx, unsafeAddr data[0], uint data.len)
  sha256Out(ctx, addr result[0])

var lock: Table[string, string]
var lockLoaded = false

proc loadVectors(name: string): JsonNode =
  ## Parses tests/wycheproof/<name>, after checking its SHA-256 against LOCK.
  if not lockLoaded:
    for line in readFile(dir & "/LOCK").splitLines:
      let parts = line.splitWhitespace
      if parts.len == 3 and parts[0] == "sha256":
        lock[parts[2]] = parts[1]
    lockLoaded = true
  let text = readFile(dir & "/" & name)
  let h = sha256(text.toOpenArrayByte(0, text.high))
  var hex = ""
  for b in h: hex.add b.toHex(2).toLowerAscii
  doAssert lock.getOrDefault(name) == hex, name & ": SHA-256 " & hex & " is not the one in LOCK"
  parseJson(text)

proc report(name: string, t: Tally) =
  echo name, ": ", $t
  for f in t.failures:
    echo "  FAIL ", f

suite "Wycheproof":
  test "ECDSA secp256r1 SHA-256, raw r||s (p1363)":
    let doc = loadVectors("ecdsa_secp256r1_sha256_p1363_test.json")
    var patched, stock: Tally
    for group in doc["testGroups"]:
      if group["sha"].getStr != "SHA-256":
        for _ in group["tests"]:
          patched.skip "hash is not SHA-256"
          stock.skip "hash is not SHA-256"
        continue
      var q = unhex(group["publicKey"]["uncompressed"].getStr)
      var pk = EcPublicKey(curve: cint(EC_secp256r1), q: addr q[0], qlen: csize_t(q.len))
      for tc in group["tests"]:
        let
          msg = unhex(tc["msg"].getStr)
          sig = unhex(tc["sig"].getStr)
          h = sha256(msg)
          sigPtr: pointer = if sig.len > 0: unsafeAddr sig[0] else: noData
          tcId = tc["tcId"].getInt
          comment = tc["comment"].getStr
        let a = secp256r1_i31_vrfy_raw(unsafeAddr h[0], 32, addr pk, sigPtr, uint sig.len) == 1
        patched.record(tcId, tc["result"].getStr, tc["flags"], a, comment)
        let b = ecdsaVrfyRawGetDefault()(cast[ConstPtrEcImpl](ecGetDefault()), unsafeAddr h[0], 32,
                                         addr pk, sigPtr, csize_t sig.len) == 1
        stock.record(tcId, tc["result"].getStr, tc["flags"], b, comment, stockRawDeviations)
    report "p1363, this fork's secp256r1_i31_vrfy_raw", patched
    report "p1363, br_ecdsa_vrfy_raw (default)", stock
    check patched.failures.len == 0
    check stock.failures.len == 0

  test "ECDSA secp256r1 SHA-256, DER":
    let doc = loadVectors("ecdsa_secp256r1_sha256_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      if group["sha"].getStr != "SHA-256":
        for _ in group["tests"]:
          t.skip "hash is not SHA-256"
        continue
      var q = unhex(group["publicKey"]["uncompressed"].getStr)
      var pk = EcPublicKey(curve: cint(EC_secp256r1), q: addr q[0], qlen: csize_t(q.len))
      for tc in group["tests"]:
        let
          msg = unhex(tc["msg"].getStr)
          sig = unhex(tc["sig"].getStr)
          h = sha256(msg)
          sigPtr: pointer = if sig.len > 0: unsafeAddr sig[0] else: noData
          ok = ecdsaVrfyAsn1GetDefault()(cast[ConstPtrEcImpl](ecGetDefault()), unsafeAddr h[0], 32,
                                         addr pk, sigPtr, csize_t sig.len) == 1
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr,
                 stockDerDeviations)
    report "DER, br_ecdsa_vrfy_asn1 (default)", t
    check t.failures.len == 0

  test "HMAC-SHA-256":
    let doc = loadVectors("hmac_sha256_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      let tagBits = group["tagSize"].getInt
      if tagBits mod 8 != 0 or tagBits == 0 or tagBits > 256:
        for _ in group["tests"]:
          t.skip "tag size is " & $tagBits & " bits"
        continue
      let tagLen = tagBits div 8
      for tc in group["tests"]:
        let
          key = unhex(tc["key"].getStr)
          msg = unhex(tc["msg"].getStr)
          tag = unhex(tc["tag"].getStr)
        var
          kc: HmacKeyContext
          ctx: HmacContext
          outBuf: array[32, byte]
        hmacKeyInit(kc, addr sha256Vtable, (if key.len > 0: unsafeAddr key[0] else: noData), csize_t key.len)
        hmacInit(ctx, kc, csize_t tagLen)
        if msg.len > 0:
          hmacUpdate(ctx, unsafeAddr msg[0], csize_t msg.len)
        let n = int(hmacOut(ctx, addr outBuf[0]))
        var same = n == tagLen and tag.len == tagLen
        if same:
          for i in 0 ..< tagLen:
            if outBuf[i] != tag[i]: same = false
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], same, tc["comment"].getStr)
    report "HMAC-SHA-256", t
    check t.failures.len == 0

  test "HKDF-SHA-256":
    let doc = loadVectors("hkdf_sha256_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      for tc in group["tests"]:
        let
          ikm = unhex(tc["ikm"].getStr)
          salt = unhex(tc["salt"].getStr)
          info = unhex(tc["info"].getStr)
          okm = unhex(tc["okm"].getStr)
          size = tc["size"].getInt
        var
          hc: HkdfContext
          outBuf = newSeq[byte](max(size, 1))
        hkdfInit(hc, addr sha256Vtable, (if salt.len > 0: unsafeAddr salt[0] else: addr hkdfNoSalt),
                 csize_t salt.len)
        if ikm.len > 0:
          hkdfInject(hc, unsafeAddr ikm[0], csize_t ikm.len)
        hkdfFlip(hc)
        let n = int(hkdfProduce(hc, (if info.len > 0: unsafeAddr info[0] else: noData), csize_t info.len,
                                addr outBuf[0], csize_t size))
        # refused = produced fewer bytes than asked (the limit is 255 times the hash length)
        var same = n == size and okm.len == size
        if same:
          for i in 0 ..< size:
            if outBuf[i] != okm[i]: same = false
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], same, tc["comment"].getStr)
    report "HKDF-SHA-256", t
    check t.failures.len == 0

  test "AES-GCM":
    let doc = loadVectors("aes_gcm_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      let keyBits = group["keySize"].getInt
      let tagBits = group["tagSize"].getInt
      if keyBits notin [128, 192, 256]:
        for _ in group["tests"]:
          t.skip "AES key of " & $keyBits & " bits"
        continue
      if tagBits mod 8 != 0 or tagBits < 32 or tagBits > 128:
        for _ in group["tests"]:
          t.skip "tag of " & $tagBits & " bits"
        continue
      let tagLen = tagBits div 8
      for tc in group["tests"]:
        let
          key = unhex(tc["key"].getStr)
          iv = unhex(tc["iv"].getStr)
          aad = unhex(tc["aad"].getStr)
          msg = unhex(tc["msg"].getStr)
          ct = unhex(tc["ct"].getStr)
          tag = unhex(tc["tag"].getStr)
        var
          keys: AesCtCtrKeys
          ctx: GcmContext
          buf = if ct.len > 0: ct else: @[byte 0]
        aesCtCtrInit(keys, unsafeAddr key[0], csize_t key.len)
        gcmInit(ctx, cast[ConstPtrPtrBlockCtrClass](addr keys.vtable), ghashCtmul)
        gcmReset(ctx, (if iv.len > 0: unsafeAddr iv[0] else: noData), csize_t iv.len)
        if aad.len > 0:
          gcmAadInject(ctx, unsafeAddr aad[0], csize_t aad.len)
        gcmFlip(ctx)
        gcmRun(ctx, 0, addr buf[0], csize_t ct.len)
        let ok = tag.len == tagLen and gcmCheckTagTrunc(ctx, unsafeAddr tag[0], csize_t tagLen) == 1
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr,
                 gcmDeviations)
        if tc["result"].getStr == "valid" and ok and buf[0 ..< ct.len] != msg:
          t.failures.add "tcId " & $tc["tcId"].getInt & ": decrypted to another message"
        if tc["result"].getStr == "valid":
          # the other direction: encrypting the message gives the listed ciphertext and tag
          var enc = if msg.len > 0: msg else: @[byte 0]
          var gen: array[16, byte]
          gcmReset(ctx, (if iv.len > 0: unsafeAddr iv[0] else: noData), csize_t iv.len)
          if aad.len > 0:
            gcmAadInject(ctx, unsafeAddr aad[0], csize_t aad.len)
          gcmFlip(ctx)
          gcmRun(ctx, 1, addr enc[0], csize_t msg.len)
          gcmGetTagTrunc(ctx, addr gen[0], csize_t tagLen)
          if enc[0 ..< msg.len] != ct or gen[0 ..< tagLen] != tag:
            t.failures.add "tcId " & $tc["tcId"].getInt & ": encryption gave another ciphertext or tag"
    report "AES-GCM", t
    check t.failures.len == 0

  test "ChaCha20-Poly1305":
    let doc = loadVectors("chacha20_poly1305_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      let ivBits = group["ivSize"].getInt
      if ivBits != 96 or group["keySize"].getInt != 256 or group["tagSize"].getInt != 128:
        for _ in group["tests"]:
          t.skip "the API takes a 12-byte nonce, a 32-byte key and a 16-byte tag; the vector has " &
                 "another size"
        continue
      for tc in group["tests"]:
        let
          key = unhex(tc["key"].getStr)
          iv = unhex(tc["iv"].getStr)
          aad = unhex(tc["aad"].getStr)
          msg = unhex(tc["msg"].getStr)
          ct = unhex(tc["ct"].getStr)
          tag = unhex(tc["tag"].getStr)
        var
          buf = if ct.len > 0: ct else: @[byte 0]
          computed: array[16, byte]
        poly1305CtmulRun(unsafeAddr key[0], unsafeAddr iv[0], addr buf[0], csize_t ct.len,
                         (if aad.len > 0: unsafeAddr aad[0] else: noData), csize_t aad.len,
                         addr computed[0], chacha20CtRun, 0)
        let ok = tag.len == 16 and @computed == tag
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr)
        if tc["result"].getStr == "valid" and ok and buf[0 ..< ct.len] != msg:
          t.failures.add "tcId " & $tc["tcId"].getInt & ": decrypted to another message"
        if tc["result"].getStr == "valid":
          var enc = if msg.len > 0: msg else: @[byte 0]
          var gen: array[16, byte]
          poly1305CtmulRun(unsafeAddr key[0], unsafeAddr iv[0], addr enc[0], csize_t msg.len,
                           (if aad.len > 0: unsafeAddr aad[0] else: noData), csize_t aad.len,
                           addr gen[0], chacha20CtRun, 1)
          if enc[0 ..< msg.len] != ct or @gen != tag:
            t.failures.add "tcId " & $tc["tcId"].getInt & ": encryption gave another ciphertext or tag"
    report "ChaCha20-Poly1305", t
    check t.failures.len == 0

  test "X25519":
    let doc = loadVectors("x25519_test.json")
    var t: Tally
    for group in doc["testGroups"]:
      for tc in group["tests"]:
        var
          point = unhex(tc["public"].getStr)
          scalar = unhex(tc["private"].getStr)
          shared = unhex(tc["shared"].getStr)
        if point.len != 32 or scalar.len != 32:
          t.skip "public or private value is not 32 bytes"
          continue
        # BearSSL takes the u coordinate little-endian (as RFC 7748) and the scalar big-endian
        var be = scalar
        for i in 0 ..< 32:
          be[i] = scalar[31 - i]
        let r = ecC25519M64Get().mul(addr point[0], 32, unsafeAddr be[0], 32, cint(EC_curve25519))
        let ok = r == 1 and point == shared
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr)
    report "X25519", t
    check t.failures.len == 0
