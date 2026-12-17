## Runs the Wycheproof vectors (tests/wycheproof/, pinned in tests/wycheproof/LOCK) against the
## wrapper: ECDSA P-256 (raw r||s, both this fork's patched verify and BearSSL's own, and DER),
## HMAC and HKDF with SHA-256 and SHA-384, AES-GCM, AES-CCM, ChaCha20-Poly1305, X25519, raw ECDH on
## P-256, P-384 and P-521 (the default implementation and br_ec_prime_i31), ECDSA verification on
## P-384 and P-521, RSA signatures (PKCS#1 v1.5 and PSS, 2048 to 4096 bits) and ML-KEM-768.
##
## `valid` must succeed and `invalid` must be refused. `acceptable` needs a decision recorded in
## `decisions` below for each of its flags; a vector with none fails the run (never a silent pass).
## A vector that is not run is counted with its reason in `skipped`, and each test prints how many
## ran, were accepted, were refused as expected and were skipped.

import std/[json, os, sets, strutils, tables]
import unittest2
import ../bearssl/[hash, hmac, kdf, ec, secp256r1_verify, aead, blockx, rsa, kem]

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

# Known deviations of BearSSL's own ECDSA verifiers on P-384/P-521, by file: the same two kinds as on
# P-256 above. DER: a missing leading 0 of r or s ("MissingZero"), a long-form length of the
# sequence, and r or s with leading zeros. Raw: a signature of the wrong size whose halves are
# padded with zeros ("incorrect size of signature"). Each must still deviate.
const
  rawDeviations = {
    "ecdsa_secp384r1_sha384_p1363_test.json": toHashSet([153, 155, 157, 159, 161, 163, 173, 175, 177, 179]),
    "ecdsa_secp384r1_sha512_p1363_test.json": toHashSet([191, 193, 195, 197, 199, 201, 211, 213, 215, 217]),
    "ecdsa_secp521r1_sha512_p1363_test.json": toHashSet([190, 192, 194, 196, 198, 200, 210, 212, 214, 216]),
  }.toTable
  derDeviations = {
    "ecdsa_secp384r1_sha384_test.json": toHashSet([6, 8, 84, 128]),
    "ecdsa_secp384r1_sha512_test.json": toHashSet([6, 7, 9, 85, 128]),
    "ecdsa_secp521r1_sha512_test.json": toHashSet([82, 126]),
  }.toTable

proc rawKnown(file: string): HashSet[int] = rawDeviations.getOrDefault(file)
proc derKnown(file: string): HashSet[int] = derDeviations.getOrDefault(file)

# Known deviations of BearSSL's RSA verification, by file (filled from what the vectors show).
const rsaDeviations = initTable[string, HashSet[int]]()

# Decisions on `acceptable` vectors: flag -> whether the wrapper must accept (a vector with several
# flags is accepted only if every decided flag says so). X25519 and the RSA MissingNull vector have them: Wycheproof
# calls every one `acceptable` because RFC 7748 lets an implementation refuse low-order points and
# an all-zero shared secret. BearSSL's c25519 multiplication does the computation of RFC 7748 and
# returns the result, so the decision is to accept, and to give the shared value Wycheproof lists.
const decisions = {
  "Ktv": true, "Twist": true, "SpecialPublicKey": true, "SmallPublicKey": true,
  "LowOrderPublic": true, "ZeroSharedSecret": true, "NonCanonicalPublic": true,
  "EdgeCaseShared": true, "EdgeCaseMultiplication": true,
  # RSA PKCS#1 v1.5: a DigestInfo whose AlgorithmIdentifier has no NULL parameters (RFC 8017 allows
  # only the NULL form when making a signature, and Wycheproof leaves the choice to a verifier).
  # BearSSL's br_rsa_pkcs1_vrfy accepts both forms on purpose, so the decision is to accept.
  "MissingNull": true,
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

proc digest(name: string, data: openArray[byte]): seq[byte] =
  ## SHA-2 of `data` through the wrapper ("SHA-256", "SHA-384" or "SHA-512").
  let p = if data.len > 0: unsafeAddr data[0] else: noData
  case name
  of "SHA-256":
    var ctx: Sha256Context
    result = newSeq[byte](32)
    sha256Init(ctx); sha256Update(ctx, p, csize_t data.len); sha256Out(ctx, addr result[0])
  of "SHA-384":
    var ctx: Sha384Context
    result = newSeq[byte](48)
    sha384Init(ctx); sha384Update(ctx, p, csize_t data.len); sha384Out(ctx, addr result[0])
  of "SHA-512":
    var ctx: Sha512Context
    result = newSeq[byte](64)
    sha512Init(ctx); sha512Update(ctx, p, csize_t data.len); sha512Out(ctx, addr result[0])
  else:
    doAssert false, "unknown hash " & name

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

proc runHmac(file, label: string, vtable: ptr HashClass, maxBits: int): bool =
  let doc = loadVectors(file)
  var t: Tally
  for group in doc["testGroups"]:
    let tagBits = group["tagSize"].getInt
    if tagBits mod 8 != 0 or tagBits == 0 or tagBits > maxBits:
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
        outBuf: array[64, byte]  # the longest hash we test is 48 bytes
      hmacKeyInit(kc, vtable, (if key.len > 0: unsafeAddr key[0] else: noData), csize_t key.len)
      hmacInit(ctx, kc, csize_t tagLen)
      if msg.len > 0:
        hmacUpdate(ctx, unsafeAddr msg[0], csize_t msg.len)
      let n = int(hmacOut(ctx, addr outBuf[0]))
      var same = n == tagLen and tag.len == tagLen
      if same:
        for i in 0 ..< tagLen:
          if outBuf[i] != tag[i]: same = false
      t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], same, tc["comment"].getStr)
  report label, t
  result = t.failures.len == 0


proc runHkdf(file, label: string, vtable: ptr HashClass): bool =
  let doc = loadVectors(file)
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
      hkdfInit(hc, vtable, (if salt.len > 0: unsafeAddr salt[0] else: addr hkdfNoSalt),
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
  report label, t
  result = t.failures.len == 0


proc runEcdsa(file, label: string, raw: bool): bool =
  ## ECDSA verification on P-256/384/521 through the default implementation (`raw`: r||s, else DER).
  ## BearSSL's own verifiers, not this fork's P-256 one (that has its own test above).
  let doc = loadVectors(file)
  var t: Tally
  for group in doc["testGroups"]:
    let curve = case group["publicKey"]["curve"].getStr
      of "secp256r1": cint(EC_secp256r1)
      of "secp384r1": cint(EC_secp384r1)
      of "secp521r1": cint(EC_secp521r1)
      else: cint(-1)
    var q = unhex(group["publicKey"]["uncompressed"].getStr)
    var pk = EcPublicKey(curve: max(curve, 0), q: addr q[0], qlen: csize_t(q.len))
    for tc in group["tests"]:
      if curve < 0:
        t.skip "curve " & group["publicKey"]["curve"].getStr
        continue
      let
        msg = unhex(tc["msg"].getStr)
        sig = unhex(tc["sig"].getStr)
        h = digest(group["sha"].getStr, msg)
        sigPtr: pointer = if sig.len > 0: unsafeAddr sig[0] else: noData
        vrfy = if raw: ecdsaVrfyRawGetDefault() else: ecdsaVrfyAsn1GetDefault()
        ok = vrfy(cast[ConstPtrEcImpl](ecGetDefault()), unsafeAddr h[0], csize_t h.len,
                  addr pk, sigPtr, csize_t sig.len) == 1
      t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr,
               (if raw: rawKnown(file) else: derKnown(file)))
  report label, t
  result = t.failures.len == 0

proc runCcm(file, label: string): bool =
  let doc = loadVectors(file)
  var t: Tally
  for group in doc["testGroups"]:
    let
      keyBits = group["keySize"].getInt
      ivBytes = group["ivSize"].getInt div 8
      tagBits = group["tagSize"].getInt
    if keyBits notin [128, 192, 256]:
      for _ in group["tests"]:
        t.skip "AES key of " & $keyBits & " bits"
      continue
    for tc in group["tests"]:
      let
        key = unhex(tc["key"].getStr)
        iv = unhex(tc["iv"].getStr)
        aad = unhex(tc["aad"].getStr)
        msg = unhex(tc["msg"].getStr)
        ct = unhex(tc["ct"].getStr)
        tag = unhex(tc["tag"].getStr)
        tagLen = tagBits div 8
      var
        keys: AesCtCtrcbcKeys
        ctx: CcmContext
        buf = if ct.len > 0: ct else: @[byte 0]
      aesCtCtrcbcInit(keys, unsafeAddr key[0], csize_t key.len)
      ccmInit(ctx, cast[ConstPtrPtrBlockCtrcbcClass](addr keys.vtable))
      # decrypt and check; ccmReset says 0 for a nonce or tag size that CCM does not allow
      var ok = ccmReset(ctx, (if iv.len > 0: unsafeAddr iv[0] else: noData), csize_t iv.len,
                        uint64 aad.len, uint64 ct.len, csize_t tagLen) == 1 and tag.len == tagLen
      if ok:
        if aad.len > 0:
          ccmAadInject(ctx, unsafeAddr aad[0], csize_t aad.len)
        ccmFlip(ctx)
        ccmRun(ctx, 0, addr buf[0], csize_t ct.len)
        ok = ccmCheckTag(ctx, unsafeAddr tag[0]) == 1
      t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr)
      if tc["result"].getStr == "valid" and ok and buf[0 ..< ct.len] != msg:
        t.failures.add "tcId " & $tc["tcId"].getInt & ": decrypted to another message"
      if tc["result"].getStr == "valid":
        var enc = if msg.len > 0: msg else: @[byte 0]
        var gen: array[16, byte]
        discard ccmReset(ctx, (if iv.len > 0: unsafeAddr iv[0] else: noData), csize_t iv.len,
                         uint64 aad.len, uint64 msg.len, csize_t tagLen)
        if aad.len > 0:
          ccmAadInject(ctx, unsafeAddr aad[0], csize_t aad.len)
        ccmFlip(ctx)
        ccmRun(ctx, 1, addr enc[0], csize_t msg.len)
        discard ccmGetTag(ctx, addr gen[0])
        if enc[0 ..< msg.len] != ct or gen[0 ..< tagLen] != tag:
          t.failures.add "tcId " & $tc["tcId"].getInt & ": encryption gave another ciphertext or tag"
  report label, t
  result = t.failures.len == 0

proc stripZeros(b: seq[byte]): seq[byte] =
  ## A Wycheproof integer is signed: a leading 00 when the top bit is set. BearSSL wants it without.
  var i = 0
  while i < b.len - 1 and b[i] == 0: inc i
  b[i .. ^1]

proc hashVtable(name: string): ptr HashClass =
  case name
  of "SHA-256": addr sha256Vtable
  of "SHA-384": addr sha384Vtable
  of "SHA-512": addr sha512Vtable
  else: nil

# the OID strings of the wrapper are constants: these are variables that have an address
let
  oid256 = HASH_OID_SHA256
  oid384 = HASH_OID_SHA384
  oid512 = HASH_OID_SHA512

proc hashOid(name: string): ConstPtrByte =
  case name
  of "SHA-256": cast[ConstPtrByte](unsafeAddr oid256[0])
  of "SHA-384": cast[ConstPtrByte](unsafeAddr oid384[0])
  of "SHA-512": cast[ConstPtrByte](unsafeAddr oid512[0])
  else: nil

proc runRsa(file, label: string, pss: bool): bool =
  ## RSA signature verification: PKCS#1 v1.5 (`br_rsa_pkcs1_vrfy` fills in the hash that the
  ## signature carries, and this compares it with the hash of the message) or PSS. BearSSL's RSA
  ## code handles moduli of up to 4096 bits.
  let doc = loadVectors(file)
  var t: Tally
  for group in doc["testGroups"]:
    var n = stripZeros(unhex(group["publicKey"]["modulus"].getStr))
    var e = stripZeros(unhex(group["publicKey"]["publicExponent"].getStr))
    var pk = RsaPublicKey(n: addr n[0], nlen: csize_t n.len, e: addr e[0], elen: csize_t e.len)
    let hashName = group["sha"].getStr
    for tc in group["tests"]:
      if group["keySize"].getInt > 4096:
        t.skip "modulus of " & $group["keySize"].getInt & " bits: BearSSL takes up to 4096"
        continue
      let
        msg = unhex(tc["msg"].getStr)
        sig = unhex(tc["sig"].getStr)
        h = digest(hashName, msg)
        sigPtr = if sig.len > 0: cast[ConstPtrByte](unsafeAddr sig[0]) else: cast[ConstPtrByte](noData)
      var ok: bool
      if pss:
        ok = rsaPssVrfyGetDefault()(sigPtr, csize_t sig.len, hashVtable(hashName),
               hashVtable(group["mgfSha"].getStr), unsafeAddr h[0], csize_t group["sLen"].getInt,
               addr pk) == 1
      else:
        var got: array[64, byte]
        ok = rsaPkcs1VrfyGetDefault()(sigPtr, csize_t sig.len, hashOid(hashName), csize_t h.len,
               addr pk, addr got[0]) == 1 and got[0 ..< h.len] == h
      t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr,
               rsaDeviations.getOrDefault(file))
  report label, t
  result = t.failures.len == 0

proc runMlkem(file, label: string): bool =
  ## ML-KEM-768 of the fork (the key exchange X25519MLKEM768 uses it): key generation from a seed,
  ## encapsulation with given coins, decapsulation (with implicit rejection), and the modulus check
  ## of an encapsulation key. The C API takes fixed sizes, so a vector with an input of another
  ## length cannot be passed to it and is counted as skipped, with the reason.
  let doc = loadVectors(file)
  var t: Tally
  var work = newSeq[byte](MLKEM768_WORK_LEN)
  let w = addr work[0]
  for group in doc["testGroups"]:
    for tc in group["tests"]:
      let
        id = tc["tcId"].getInt
        expected = tc["result"].getStr
        flags = if tc.hasKey("flags"): tc["flags"] else: newJArray()
        what = if tc.hasKey("comment"): tc["comment"].getStr else: ""
      template field(name: string): seq[byte] =
        (if tc.hasKey(name): unhex(tc[name].getStr) else: newSeq[byte]())
      let
        seed = field("seed")
        coins = field("m")
        ekWant = field("ek")
        dkWant = field("dk")
        c = field("c")
        kWant = field("K")
      var
        pk = newSeq[byte](MLKEM768_PUBLIC_LEN)
        sk = newSeq[byte](MLKEM768_SECRET_LEN)
        ss = newSeq[byte](MLKEM768_SS_LEN)
        ct = newSeq[byte](MLKEM768_CT_LEN)
      if tc.hasKey("seed"):
        # keygen (file mlkem_768_test and keygen_seed): the seed is the whole input
        if seed.len != MLKEM768_SEED_LEN:
          t.skip "the seed is not 64 bytes: the C API takes a fixed size"
          continue
        doAssert mlkem768Keygen(w, csize_t work.len, addr pk[0], addr sk[0], unsafeAddr seed[0]) == 1
        var ok = (ekWant.len == 0 or pk == ekWant) and (dkWant.len == 0 or sk == dkWant)
        if c.len > 0:
          if c.len != MLKEM768_CT_LEN:
            t.skip "the ciphertext is not 1088 bytes: the C API takes a fixed size"
            continue
          let r = mlkem768Decaps(w, csize_t work.len, addr ss[0], unsafeAddr c[0], addr sk[0])
          ok = ok and r == 1 and ss == kWant
        t.record(id, expected, flags, ok, what)
      elif tc.hasKey("m"):
        # encapsulation with given coins
        if ekWant.len != MLKEM768_PUBLIC_LEN or coins.len != MLKEM768_COINS_LEN:
          t.skip "the key or the coins have another size: the C API takes a fixed size"
          continue
        let checked = mlkem768CheckPublic(w, csize_t work.len, unsafeAddr ekWant[0]) == 1
        let r = mlkem768Encaps(w, csize_t work.len, addr ct[0], addr ss[0], unsafeAddr ekWant[0],
                               unsafeAddr coins[0])
        let ok = r == 1 and ct == c and ss == kWant
        t.record(id, expected, flags, ok, what)
        if checked != (expected == "valid"):
          t.failures.add "tcId " & $id & ": the modulus check says " & $checked & ", the vector is " & expected
      elif tc.hasKey("dk"):
        # decapsulation with an expanded key
        if dkWant.len != MLKEM768_SECRET_LEN or c.len != MLKEM768_CT_LEN:
          t.skip "the key or the ciphertext has another size: the C API takes a fixed size"
          continue
        let r = mlkem768Decaps(w, csize_t work.len, addr ss[0], unsafeAddr c[0], addr dkWant[0])
        t.record(id, expected, flags, r == 1 and ss == kWant, what)
  report label, t
  result = t.failures.len == 0

proc runEcdh(file, label: string, implName: string, impl: ptr EcImpl): bool =
  ## Raw ECDH through the EC implementation's `mul`: the peer's uncompressed point times the private
  ## scalar, and the X coordinate of the result is the shared secret. BearSSL's `mul` checks that the
  ## point is on the curve (and not the point at infinity) and returns 0 if not, so every `invalid`
  ## vector (invalid curve, wrong curve, bad encoding) must be refused. It has no point
  ## decompression: a valid or acceptable compressed point is counted as skipped, with that reason.
  let doc = loadVectors(file)
  var t: Tally
  for group in doc["testGroups"]:
    let curve = case group["curve"].getStr
      of "secp256r1": cint(EC_secp256r1)
      of "secp384r1": cint(EC_secp384r1)
      of "secp521r1": cint(EC_secp521r1)
      else: cint(-1)
    for tc in group["tests"]:
      if curve < 0:
        t.skip "curve " & group["curve"].getStr & " is not one of P-256, P-384, P-521"
        continue
      var
        point = unhex(tc["public"].getStr)
        scalar = unhex(tc["private"].getStr)
        shared = unhex(tc["shared"].getStr)
      let expected = tc["result"].getStr
      if expected != "invalid" and point.len > 0 and point[0] in {2'u8, 3'u8}:
        t.skip "compressed point: BearSSL does not decode them"
        continue
      # Wycheproof writes the private value as a signed integer: a leading 00 byte when the top bit is
      # set (33 bytes for P-256). BearSSL's P-256 `mul` refuses a scalar longer than the order (32 bytes)
      # while the generic one takes it; the caller strips the sign byte, so it is stripped here too.
      while scalar.len > 1 and scalar[0] == 0:
        scalar.delete(0)
      var xlen: csize_t
      let xoff = int(impl.xoff(curve, xlen))
      let ok = scalar.len > 0 and (block:
        let r = impl.mul((if point.len > 0: addr point[0] else: noData), csize_t point.len,
                         addr scalar[0], csize_t scalar.len, curve)
        r == 1 and point.len >= xoff + int(xlen) and point[xoff ..< xoff + int(xlen)] == shared)
      t.record(tc["tcId"].getInt, expected, tc["flags"], ok, tc["comment"].getStr)
  report label & " (" & implName & ")", t
  result = t.failures.len == 0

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
    check runHmac("hmac_sha256_test.json", "HMAC-SHA-256", addr sha256Vtable, 256)

  test "HMAC-SHA-384":
    check runHmac("hmac_sha384_test.json", "HMAC-SHA-384", addr sha384Vtable, 384)

  test "HKDF-SHA-256":
    check runHkdf("hkdf_sha256_test.json", "HKDF-SHA-256", addr sha256Vtable)

  test "HKDF-SHA-384":
    check runHkdf("hkdf_sha384_test.json", "HKDF-SHA-384", addr sha384Vtable)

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
        let r = ecGetDefault().mul(addr point[0], 32, unsafeAddr be[0], 32, cint(EC_curve25519))
        let ok = r == 1 and point == shared
        t.record(tc["tcId"].getInt, tc["result"].getStr, tc["flags"], ok, tc["comment"].getStr)
    report "X25519", t
    check t.failures.len == 0

  for (curveName, file) in [("P-256", "ecdh_secp256r1_ecpoint_test.json"),
                            ("P-384", "ecdh_secp384r1_ecpoint_test.json"),
                            ("P-521", "ecdh_secp521r1_ecpoint_test.json")]:
    test "ECDH " & curveName & " (default implementation)":
      check runEcdh(file, "ECDH " & curveName, "default", ecGetDefault())
    test "ECDH " & curveName & " (br_ec_prime_i31)":
      check runEcdh(file, "ECDH " & curveName, "prime_i31", addr ecPrimeI31)

  test "ECDSA P-384 SHA-384, DER":
    check runEcdsa("ecdsa_secp384r1_sha384_test.json", "ECDSA P-384 SHA-384 DER", false)
  test "ECDSA P-384 SHA-384, raw":
    check runEcdsa("ecdsa_secp384r1_sha384_p1363_test.json", "ECDSA P-384 SHA-384 raw", true)
  test "ECDSA P-384 SHA-512, DER":
    check runEcdsa("ecdsa_secp384r1_sha512_test.json", "ECDSA P-384 SHA-512 DER", false)
  test "ECDSA P-384 SHA-512, raw":
    check runEcdsa("ecdsa_secp384r1_sha512_p1363_test.json", "ECDSA P-384 SHA-512 raw", true)
  test "ECDSA P-521 SHA-512, DER":
    check runEcdsa("ecdsa_secp521r1_sha512_test.json", "ECDSA P-521 SHA-512 DER", false)
  test "ECDSA P-521 SHA-512, raw":
    check runEcdsa("ecdsa_secp521r1_sha512_p1363_test.json", "ECDSA P-521 SHA-512 raw", true)
  test "AES-CCM":
    check runCcm("aes_ccm_test.json", "AES-CCM")

  test "RSA PKCS#1 v1.5 2048 SHA-256":
    check runRsa("rsa_signature_2048_sha256_test.json", "RSA PKCS#1 v1.5 2048 SHA-256", false)

  test "RSA PKCS#1 v1.5 2048 SHA-384":
    check runRsa("rsa_signature_2048_sha384_test.json", "RSA PKCS#1 v1.5 2048 SHA-384", false)

  test "RSA PKCS#1 v1.5 2048 SHA-512":
    check runRsa("rsa_signature_2048_sha512_test.json", "RSA PKCS#1 v1.5 2048 SHA-512", false)

  test "RSA PKCS#1 v1.5 3072 SHA-256":
    check runRsa("rsa_signature_3072_sha256_test.json", "RSA PKCS#1 v1.5 3072 SHA-256", false)

  test "RSA PKCS#1 v1.5 3072 SHA-384":
    check runRsa("rsa_signature_3072_sha384_test.json", "RSA PKCS#1 v1.5 3072 SHA-384", false)

  test "RSA PKCS#1 v1.5 3072 SHA-512":
    check runRsa("rsa_signature_3072_sha512_test.json", "RSA PKCS#1 v1.5 3072 SHA-512", false)

  test "RSA PKCS#1 v1.5 4096 SHA-256":
    check runRsa("rsa_signature_4096_sha256_test.json", "RSA PKCS#1 v1.5 4096 SHA-256", false)

  test "RSA PKCS#1 v1.5 4096 SHA-384":
    check runRsa("rsa_signature_4096_sha384_test.json", "RSA PKCS#1 v1.5 4096 SHA-384", false)

  test "RSA PKCS#1 v1.5 4096 SHA-512":
    check runRsa("rsa_signature_4096_sha512_test.json", "RSA PKCS#1 v1.5 4096 SHA-512", false)

  test "RSA-PSS 2048 SHA-256":
    check runRsa("rsa_pss_2048_sha256_mgf1_32_test.json", "RSA-PSS 2048 SHA-256", true)

  test "RSA-PSS 2048 SHA-384":
    check runRsa("rsa_pss_2048_sha384_mgf1_48_test.json", "RSA-PSS 2048 SHA-384", true)

  test "RSA-PSS 3072 SHA-256":
    check runRsa("rsa_pss_3072_sha256_mgf1_32_test.json", "RSA-PSS 3072 SHA-256", true)

  test "RSA-PSS 4096 SHA-256":
    check runRsa("rsa_pss_4096_sha256_mgf1_32_test.json", "RSA-PSS 4096 SHA-256", true)

  test "RSA-PSS 4096 SHA-384":
    check runRsa("rsa_pss_4096_sha384_mgf1_48_test.json", "RSA-PSS 4096 SHA-384", true)

  test "RSA-PSS 4096 SHA-512":
    check runRsa("rsa_pss_4096_sha512_mgf1_32_test.json", "RSA-PSS 4096 SHA-512", true)

  test "ML-KEM-768 key generation from a seed":
    check runMlkem("mlkem_768_keygen_seed_test.json", "ML-KEM-768 keygen")
  test "ML-KEM-768 (seed, ciphertext, shared key)":
    check runMlkem("mlkem_768_test.json", "ML-KEM-768 decapsulation from seed")
  test "ML-KEM-768 encapsulation":
    check runMlkem("mlkem_768_encaps_test.json", "ML-KEM-768 encapsulation")
  test "ML-KEM-768 decapsulation key":
    check runMlkem("mlkem_768_semi_expanded_decaps_test.json", "ML-KEM-768 expanded key")
