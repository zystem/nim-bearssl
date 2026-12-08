## ML-KEM-768 of BearSSL (inc/bearssl_kem.h) and the switch of X25519MLKEM768 in the SSL
## engine (br_ssl_engine_set_tls13_mlkem768). The Nim modules compile these C files but have no
## Nim procs for them yet, so they are imported here directly.

import
  unittest2,
  ../bearssl/[rand, ssl, x509]

{.used.}

const
  PublicLen = 1184
  SecretLen = 2400
  CtLen = 1088
  SsLen = 32
  SeedLen = 64
  CoinsLen = 32
  WorkLen = 15360
  EngineWorkLen = 1216 + 2400 + WorkLen # BR_SSL_TLS13_MLKEM768_WORK_LEN

{.pragma: kem, importc, cdecl, header: "bearssl_kem.h".}

proc br_mlkem768_keygen(work: pointer, workLen: csize_t, pk, sk, seed: pointer): cint {.kem.}
proc br_mlkem768_encaps(
  work: pointer, workLen: csize_t, ct, ss, pk, coins: pointer
): cint {.kem.}
proc br_mlkem768_decaps(work: pointer, workLen: csize_t, ss, ct, sk: pointer): cint {.kem.}
proc br_mlkem768_check_public(work: pointer, workLen: csize_t, pk: pointer): cint {.kem.}
proc br_ssl_engine_set_tls13_mlkem768(
  cc: ptr SslEngineContext, work: pointer, workLen: csize_t
): cint {.importc, cdecl, header: "bearssl_ssl.h".}

proc randomBytes[N: static int](rng: ref HmacDrbgContext): array[N, byte] =
  rng[].generate(result)

suite "ML-KEM-768":
  test "the sizes are the ones of the C header":
    var x: cint
    {.emit: [x, " = BR_MLKEM768_PUBLIC_LEN == ", PublicLen, " && BR_MLKEM768_SECRET_LEN == ",
      SecretLen, " && BR_MLKEM768_CT_LEN == ", CtLen, " && BR_MLKEM768_SS_LEN == ", SsLen,
      " && BR_MLKEM768_SEED_LEN == ", SeedLen, " && BR_MLKEM768_COINS_LEN == ", CoinsLen,
      " && BR_MLKEM768_WORK_LEN == ", WorkLen, " && BR_SSL_TLS13_MLKEM768_WORK_LEN == ",
      EngineWorkLen, ";"].}
    check x == 1

  test "both sides get the same secret; a changed ciphertext gives another":
    let rng = HmacDrbgContext.new()
    var
      work = newSeq[byte](WorkLen)
      pk: array[PublicLen, byte]
      sk: array[SecretLen, byte]
      ct: array[CtLen, byte]
      ssA, ssB, ssC: array[SsLen, byte]
    var seed = randomBytes[SeedLen](rng)
    var coins = randomBytes[CoinsLen](rng)
    check br_mlkem768_keygen(addr work[0], WorkLen, addr pk, addr sk, addr seed) == 1
    check br_mlkem768_check_public(addr work[0], WorkLen, addr pk) == 1
    check br_mlkem768_encaps(addr work[0], WorkLen, addr ct, addr ssA, addr pk, addr coins) == 1
    check br_mlkem768_decaps(addr work[0], WorkLen, addr ssB, addr ct, addr sk) == 1
    check ssA == ssB
    ct[0] = ct[0] xor 1
    check br_mlkem768_decaps(addr work[0], WorkLen, addr ssC, addr ct, addr sk) == 1
    check ssC != ssA

  test "a work area that is too small is refused":
    # WORK_LEN has room to spare (alignment), so WORK_LEN - 1 can still work; a key pair needs
    # far more than 1 KiB
    var
      work = newSeq[byte](1024)
      pk: array[PublicLen, byte]
      sk: array[SecretLen, byte]
      seed: array[SeedLen, byte]
    check br_mlkem768_keygen(addr work[0], csize_t(work.len), addr pk, addr sk, addr seed) == 0

suite "X25519MLKEM768 in the SSL engine":
  test "on with a work area of the full size, off with a smaller one or none":
    var cc: SslClientContext
    var x509: X509MinimalContext
    sslClientInitFull(cc, addr x509, nil, 0)
    var work = newSeq[byte](EngineWorkLen)
    check br_ssl_engine_set_tls13_mlkem768(addr cc.eng, addr work[0], EngineWorkLen) == 1
    check br_ssl_engine_set_tls13_mlkem768(addr cc.eng, addr work[0], EngineWorkLen - 1) == 0
    check br_ssl_engine_set_tls13_mlkem768(addr cc.eng, nil, 0) == 0
