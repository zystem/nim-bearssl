## ML-KEM-768 (bearssl/kem), the switch of X25519MLKEM768 in the SSL engine and the TLS 1.3
## key schedule (bearssl/tls13), through the procs that regenerate.sh makes from the headers.

import
  std/strutils,
  unittest2,
  ../bearssl/[hash, kem, rand, ssl, tls13, x509]

{.used.}

proc randomBytes[N: static int](rng: ref HmacDrbgContext): array[N, byte] =
  rng[].generate(result)

proc toHex(a: openArray[byte]): string =
  for b in a:
    result.add b.toHex.toLowerAscii

suite "ML-KEM-768":
  test "the sizes are the ones of the C header":
    var x: cint
    {.emit: [x, " = BR_MLKEM768_PUBLIC_LEN == ", MLKEM768_PUBLIC_LEN,
      " && BR_MLKEM768_SECRET_LEN == ", MLKEM768_SECRET_LEN, " && BR_MLKEM768_CT_LEN == ",
      MLKEM768_CT_LEN, " && BR_MLKEM768_SS_LEN == ", MLKEM768_SS_LEN,
      " && BR_MLKEM768_SEED_LEN == ", MLKEM768_SEED_LEN, " && BR_MLKEM768_COINS_LEN == ",
      MLKEM768_COINS_LEN, " && BR_MLKEM768_WORK_LEN == ", MLKEM768_WORK_LEN,
      " && BR_SSL_TLS13_MLKEM768_WORK_LEN == ", SSL_TLS13_MLKEM768_WORK_LEN, ";"].}
    check x == 1

  test "both sides get the same secret; a changed ciphertext gives another":
    let rng = HmacDrbgContext.new()
    var
      work = newSeq[byte](MLKEM768_WORK_LEN)
      pk: array[MLKEM768_PUBLIC_LEN, byte]
      sk: array[MLKEM768_SECRET_LEN, byte]
      ct: array[MLKEM768_CT_LEN, byte]
      ssA, ssB, ssC: array[MLKEM768_SS_LEN, byte]
    let
      seed = randomBytes[MLKEM768_SEED_LEN](rng)
      coins = randomBytes[MLKEM768_COINS_LEN](rng)
      w = addr work[0]
      wl = csize_t(work.len)
    check mlkem768Keygen(w, wl, addr pk, addr sk, addr seed) == 1
    check mlkem768CheckPublic(w, wl, addr pk) == 1
    check mlkem768Encaps(w, wl, addr ct, addr ssA, addr pk, addr coins) == 1
    check mlkem768Decaps(w, wl, addr ssB, addr ct, addr sk) == 1
    check ssA == ssB
    ct[0] = ct[0] xor 1
    check mlkem768Decaps(w, wl, addr ssC, addr ct, addr sk) == 1
    check ssC != ssA

  test "a work area that is too small is refused":
    # WORK_LEN has room to spare (alignment), so WORK_LEN - 1 can still work; a key pair needs
    # far more than 1 KiB
    var
      work = newSeq[byte](1024)
      pk: array[MLKEM768_PUBLIC_LEN, byte]
      sk: array[MLKEM768_SECRET_LEN, byte]
      seed: array[MLKEM768_SEED_LEN, byte]
    check mlkem768Keygen(addr work[0], csize_t(work.len), addr pk, addr sk, addr seed) == 0

suite "TLS 1.3 in the SSL engine":
  test "X25519MLKEM768 is on with a work area of the full size, off with a smaller one or none":
    var cc: SslClientContext
    var x509: X509MinimalContext
    sslClientInitFull(cc, addr x509, nil, 0)
    var work = newSeq[byte](SSL_TLS13_MLKEM768_WORK_LEN)
    let n = csize_t(work.len)
    check sslEngineSetTls13Mlkem768(cc.eng, addr work[0], n) == 1
    check sslEngineSetTls13Mlkem768(cc.eng, addr work[0], n - 1) == 0
    check sslEngineSetTls13Mlkem768(cc.eng, nil, 0) == 0

  test "TLS 1.3 is in the versions and nothing is negotiated before a handshake":
    check TLS13 == 0x0304
    var cc: SslClientContext
    var x509: X509MinimalContext
    sslClientInitFull(cc, addr x509, nil, 0)
    sslEngineSetVersions(cc.eng, TLS12, TLS13)
    check cc.eng.versionMax == TLS13
    check sslEngineTls13Resumed(cc.eng) == 0
    check sslEngineTls13TicketCount(cc.eng) == 0

suite "TLS 1.3 key schedule":
  test "early secret and `derived` without a PSK (RFC 8448, section 3)":
    var ks: Tls13KsContext
    tls13KsInit(ks, addr sha256Vtable, nil, 0)
    check toHex(ks.secret.toOpenArray(0, 31)) ==
      "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    var empty: array[32, byte] # SHA-256 of the empty transcript
    var sc: Sha256Context
    sha256Init(sc)
    sha256Out(sc, addr empty)
    var derived: array[32, byte]
    tls13DeriveSecret(addr sha256Vtable, addr ks.secret, "derived", addr empty, addr derived)
    check toHex(derived) == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
