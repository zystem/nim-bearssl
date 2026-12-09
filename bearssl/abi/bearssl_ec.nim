import ./[bearssl_hash, bearssl_rand, consttypes, csources, intx]

{.pragma: importcFunc, cdecl, gcsafe, noSideEffect, raises: [].}
{.used.}

{.compile: bearSrcPath & "ec/ec_all_m15.c".}
{.compile: bearSrcPath & "ec/ec_all_m31.c".}
{.compile: bearSrcPath & "ec/ec_c25519_i15.c".}
{.compile: bearSrcPath & "ec/ec_c25519_i31.c".}
{.compile: bearSrcPath & "ec/ec_c25519_m15.c".}
{.compile: bearSrcPath & "ec/ec_c25519_m31.c".}
{.compile: bearSrcPath & "ec/ec_c25519_m62.c".}
{.compile: bearSrcPath & "ec/ec_c25519_m64.c".}
{.compile: bearSrcPath & "ec/ec_curve25519.c".}
{.compile: bearSrcPath & "ec/ec_default.c".}
{.compile: bearSrcPath & "ec/ec_keygen.c".}
{.compile: bearSrcPath & "ec/ec_p256_m15.c".}
{.compile: bearSrcPath & "ec/ec_p256_m31.c".}
{.compile: bearSrcPath & "ec/ec_p256_m62.c".}
{.compile: bearSrcPath & "ec/ec_p256_m64.c".}
{.compile: bearSrcPath & "ec/ec_prime_i15.c".}
{.compile: bearSrcPath & "ec/ec_prime_i31.c".}
{.compile: bearSrcPath & "ec/ec_pubkey.c".}
{.compile: bearSrcPath & "ec/ec_secp256r1.c".}
{.compile: bearSrcPath & "ec/ec_secp384r1.c".}
{.compile: bearSrcPath & "ec/ec_secp521r1.c".}
{.compile: bearSrcPath & "ec/ecdsa_atr.c".}
{.compile: bearSrcPath & "ec/ecdsa_default_sign_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_default_sign_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_default_vrfy_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_default_vrfy_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_i15_bits.c".}
{.compile: bearSrcPath & "ec/ecdsa_i15_sign_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_i15_sign_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_i15_vrfy_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_i15_vrfy_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_i31_bits.c".}
{.compile: bearSrcPath & "ec/ecdsa_i31_sign_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_i31_sign_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_i31_vrfy_asn1.c".}
{.compile: bearSrcPath & "ec/ecdsa_i31_vrfy_raw.c".}
{.compile: bearSrcPath & "ec/ecdsa_rta.c".}

const
  EC_sect163k1* = 1
  EC_sect163r1* = 2
  EC_sect163r2* = 3
  EC_sect193r1* = 4
  EC_sect193r2* = 5
  EC_sect233k1* = 6
  EC_sect233r1* = 7
  EC_sect239k1* = 8
  EC_sect283k1* = 9
  EC_sect283r1* = 10
  EC_sect409k1* = 11
  EC_sect409r1* = 12
  EC_sect571k1* = 13
  EC_sect571r1* = 14
  EC_secp160k1* = 15
  EC_secp160r1* = 16
  EC_secp160r2* = 17
  EC_secp192k1* = 18
  EC_secp192r1* = 19
  EC_secp224k1* = 20
  EC_secp224r1* = 21
  EC_secp256k1* = 22
  EC_secp256r1* = 23
  EC_secp384r1* = 24
  EC_secp521r1* = 25
  EC_brainpoolP256r1* = 26
  EC_brainpoolP384r1* = 27
  EC_brainpoolP512r1* = 28
  EC_curve25519* = 29
  EC_curve448* = 30
  EC_KBUF_PRIV_MAX_SIZE* = 72
  EC_KBUF_PUB_MAX_SIZE* = 145

type
  ConstPtrEcImpl* {.importc: "const br_ec_impl *", header: "bearssl_ec.h", bycopy.} = pointer
  ConstPtrEcPrivateKey* {.importc: "const br_ec_private_key *", header: "bearssl_ec.h", bycopy.} = pointer
  ConstPtrEcPublicKey* {.importc: "const br_ec_public_key *", header: "bearssl_ec.h", bycopy.} = pointer

  EcPublicKey* {.importc: "br_ec_public_key", header: "bearssl_ec.h", bycopy.} = object
    curve* {.importc: "curve".}: cint
    q* {.importc: "q".}: ptr byte
    qlen* {.importc: "qlen".}: csize_t

  EcPrivateKey* {.importc: "br_ec_private_key", header: "bearssl_ec.h", bycopy.} = object
    curve* {.importc: "curve".}: cint
    x* {.importc: "x".}: ptr byte
    xlen* {.importc: "xlen".}: csize_t

  EcImpl* {.importc: "br_ec_impl", header: "bearssl_ec.h", bycopy.} = object
    supportedCurves* {.importc: "supported_curves".}: uint32
    generator* {.importc: "generator".}: proc (curve: cint;
        len: var csize_t): ConstPtrByte {.importcFunc.}
    order* {.importc: "order".}: proc (curve: cint; len: var csize_t): ConstPtrByte {.importcFunc.}
    xoff* {.importc: "xoff".}: proc (curve: cint; len: var csize_t): csize_t {.importcFunc.}
    mul* {.importc: "mul".}: proc (g: ptr byte; glen: csize_t; x: ConstPtrByte; xlen: csize_t;
        curve: cint): uint32 {.importcFunc.}
    mulgen* {.importc: "mulgen".}: proc (r: ptr byte; x: ConstPtrByte; xlen: csize_t;
        curve: cint): csize_t {.importcFunc.}
    muladd* {.importc: "muladd".}: proc (a: ptr byte; b: ConstPtrByte; len: csize_t;
        x: ConstPtrByte; xlen: csize_t; y: ConstPtrByte; ylen: csize_t;
        curve: cint): uint32 {.importcFunc.}

  EcdsaSign* {.importc: "br_ecdsa_sign", header: "bearssl_ec.h".} = proc (impl: ConstPtrEcImpl;
      hf: ConstPtrHashClass; hashValue: ConstPointer; sk: ConstPtrEcPrivateKey;
      sig: pointer): csize_t {.importcFunc.}
  EcdsaVrfy* {.importc: "br_ecdsa_vrfy", header: "bearssl_ec.h".} = proc (impl: ConstPtrEcImpl;
      hash: ConstPointer; hashLen: csize_t; pk: ConstPtrEcPublicKey; sig: ConstPointer;
      sigLen: csize_t): uint32 {.importcFunc.}

var ecPrimeI31* {.importc: "br_ec_prime_i31", header: "bearssl_ec.h".}: EcImpl
var ecPrimeI15* {.importc: "br_ec_prime_i15", header: "bearssl_ec.h".}: EcImpl
var ecP256M15* {.importc: "br_ec_p256_m15", header: "bearssl_ec.h".}: EcImpl
var ecP256M31* {.importc: "br_ec_p256_m31", header: "bearssl_ec.h".}: EcImpl
var ecP256M62* {.importc: "br_ec_p256_m62", header: "bearssl_ec.h".}: EcImpl
var ecP256M64* {.importc: "br_ec_p256_m64", header: "bearssl_ec.h".}: EcImpl
var ecC25519I15* {.importc: "br_ec_c25519_i15", header: "bearssl_ec.h".}: EcImpl
var ecC25519I31* {.importc: "br_ec_c25519_i31", header: "bearssl_ec.h".}: EcImpl
var ecC25519M15* {.importc: "br_ec_c25519_m15", header: "bearssl_ec.h".}: EcImpl
var ecC25519M31* {.importc: "br_ec_c25519_m31", header: "bearssl_ec.h".}: EcImpl
var ecC25519M62* {.importc: "br_ec_c25519_m62", header: "bearssl_ec.h".}: EcImpl
var ecC25519M64* {.importc: "br_ec_c25519_m64", header: "bearssl_ec.h".}: EcImpl
var ecAllM15* {.importc: "br_ec_all_m15", header: "bearssl_ec.h".}: EcImpl
var ecAllM31* {.importc: "br_ec_all_m31", header: "bearssl_ec.h".}: EcImpl

proc ecP256M62Get*(): ptr EcImpl {.importcFunc, importc: "br_ec_p256_m62_get",
    header: "bearssl_ec.h".}

proc ecP256M64Get*(): ptr EcImpl {.importcFunc, importc: "br_ec_p256_m64_get",
    header: "bearssl_ec.h".}

proc ecC25519M62Get*(): ptr EcImpl {.importcFunc, importc: "br_ec_c25519_m62_get",
    header: "bearssl_ec.h".}

proc ecC25519M64Get*(): ptr EcImpl {.importcFunc, importc: "br_ec_c25519_m64_get",
    header: "bearssl_ec.h".}

proc ecGetDefault*(): ptr EcImpl {.importcFunc, importc: "br_ec_get_default",
    header: "bearssl_ec.h".}

proc ecdsaRawToAsn1*(sig: pointer; sigLen: csize_t): csize_t {.importcFunc,
    importc: "br_ecdsa_raw_to_asn1", header: "bearssl_ec.h".}

proc ecdsaAsn1ToRaw*(sig: pointer; sigLen: csize_t): csize_t {.importcFunc,
    importc: "br_ecdsa_asn1_to_raw", header: "bearssl_ec.h".}

proc ecdsaI31SignAsn1*(impl: ConstPtrEcImpl; hf: ConstPtrHashClass; hashValue: ConstPointer;
    sk: ConstPtrEcPrivateKey; sig: pointer): csize_t {.importcFunc,
    importc: "br_ecdsa_i31_sign_asn1", header: "bearssl_ec.h".}

proc ecdsaI31SignRaw*(impl: ConstPtrEcImpl; hf: ConstPtrHashClass; hashValue: ConstPointer;
    sk: ConstPtrEcPrivateKey; sig: pointer): csize_t {.importcFunc,
    importc: "br_ecdsa_i31_sign_raw", header: "bearssl_ec.h".}

proc ecdsaI31VrfyAsn1*(impl: ConstPtrEcImpl; hash: ConstPointer; hashLen: csize_t;
    pk: ConstPtrEcPublicKey; sig: ConstPointer; sigLen: csize_t): uint32 {.importcFunc,
    importc: "br_ecdsa_i31_vrfy_asn1", header: "bearssl_ec.h".}

proc ecdsaI31VrfyRaw*(impl: ConstPtrEcImpl; hash: ConstPointer; hashLen: csize_t;
    pk: ConstPtrEcPublicKey; sig: ConstPointer; sigLen: csize_t): uint32 {.importcFunc,
    importc: "br_ecdsa_i31_vrfy_raw", header: "bearssl_ec.h".}

proc ecdsaI15SignAsn1*(impl: ConstPtrEcImpl; hf: ConstPtrHashClass; hashValue: ConstPointer;
    sk: ConstPtrEcPrivateKey; sig: pointer): csize_t {.importcFunc,
    importc: "br_ecdsa_i15_sign_asn1", header: "bearssl_ec.h".}

proc ecdsaI15SignRaw*(impl: ConstPtrEcImpl; hf: ConstPtrHashClass; hashValue: ConstPointer;
    sk: ConstPtrEcPrivateKey; sig: pointer): csize_t {.importcFunc,
    importc: "br_ecdsa_i15_sign_raw", header: "bearssl_ec.h".}

proc ecdsaI15VrfyAsn1*(impl: ConstPtrEcImpl; hash: ConstPointer; hashLen: csize_t;
    pk: ConstPtrEcPublicKey; sig: ConstPointer; sigLen: csize_t): uint32 {.importcFunc,
    importc: "br_ecdsa_i15_vrfy_asn1", header: "bearssl_ec.h".}

proc ecdsaI15VrfyRaw*(impl: ConstPtrEcImpl; hash: ConstPointer; hashLen: csize_t;
    pk: ConstPtrEcPublicKey; sig: ConstPointer; sigLen: csize_t): uint32 {.importcFunc,
    importc: "br_ecdsa_i15_vrfy_raw", header: "bearssl_ec.h".}

proc ecdsaSignAsn1GetDefault*(): EcdsaSign {.importcFunc,
    importc: "br_ecdsa_sign_asn1_get_default", header: "bearssl_ec.h".}

proc ecdsaSignRawGetDefault*(): EcdsaSign {.importcFunc, importc: "br_ecdsa_sign_raw_get_default",
    header: "bearssl_ec.h".}

proc ecdsaVrfyAsn1GetDefault*(): EcdsaVrfy {.importcFunc,
    importc: "br_ecdsa_vrfy_asn1_get_default", header: "bearssl_ec.h".}

proc ecdsaVrfyRawGetDefault*(): EcdsaVrfy {.importcFunc, importc: "br_ecdsa_vrfy_raw_get_default",
    header: "bearssl_ec.h".}

proc ecKeygen*(rngCtx: PrngClassPointerConst; impl: ptr EcImpl; sk: ptr EcPrivateKey;
    kbuf: pointer; curve: cint): csize_t {.importcFunc, importc: "br_ec_keygen",
    header: "bearssl_ec.h".}

proc ecComputePub*(impl: ptr EcImpl; pk: ptr EcPublicKey; kbuf: pointer;
    sk: ptr EcPrivateKey): csize_t {.importcFunc, importc: "br_ec_compute_pub",
    header: "bearssl_ec.h".}
