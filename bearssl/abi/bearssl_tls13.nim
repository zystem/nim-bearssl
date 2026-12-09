import ./[bearssl_block, bearssl_hash, consttypes, csources]

{.pragma: importcFunc, cdecl, gcsafe, noSideEffect, raises: [].}
{.used.}

{.compile: bearSrcPath & "ssl/ssl_rec13_chapol.c".}
{.compile: bearSrcPath & "ssl/ssl_rec13_gcm.c".}
{.compile: bearSrcPath & "ssl/ssl_tls13_ks.c".}

type
  ConstPtrConstPtrSslrec13InClass* {.importc: "const br_sslrec13_in_class *const *", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrConstPtrSslrec13OutClass* {.importc: "const br_sslrec13_out_class *const *", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13InChapolClass* {.importc: "const br_sslrec13_in_chapol_class**", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13InClass* {.importc: "const br_sslrec13_in_class**", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13InGcmClass* {.importc: "const br_sslrec13_in_gcm_class**", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13OutChapolClass* {.importc: "const br_sslrec13_out_chapol_class**", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13OutClass* {.importc: "const br_sslrec13_out_class**", header: "bearssl_tls13.h", bycopy.} = pointer
  ConstPtrPtrSslrec13OutGcmClass* {.importc: "const br_sslrec13_out_gcm_class**", header: "bearssl_tls13.h", bycopy.} = pointer

const
  TLS13_MAX_HASH_LEN* = 48


type
  Tls13KsContext* {.importc: "br_tls13_ks_context", header: "bearssl_tls13.h", bycopy.} = object
    dig* {.importc: "dig".}: ptr HashClass
    secret* {.importc: "secret".}: array[TLS13_MAX_HASH_LEN, byte]



proc tls13KsInit*(kc: var Tls13KsContext; dig: ptr HashClass; psk: ConstPointer;
                 pskLen: csize_t) {.importcFunc, importc: "br_tls13_ks_init",
                                  header: "bearssl_tls13.h".}

proc tls13KsAdvance*(kc: var Tls13KsContext; ikm: ConstPointer; ikmLen: csize_t) {.
    importcFunc, importc: "br_tls13_ks_advance", header: "bearssl_tls13.h".}

proc tls13ExpandLabel*(dig: ptr HashClass; secret: ConstPointer; label: ConstCstring;
                      context: ConstPointer; contextLen: csize_t; `out`: pointer;
                      outLen: csize_t) {.importcFunc, importc: "br_tls13_expand_label",
                                       header: "bearssl_tls13.h".}

proc tls13ExpandLabelChecked*(dig: ptr HashClass; secret: ConstPointer;
                             label: ConstCstring; context: ConstPointer;
                             contextLen: csize_t; `out`: pointer; outLen: csize_t): cint {.
    importcFunc, importc: "br_tls13_expand_label_checked", header: "bearssl_tls13.h".}

proc tls13DeriveSecret*(dig: ptr HashClass; secret: ConstPointer; label: ConstCstring;
                       transcriptHash: ConstPointer; `out`: pointer) {.importcFunc,
    importc: "br_tls13_derive_secret", header: "bearssl_tls13.h".}

proc tls13TrafficKeys*(dig: ptr HashClass; secret: ConstPointer; keyLen: csize_t;
                      key: pointer; iv: pointer) {.importcFunc,
    importc: "br_tls13_traffic_keys", header: "bearssl_tls13.h".}

proc tls13FinishedKey*(dig: ptr HashClass; secret: ConstPointer; `out`: pointer) {.
    importcFunc, importc: "br_tls13_finished_key", header: "bearssl_tls13.h".}

proc tls13NextTrafficSecret*(dig: ptr HashClass; secret: ConstPointer; `out`: pointer) {.
    importcFunc, importc: "br_tls13_next_traffic_secret", header: "bearssl_tls13.h".}

type
  Sslrec13InClass* {.importc: "br_sslrec13_in_class", header: "bearssl_tls13.h",
                    bycopy.} = object
    contextSize* {.importc: "context_size".}: csize_t
    checkLength* {.importc: "check_length".}: proc (
        ctx: ConstPtrConstPtrSslrec13InClass; recordLen: csize_t): cint {.importcFunc.}
    decrypt* {.importc: "decrypt".}: proc (ctx: ConstPtrPtrSslrec13InClass;
                                       payload: pointer; len: var csize_t;
                                       innerType: ptr cint): ptr byte {.importcFunc.}



type
  Sslrec13OutClass* {.importc: "br_sslrec13_out_class", header: "bearssl_tls13.h",
                     bycopy.} = object
    contextSize* {.importc: "context_size".}: csize_t
    maxPlaintext* {.importc: "max_plaintext".}: proc (
        ctx: ConstPtrConstPtrSslrec13OutClass; start: ptr csize_t; `end`: ptr csize_t) {.
        importcFunc.}
    encrypt* {.importc: "encrypt".}: proc (ctx: ConstPtrPtrSslrec13OutClass;
                                       innerType: cint; plaintext: pointer;
                                       len: var csize_t): ptr byte {.importcFunc.}



type
  Sslrec13InGcmClass* {.importc: "br_sslrec13_in_gcm_class",
                       header: "bearssl_tls13.h", bycopy.} = object
    inner* {.importc: "inner".}: Sslrec13InClass
    init* {.importc: "init".}: proc (ctx: ConstPtrPtrSslrec13InGcmClass;
                                 bcImpl: ConstPtrBlockCtrClass; key: ConstPointer;
                                 keyLen: csize_t; ghImpl: Ghash; iv: ConstPointer) {.
        importcFunc.}



type
  Sslrec13OutGcmClass* {.importc: "br_sslrec13_out_gcm_class",
                        header: "bearssl_tls13.h", bycopy.} = object
    inner* {.importc: "inner".}: Sslrec13OutClass
    init* {.importc: "init".}: proc (ctx: ConstPtrPtrSslrec13OutGcmClass;
                                 bcImpl: ConstPtrBlockCtrClass; key: ConstPointer;
                                 keyLen: csize_t; ghImpl: Ghash; iv: ConstPointer) {.
        importcFunc.}



var sslrec13InGcmVtable* {.importc: "br_sslrec13_in_gcm_vtable", header: "bearssl_tls13.h".}: Sslrec13InGcmClass


var sslrec13OutGcmVtable* {.importc: "br_sslrec13_out_gcm_vtable", header: "bearssl_tls13.h".}: Sslrec13OutGcmClass


type
  INNER_C_UNION_bearssl_tls13_1* {.importc: "br_sslrec13_gcm_context::no_name",
                                    header: "bearssl_tls13.h", bycopy, union.} = object
    gen* {.importc: "gen".}: ConstPointer
    `in`* {.importc: "in".}: ptr Sslrec13InGcmClass
    `out`* {.importc: "out".}: ptr Sslrec13OutGcmClass

  INNER_C_UNION_bearssl_tls13_2* {.importc: "br_sslrec13_gcm_context::no_name",
                                    header: "bearssl_tls13.h", bycopy, union.} = object
    vtable* {.importc: "vtable".}: ptr BlockCtrClass
    aes* {.importc: "aes".}: AesGenCtrKeys

  Sslrec13GcmContext* {.importc: "br_sslrec13_gcm_context",
                       header: "bearssl_tls13.h", bycopy.} = object
    vtable* {.importc: "vtable".}: INNER_C_UNION_bearssl_tls13_1
    seq* {.importc: "seq".}: uint64
    bc* {.importc: "bc".}: INNER_C_UNION_bearssl_tls13_2
    gh* {.importc: "gh".}: Ghash
    iv* {.importc: "iv".}: array[12, byte]
    h* {.importc: "h".}: array[16, byte]



type
  Sslrec13InChapolClass* {.importc: "br_sslrec13_in_chapol_class",
                          header: "bearssl_tls13.h", bycopy.} = object
    inner* {.importc: "inner".}: Sslrec13InClass
    init* {.importc: "init".}: proc (ctx: ConstPtrPtrSslrec13InChapolClass;
                                 ichacha: Chacha20Run; ipoly: Poly1305Run;
                                 key: ConstPointer; iv: ConstPointer) {.importcFunc.}



type
  Sslrec13OutChapolClass* {.importc: "br_sslrec13_out_chapol_class",
                           header: "bearssl_tls13.h", bycopy.} = object
    inner* {.importc: "inner".}: Sslrec13OutClass
    init* {.importc: "init".}: proc (ctx: ConstPtrPtrSslrec13OutChapolClass;
                                 ichacha: Chacha20Run; ipoly: Poly1305Run;
                                 key: ConstPointer; iv: ConstPointer) {.importcFunc.}



var sslrec13InChapolVtable* {.importc: "br_sslrec13_in_chapol_vtable", header: "bearssl_tls13.h".}: Sslrec13InChapolClass


var sslrec13OutChapolVtable* {.importc: "br_sslrec13_out_chapol_vtable", header: "bearssl_tls13.h".}: Sslrec13OutChapolClass


type
  INNER_C_UNION_bearssl_tls13_3* {.importc: "br_sslrec13_chapol_context::no_name",
                                    header: "bearssl_tls13.h", bycopy, union.} = object
    gen* {.importc: "gen".}: ConstPointer
    `in`* {.importc: "in".}: ptr Sslrec13InChapolClass
    `out`* {.importc: "out".}: ptr Sslrec13OutChapolClass

  Sslrec13ChapolContext* {.importc: "br_sslrec13_chapol_context",
                          header: "bearssl_tls13.h", bycopy.} = object
    vtable* {.importc: "vtable".}: INNER_C_UNION_bearssl_tls13_3
    seq* {.importc: "seq".}: uint64
    key* {.importc: "key".}: array[32, byte]
    iv* {.importc: "iv".}: array[12, byte]
    ichacha* {.importc: "ichacha".}: Chacha20Run
    ipoly* {.importc: "ipoly".}: Poly1305Run
