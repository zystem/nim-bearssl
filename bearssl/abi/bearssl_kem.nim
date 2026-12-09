import ./[consttypes, csources]

{.pragma: importcFunc, cdecl, gcsafe, noSideEffect, raises: [].}
{.used.}

{.compile: bearSrcPath & "pq/mlkem768.c".}

const
  MLKEM768_PUBLIC_LEN* = 1184


const
  MLKEM768_SECRET_LEN* = 2400


const
  MLKEM768_CT_LEN* = 1088


const
  MLKEM768_SS_LEN* = 32


const
  MLKEM768_SEED_LEN* = 64


const
  MLKEM768_COINS_LEN* = 32


const
  MLKEM768_WORK_LEN* = 15360


proc mlkem768Keygen*(work: pointer; workLen: csize_t; pk: pointer; sk: pointer;
                    seed: ConstPointer): cint {.importcFunc,
    importc: "br_mlkem768_keygen", header: "bearssl_kem.h".}

proc mlkem768Encaps*(work: pointer; workLen: csize_t; ct: pointer; ss: pointer;
                    pk: ConstPointer; coins: ConstPointer): cint {.importcFunc,
    importc: "br_mlkem768_encaps", header: "bearssl_kem.h".}

proc mlkem768Decaps*(work: pointer; workLen: csize_t; ss: pointer; ct: ConstPointer;
                    sk: ConstPointer): cint {.importcFunc, importc: "br_mlkem768_decaps",
    header: "bearssl_kem.h".}

proc mlkem768CheckPublic*(work: pointer; workLen: csize_t; pk: ConstPointer): cint {.
    importcFunc, importc: "br_mlkem768_check_public", header: "bearssl_kem.h".}
