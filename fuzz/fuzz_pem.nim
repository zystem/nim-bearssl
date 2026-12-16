## libFuzzer target: the PEM decoder and encoder of bearssl/pem.nim.
##
## Input: byte 0 chooses how the text is pushed (the size of the pieces, and the encoder flags);
## the rest is the PEM text.
## Checks, besides "no crash under ASan and UBSan":
##  - the decoder always makes progress (a push that takes nothing must leave an event);
##  - every object the decoder accepts, encoded again with its banner and decoded again, gives one
##    object with the same banner and the same bytes (parse, serialize, parse again).

import ../bearssl/pem

type
  Obj = object
    banner: string
    data: seq[byte]

  Decoded = object
    objs: seq[Obj]
    errors: int

proc NimMain() {.importc, cdecl.}
proc abort() {.importc, cdecl, header: "<stdlib.h>".}

proc collect(destCtx: pointer, src: pointer, len: csize_t) {.cdecl, gcsafe, noSideEffect, raises: [].} =
  let buf = cast[ptr seq[byte]](destCtx)
  let bytes = cast[ptr UncheckedArray[byte]](src)
  for i in 0 ..< int(len):
    buf[].add bytes[i]

proc decode(text: openArray[byte], piece: int): Decoded =
  var
    ctx: PemDecoderContext
    cur: seq[byte]
    banner: string
    inObj = false
  ctx.init()
  ctx.setdest(collect, addr cur)
  var off = 0
  while off < text.len:
    let n = min(piece, text.len - off)
    let used = ctx.push(text.toOpenArray(off, off + n - 1))
    off += used
    let ev = ctx.lastEvent()
    if used == 0 and ev == 0:
      stderr.writeLine "pem decoder: push took nothing and left no event"
      abort()
    case ev
    of PEM_BEGIN_OBJ:
      banner = ctx.banner()
      cur.setLen(0)
      inObj = true
    of PEM_END_OBJ:
      if inObj:
        result.objs.add Obj(banner: banner, data: cur)
      inObj = false
    of PEM_ERROR:
      inc result.errors
      inObj = false
    else:
      discard

proc check(cond: bool, what: string) =
  if not cond:
    stderr.writeLine "pem invariant failed: " & what
    abort()

proc LLVMFuzzerInitialize(argc: ptr cint, argv: ptr pointer): cint {.exportc, cdecl.} =
  NimMain()
  0

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte], size: csize_t): cint {.exportc, cdecl.} =
  if size < 1:
    return 0
  let text = @(toOpenArray(data, 1, int(size) - 1)) # a heap copy of exactly the input's size
  let sel = data[0]
  let piece = if sel < 64: 1 + int(sel) else: 4096
  let flags = (if (sel and 0x40) != 0: PEM_LINE64.cuint else: 0.cuint) or
              (if (sel and 0x80) != 0: PEM_CRLF.cuint else: 0.cuint)
  try:
    let first = decode(text, piece)
    for o in first.objs:
      let pem = pemEncode(o.data, o.banner.cstring, flags)
      let again = decode(pem.toOpenArrayByte(0, pem.high), 1 + int(sel) mod 7)
      check(again.errors == 0, "an encoded object was refused: " & pem)
      check(again.objs.len == 1, "an encoded object gave " & $again.objs.len & " objects")
      check(again.objs[0].banner == o.banner, "the banner changed: " & o.banner)
      check(again.objs[0].data == o.data, "the bytes changed")
  except Defect, CatchableError:
    stderr.writeLine "pem: " & getCurrentExceptionMsg()
    abort()
  0
