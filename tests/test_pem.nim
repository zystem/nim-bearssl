import
  unittest2,
  ../bearssl/pem

{.used.}

suite "PEM":
  test "roundtrip":
    let
      data = [byte 0, 1, 2, 3]
      pem = pemEncode(data, "")

    var
      ctx: PemDecoderContext
      called = false

    ctx.init()

    proc test(dctx: pointer, data: pointer, len: csize_t) {.cdecl.} =
      cast[ptr bool](dctx)[] = true

    ctx.setdest(test, addr called)

    var read = 0
    while read < pem.len:
      let
        consumed = ctx.push(pem.toOpenArray(read, pem.high))
      read += consumed
      if read < pem.len:
        check: ctx.lastEvent > 0

    check:
      pem.len > data.len
      called

  test "encode empty":
    check pemEncode(newSeq[byte](), "TEST") ==
      "-----BEGIN TEST-----\n-----END TEST-----\n"

  test "push of no data consumes nothing":
    var ctx: PemDecoderContext
    ctx.init()
    check:
      ctx.push(newSeq[byte]()) == 0
      ctx.push(newSeq[char]()) == 0

  test "the banner of a decoded object":
    let pem = pemEncode([byte 1, 2, 3], "TEST OBJECT")
    var
      ctx: PemDecoderContext
      banners: seq[string]
      read = 0
    ctx.init()
    ctx.setdest(nil, nil)  # no destination: the decoder still reports the events
    while read < pem.len:
      read += ctx.push(pem.toOpenArray(read, pem.high))
      if ctx.lastEvent == PEM_BEGIN_OBJ:
        banners.add ctx.banner()
    check banners == @["TEST OBJECT"]

  test "an uninitialised context is refused":
    var ctx: PemDecoderContext
    expect AssertionDefect:
      discard ctx.push([byte 1])
    expect AssertionDefect:
      discard ctx.banner()
    expect AssertionDefect:
      discard ctx.lastEvent()
    expect AssertionDefect:
      ctx.setdest(nil, nil)
