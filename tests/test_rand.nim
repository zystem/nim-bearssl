import
  unittest2,
  ../bearssl/rand

{.used.}

suite "random":
  test "simple random ops":
    # Some of these tests may end up triggering false fails, but given their
    # probability, should be fine

    let rng = HmacDrbgContext.new()

    var v: array[1024, byte]
    rng[].generate(v)

    let v2 = rng[].generate(array[1024, byte])
    check:
      v != default(array[1024, byte]) # probable
      v2 != default(array[1024, byte]) # probable

    for i in 0..<1000:
      doAssert int(rng[].generate(bool)) in [0, 1]

    var bools: array[64 * 1024, bool]
    rng[].generate(bools)

    check:
      true in bools # probable
      false in bools # probable

    var
      xxx = newSeq[int](1024)
      yyy = xxx
    rng[].generate(xxx)
    check:
      xxx != yyy # probable

  test "seed":
    for seed in [@[byte 0], @[byte 1], @[byte 1, 1], @[byte 42, 13, 37]]:
      var
        rng = HmacDrbgContext.init(seed)
        rng2 = HmacDrbgContext.init(seed)

      check:
        rng.generate(uint64) == rng2.generate(uint64)

    for seed in [@[0], @[1], @[1, 1], @[42, 1337, -5]]:
      var
        rng = HmacDrbgContext.init(seed)
        rng2 = HmacDrbgContext.init(seed)

      check:
        rng.generate(uint64) == rng2.generate(uint64)

  test "antiseed":
    var
      rng = HmacDrbgContext.init([0])
      rng2 = HmacDrbgContext.init([1])

    check:
      rng.generate(array[1024, byte]) != rng2.generate(array[1024, byte])

  test "empty inputs":
    # an empty seed, an empty buffer and a zero length do nothing and do not crash
    var rng = HmacDrbgContext.init(newSeq[byte]())
    var empty: seq[byte]
    rng.generate(empty)
    rng.update(newSeq[byte]())
    var none: array[0, byte]
    rng.generate(none)
    check:
      empty.len == 0
      rng.generateBytes(0).len == 0
      rng.generateBytes(-1).len == 0

  test "generateBytes and the bearssl-named helper":
    var rng = HmacDrbgContext.init([byte 7])
    var rng2 = HmacDrbgContext.init([byte 7])
    let a = rng.generateBytes(32)
    var b = newSeq[byte](32)
    hmacDrbgGenerate(rng2, b)
    check:
      a.len == 32
      a == b  # same seed, same stream
      a != newSeq[byte](32) # probable

  test "update changes the stream and is deterministic":
    var rng = HmacDrbgContext.init([byte 1])
    var rng2 = HmacDrbgContext.init([byte 1])
    var rng3 = HmacDrbgContext.init([byte 1])
    rng.update([byte 9, 9])
    rng2.update([byte 9, 9])
    check:
      rng.generate(uint64) == rng2.generate(uint64)
      rng.generate(uint64) != rng3.generate(uint64) # probable

  test "a bool variable is set from one random bit":
    var rng = HmacDrbgContext.init([byte 3])
    var seenTrue, seenFalse = false
    for i in 0 ..< 200:
      var b: bool
      rng.generate(b)
      if b: seenTrue = true else: seenFalse = true
    check seenTrue and seenFalse
