# bearssl

![Stability: experimental](https://img.shields.io/badge/stability-experimental-orange.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![License: Apache](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
![Github action](https://github.com/status-im/nim-bearssl/workflows/CI/badge.svg)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18326/badge)](https://www.bestpractices.dev/projects/18326)

Simple [BearSSL](https://bearssl.org/) wrapper for Nim, fully integrated with the Nim build system.

Applications using `nim-bearssl` are fully stand-alone, needing no additional DLL or shared library.

## Usage

The library is organised into two parts:

* `bearssl/` (except for `abi`) exposes thin wrappers around the raw ABI making the functions more convenient to use in Nim
* `bearssl/abi` exposes the raw C functions of bearssl

For each `bearssl` header file, a corresponding Nim file exists - `bearssl_rand.h` ~ `bearssl/rand.nim`.

```nim
# You can import the whole library
import bearssl

# ... or simply parts thereof, which can save compilation time
import bearssl/rand
```

In general, the mappings follow the conventions of the original BearSSL library closely. The following conventions exist:

* the `br_` prefix has been dropped throughout
* functions taking a `XxxContext*` use `var` and not `ptr`
* `byte` replaces `unsigned char*` - this type is predominantly used for byte buffers
* `csize_t` is used for `size_t` - it converts implicitly to and from `uint` in Nim, but does not necessarily map to the same C type
  * Canonical nim code will have to be careful when converting existing `int` lengths, looking out for out-of-range values
* `const` pointers in function types use the `const`-qualified aliases (`ConstPointer`, `ConstPtrByte`, `ConstCstring`, `ConstPtrXxx`, ...) - these are `pointer` / `cstring` in Nim, but they are different C types

In addition to the raw `C`-like api, convenience functions are added where applicable - these follow a similar set of conventions:

* named after the function they simplify, but take advantage of types and overload support in Nim
* help turn pointers and bytes into Nim types

## Installation

You can install the developement version of the library through nimble with the following command:

```
nimble install bearssl
```

`BearSSL` itself is compiled as part of your project - there is no need to install any third-party libraries.

## Quick start

Hash a string with SHA-256 (`hello.nim`):

```nim
import std/strutils
import bearssl/hash

var
  ctx: Sha256Context
  digest: array[sha256SIZE, byte]
let msg = "abc"
sha256Init(ctx)
sha256Update(ctx, msg.cstring, uint msg.len)
sha256Out(ctx, addr digest[0])
var hex = ""
for b in digest: hex.add b.toHex().toLowerAscii()
echo hex
```

```sh
nim c -r hello.nim
```

```
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

(Run on 2026-12-17 with Nim 2.4.0 on Linux amd64; the compiler's own progress lines are cut.) The TLS engine, X.509, RSA, EC and the other modules follow the same pattern: one Nim module for each BearSSL header, and the BearSSL [API documentation](https://www.bearssl.org/apidoc/) describes the functions.

## Documents

[Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Governance](GOVERNANCE.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [docs/](docs/README.md): [architecture](docs/architecture.md), [security](docs/security.md), [security policies](docs/security-policies.md), [releasing](docs/releasing.md), [roadmap](docs/roadmap.md).

## Developer notes

When updating the library, `regenerate.py` regenerates the RAW ABI files in `bearssl/abi/` from the headers in `bearssl/csources/inc`. Adjustments to the mapping are made in `regenerate.py`, not in the generated files. It reads the declarations from clang's AST as JSON and the macros from the header text; it needs Python 3.8 or later and clang (9 or later, `CLANG=` picks one):

```sh
python3 regenerate.py
```

```
regenerate.py: 16 files, 0 written
```

(`0 written` when nothing changed; after a move of `bearssl/csources` it counts the files it rewrote.) The CI job `Regenerate` runs `python3 regenerate.py --check`, which writes nothing and fails when a file in `bearssl/abi/` is not what the generator makes.

Before 2026-12-09 the files were made by `regenerate.sh` with c2nim 0.9.18. `regenerate.py` gives the same declarations (names, types, pragmas; 1075 of them, checked one by one on BearSSL `v0.6.1-tls13.3`); only the layout changed: one `const` section, then templates, one `type` section, variables and procs. Run with clang 18 only; other clang versions were not run.

When adding new convenience functions, these should be added to `bearssl/` instead of the generated files.

## License

Licensed and distributed under either of

* MIT license: [LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT

or

* Apache License, Version 2.0, ([LICENSE-APACHEv2](LICENSE-APACHEv2) or http://www.apache.org/licenses/LICENSE-2.0)

at your option. This file may not be copied, modified, or distributed except according to those terms.
