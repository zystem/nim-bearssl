# Security: what to expect, the threat model and the assurance case

Kind of page: **explanation** (why the security of this project looks as it does) with the security requirements a user may rely on. Written 2026-12-17; what was run, and what was not, is named in each place.

## What this project is

`nim-bearssl` is a **binding layer**: Nim declarations (`bearssl/abi/`, generated from the C headers by `regenerate.py`) and thin wrappers (`bearssl/*.nim`) over [BearSSL](https://github.com/zystem/BearSSL), whose C sources are the submodule `bearssl/csources` and are compiled into the user's program. The project adds no cryptographic primitive, no protocol and no allocation of its own to the C code. See [architecture.md](architecture.md).

## Security requirements: what a user can and cannot expect

A user can expect:

1. **The C code is the pinned BearSSL fork, unmodified**: `bearssl/csources` is at the commit listed in `bearssl/csources.versions` for the version in `bearssl.nimble`; a test (`tests/test_csources_version.nim`) fails when the two do not agree.
2. **The bindings match the headers**: `python3 regenerate.py --check` runs in CI and fails when a generated file differs from the headers.
3. **The primitives give the answers the standard says**: the Wycheproof vectors (valid ones succeed, invalid ones are refused) run for HMAC, HKDF, AES-GCM, AES-CCM, ChaCha20-Poly1305, ECDSA (P-256, P-384, P-521, DER and raw), ECDH, X25519, RSA PKCS#1 v1.5 and PSS, and ML-KEM-768. The known differences from the vectors are listed, with a reason, in the tables of `tests/test_wycheproof.nim`; a difference that disappears fails the run.
4. **Secret-dependent timing is tested**, not assumed, for the main primitives (AES-GCM, ChaCha20-Poly1305, HMAC, HKDF, X25519, ECDSA P-256 signing): TIMECOP under Valgrind on every pull request, dudect weekly ([tests/ct/README.md](../tests/ct/README.md)). RSA, table-based AES and the arm64 code are not covered.
5. **Memory errors are looked for**: the full test suite runs under AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer in CI (Linux amd64 and arm64, Windows amd64), and CodeQL analyses the C code.

A user **cannot** expect:

- A security audit of BearSSL by this project. Upstream BearSSL is by Thomas Pornin; the fork adds TLS 1.3 and ML-KEM and is marked experimental in the README. The fork's own reviews are in its repository.
- Safe choices from the wrapper. It exposes everything BearSSL has, including legacy algorithms (MD5, SHA-1, 3DES). **Which algorithms, key sizes and protocol versions a program uses is the program's choice**; the wrapper has no default policy of its own. Use the profiles of BearSSL (`brssl`-style client and server profiles) and TLS 1.2 or 1.3 with AEAD suites.
- Protection when the program misuses the API (a key or a nonce reused, a certificate not checked). The bindings are as unsafe as the C API: `bearssl/abi` is raw, and Nim does not check what C does.
- Constant-time behaviour where it is not tested (see 4), on any compiler or flags other than those tested (clang and gcc on x86-64 Linux).

## Threat model

Assets: the secrets that a program passes to the library (keys, session data); the integrity of the verification results (a signature, a certificate chain); the integrity of what is delivered (the source of this project and of its submodule).

| Threat | Where it is handled | What stands against it |
|---|---|---|
| A remote peer sends malformed input (TLS records, X.509, PEM, ASN.1, a signature) | in BearSSL's C code | BearSSL's design (no allocation, bounds-checked decoders); sanitizer runs; CodeQL; Wycheproof refusal tests. **Fuzzing of the parsers is not yet in this repository** ([roadmap](roadmap.md)) |
| A timing or cache side channel on a secret | in BearSSL's C code | constant-time code, and the TIMECOP and dudect tests |
| A wrong binding (a wrong type, size, flag) makes a safe C call unsafe | in this project | the generated ABI is checked against the headers on every change; the wrappers are tested; the sanitizer runs catch memory errors in the tests |
| A tampered dependency or build tool | in this project | the C code is a pinned submodule (a commit, not a branch); actions are pinned by hash; Renovate (`renovate.json`) updates the actions and the zystem/ci hash; the Nim dependencies are pinned in `bearssl.nimble`; the checkout is verified by the commit hash that Git itself checks |
| A compromised CI workflow leaks a secret or pushes code | in this project | `permissions: read-all` or least privilege on every workflow; no long-lived secret except one deploy key used by one workflow, which commits only after checking that the change touches only `bearssl/certs/`; no `pull_request_target`; branch protection with required checks |
| A vulnerability is reported and not handled | in this project | [SECURITY.md](../SECURITY.md): private reporting, first answer within 7 days |

Out of scope: attacks on the program that uses the library; the host's compiler and operating system; a compromised maintainer account (two-factor authentication is on, see [GOVERNANCE.md](../GOVERNANCE.md)).

## Assurance case

The claim: *the bindings do not weaken the security of BearSSL, and the project's own code and delivery do not add a way in.* The argument, and where each part is checked:

1. **The C code is what upstream's fork published.** Evidence: the submodule pin and `tests/test_csources_version.nim`; the fork's own release `v0.7.0` (before it `v0.6.1-tls13.4`; later tags too) named in each release note.
2. **The bindings are generated, not hand-written, for the raw API.** Evidence: `regenerate.py` and the CI job `Regenerate`; the 1075 declarations were compared one by one with the previous generator on 2026-12-09 (see README).
3. **The primitives behave as the standard says.** Evidence: Wycheproof (above). Gap: algorithms that BearSSL supports and Wycheproof has no vectors for in this runner (RSA 8192 is not supported by BearSSL; SHA-3 and SHAKE variants, ML-KEM-512/1024, HPKE were not run).
4. **No secret-dependent timing in the tested primitives.** Evidence: TIMECOP and dudect, with a control that must show a leak (a test that cannot see a leak fails). Gap: listed in "cannot expect".
5. **No memory-safety fault is found in the tested paths.** Evidence: the sanitizer run on Linux amd64, Linux arm64 and Windows amd64 (not i386, where `test_asan` does not run), CodeQL. Gap: fuzzing, and anything the tests do not reach.
6. **The delivery is not tampered with.** Evidence: signed tags (SSH) and the pinned build inputs ([releasing.md](releasing.md)). Gap: the release has no signed binary assets or SBOM, because it has no binary assets: a user takes the source by tag.

Residual risks, stated plainly: two maintainers, one of whom writes nearly all the code and the other has write access only, so the settings and the security reports stay with the owner ([GOVERNANCE.md](../GOVERNANCE.md)); the TLS 1.3 code of the fork is young and experimental; the gaps above.

## Secure design principles that the project follows

- **Least privilege**: workflows declare their permissions; the CI has no secret that publishes anything.
- **Economy of mechanism**: the wrapper adds no logic to the C code; new code is convenience only, and tested.
- **Fail closed**: a test that does not run, or a result file that is missing or cut, fails the run (`tools/check_junit`); a check is never switched off to get a green run.
- **Defence in depth**: sanitizers, constant-time tests, Wycheproof, CodeQL, pinned inputs.
- **Input validation**: done by BearSSL's C decoders, which refuse what does not fit; the wrappers pass lengths explicitly and the tests exercise the refusal paths.
- **Hardening**: the tests build with `-fsanitize=address,undefined` and `-fno-sanitize-recover=undefined`; the C library is compiled into the user's program. `bearssl/abi/csources.nim` adds `-fstack-protector-strong -Wformat -Wformat-security` for gcc and clang on Linux, macOS and the BSDs, and `-D_FORTIFY_SOURCE=2` on Linux in an optimised build (`-d:release`, `-d:danger`); `tests/test_hardening.nim` asks the C compiler whether they are in. Not applied on Windows, with other compilers, or on bare metal. PIE and the linker flags (`-Wl,-z,relro,-z,now`) are not set: the project builds no binary of its own, so they stay the user's build. Because of `-U_FORTIFY_SOURCE`, a higher level (3) set by the user's own flags may be lowered to 2 for the C files of this library.
