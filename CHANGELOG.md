# Changelog

User-visible changes of `zystem/nim-bearssl`, newest first. Each release also has release notes on <https://github.com/zystem/nim-bearssl/releases> that say what was run and what was not. The project fixes no vulnerability with a CVE or advisory so far (none published on 2026-12-17); a release that does will name it here and in its notes.

## Unreleased (master)

- **CI**: `constant-time.yml` (TIMECOP, dudect) and `coverage.yml` take Nim from the image of zystem/nim-pkg (`.github/nim/Dockerfile`, by digest, run through `tools/nim_docker.py`) instead of `setup-nim-action`, which downloads it from nim-lang.org. Not changed yet: the build matrix of `ci.yml` and `macos.yml` (a shared workflow of Nimbus that downloads Nim) and the hourly macOS release job (`brew install nim`); nim-pkg has no macOS, i386 or Windows Nim.

## 0.3.3 (2026-12-30)

- **C code**: BearSSL moved to `v0.7.0` (commit `073c7fb`, 2026-12-28; its versions are plain `X.Y.Z` from now on). Three security fixes of code that comes from upstream BearSSL, described, with what was and was not run, in BearSSL's [CHANGELOG 0.7.0](https://github.com/zystem/BearSSL/blob/v0.7.0/CHANGELOG.md): (1) ECDSA signing: the nonce length leaked through the loop count in `br_ecdsa_i15_bits2int` and `i31_bits2int`; (2) ALPN on a resumed TLS 1.2 session (server); (3) clang at `-O1` and above turned masks into branches on secrets (a barrier in `src/inner.h`; BearSSL measured about 4 to 5 % slower RSA and 8 % elliptic curves on 2026-12-19, not repeated). **Upgrade** if a program signs with ECDSA, if a TLS 1.2 server uses ALPN and resumes sessions, or if the C code is built with clang.
- **ABI**: `br_gcm_context` has a new field `no_iv` (`noIv` in `bearssl/abi/bearssl_aead.nim`, made by `regenerate.py`). The size of the object changes, so a program that embeds the object must be rebuilt. An IV of length 0 is still not valid: a context reset with it never accepts a tag.
- **Tests**: with the new C code every vector that Wycheproof marks invalid and that BearSSL used to accept (raw ECDSA of the wrong size, non-DER signatures, AES-GCM with an empty IV; 0.3.2 recorded them as known deviations) is refused. The tables of known deviations in `tests/test_wycheproof.nim` are empty; the runner still fails when a recorded deviation goes away or a new one appears. Run on 2026-12-28: `tests/test_wycheproof.nim` 41 of 41 passed (debug, refc). The full `nimble test` result is in the pull request.
- **Updates**: Renovate (`renovate.json`, the shared Nim preset of zystem/renovatebot) replaces Dependabot, which does not read nimble. The C sources stay a pinned submodule (`bearssl/csources.versions`), moved by hand with each BearSSL release.
- **Checks and release**: the shared workflows of zystem/ci are called by commit hash (v0.1.5 at this release); `release.yml` checks each release tag (annotated, SSH-signed, on `master`) with `release-library.yml` and makes the release without files; `docs/allowed_signers` holds the signing key. The first real release through it, `v0.3.3` on 2026-12-30, passed ([run 52819598691](https://github.com/zystem/nim-bearssl/actions/runs/52819598691): the tag annotated, signed with the key of `docs/allowed_signers` and on `master`; the release made without files).
- **Checks**: `scorecard.yml` and `dco.yml` call the shared workflows of zystem/ci v0.1.1 (pinned by hash); `tools/check_dco.py` is gone. The required check is now `dco / Signed-off-by`.
- **CI**: the actions are `actions/checkout` v7 and `actions/upload-artifact` v7 (pinned by hash, by Renovate), and the constant-time and coverage jobs run on Nim 2.4.4. Run on 2026-12-29 and 2026-12-30: the checks of `master` after each of these changes (CI, Coverage, Constant time with TIMECOP, CodeQL, Regenerate, Scorecard) passed; dudect ran 0.25 hours on Nim 2.4.4 (10 cases, 0 failed), the weekly 5-hour run on this C code has not run yet.

## 0.3.2 (2026-12-20)

- **Changed behaviour**: the ECDSA P-256 verify of `bearssl/secp256r1_verify` accepts a raw signature only when it is exactly 64 bytes. Before it took any even length and accepted values padded with leading zeros, which the Wycheproof vectors mark invalid.
- **Fixed**: the same verify now works on targets without 128-bit integers (32-bit builds, `BR_INT128=0`); valid signatures were refused there before.
- **Tests and checks** (no change to the library's API): Wycheproof runner for HMAC, HKDF, AES-GCM, AES-CCM, ChaCha20-Poly1305, ECDSA (P-256, P-384, P-521), ECDH, X25519, RSA PKCS#1 v1.5 and PSS, ML-KEM-768; constant-time tests (TIMECOP under Valgrind on each pull request, dudect weekly); CodeQL; OpenSSF Scorecard; the sanitizer run checks for leaks (`test_asan` had `detect_leaks=0` before 2026-12-08).
- **Hardening**: the C code is compiled with `-fstack-protector-strong -Wformat -Wformat-security` (gcc and clang, Linux, macOS, BSD) and, on Linux in an optimised build, `-D_FORTIFY_SOURCE=2`; see `docs/security.md`. A user's own `_FORTIFY_SOURCE=3` may be lowered to 2 for the library's C files.
- **Coverage**: `tools/coverage.py` measures the statement coverage of `bearssl/*.nim` (gcc and gcov, the C lines mapped back to Nim) and `coverage.yml` fails below 80 %; new tests for the empty-input, `update`, `bool` and PEM banner paths. The C code of BearSSL and `bearssl/abi` are not counted.
- **Sign-off**: pull requests need a `Signed-off-by` line on each commit (DCO); see CONTRIBUTING.
- **Documents**: CONTRIBUTING, CODE_OF_CONDUCT, GOVERNANCE, `docs/`.

## 0.3.1.4 (2026-12-09)

- BearSSL moved to `v0.6.1-tls13.4` (commit `0348a9e`): the engine reads all handshake messages of a record. Two `NewSessionTicket` messages in one record (grpc-java sends two) no longer stall it. A client and server fix.
- `bearssl/abi/*.nim` is made by `python3 regenerate.py` from clang's JSON AST (c2nim is no longer needed); the CI job `Regenerate` checks it.
- macOS is no longer a condition of CI: `macos.yml` runs it for information and builds each release until one run passes.

## 0.3.1.3 (2026-12-09)

- BearSSL moved to `v0.6.1-tls13.3` (commit `4233d0d`): X25519MLKEM768 for TLS 1.3, off by default (`sslEngineSetTls13Mlkem768`). New modules `bearssl/kem` and `bearssl/tls13`.

## 0.3.1.2 (2026-12-08)

- BearSSL moved to `v0.6.1-tls13.2` (commit `0283760`).

## 0.3.1.1 (2026-12-08)

- BearSSL moved to the fork's commit `9e06e87`: a client that allows only TLS 1.3 connects. Each move of the C code now raises the version.

## 0.3.1 (2026-10-22)

- The last release of upstream [status-im/nim-bearssl](https://github.com/status-im/nim-bearssl) that this fork starts from: new CA bundle. The fork's own releases begin with 0.3.1.1; earlier history is upstream's.
