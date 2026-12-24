# Changelog

User-visible changes of `zystem/nim-bearssl`, newest first. Each release also has release notes on <https://github.com/zystem/nim-bearssl/releases> that say what was run and what was not. The project fixes no vulnerability with a CVE or advisory so far (none published on 2026-12-17); a release that does will name it here and in its notes.

## Unreleased (master)

- **Updates**: Renovate (`renovate.json`, the shared Nim preset of zystem/renovatebot) replaces Dependabot, which does not read nimble. The C sources stay a pinned submodule (`bearssl/csources.versions`), moved by hand with each BearSSL release.

- **Checks and release**: the shared workflows of zystem/ci move to v0.1.2; `release.yml` checks each release tag (annotated, SSH-signed, on `master`) with `release-library.yml` and makes the release without files; `docs/allowed_signers` holds the signing key. Not run: the first real release through it.
- **Checks**: `scorecard.yml` and `dco.yml` call the shared workflows of zystem/ci v0.1.1 (pinned by hash); `tools/check_dco.py` is gone. The required check is now `dco / Signed-off-by`.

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
