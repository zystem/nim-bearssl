# Constant-time tests

This page is a **reference** for the two constant-time tests of the wrapper's primitives. Both use
the same cases, in [ct_cases.nim](ct_cases.nim): AES-128/256-GCM encrypt, AES-256-GCM decrypt and
tag check, ChaCha20-Poly1305 encrypt and decrypt, HMAC-SHA-256, HKDF-SHA-256, X25519, ECDSA P-256
sign, and `control-leaky-compare`, a function that leaks on purpose.

The secret of a case is 64 bytes (a key, a scalar, a plaintext); every other input is a public
constant. What goes out in the clear (ciphertext, tag, signature, a verdict) is declassified.

| Test | What it finds | Where it runs | Command |
|---|---|---|---|
| TIMECOP | a branch or a memory index that depends on the secret (Valgrind memcheck, secret marked undefined) | every pull request, `constant-time.yml`, Linux | `nimble test_timecop` (needs Valgrind with its headers), or in the CI image: `python3 -I tools/nim_docker.py timecop` |
| dudect | a timing difference between a fixed and a random secret (Welch t-test, \|t\| > 10) | once a week for 5 hours and on request (at most 5.5 hours: a GitHub-hosted job ends after 6), GitHub only | `DUDECT_SECONDS=120 nimble test_dudect` (a smoke test; the long run is the workflow); in the CI image: `HOURS=0.02 python3 -I tools/nim_docker.py dudect` |

The verdict of both is JUnit XML (`build/junit/ct-timecop.xml`, `build/junit/ct-dudect.xml`), read
by `tools/check_junit`.

## The control

`control-leaky-compare` stops at the first byte that differs. TIMECOP must report it and dudect
must show \|t\| above 10 for it. A run that does not see the control fails: it could not see a real
leak either.

## What TIMECOP drops

Two patterns in BearSSL's ECDSA signing, each with its reason, in
[tools/timecop_filter.nim](../../tools/timecop_filter.nim) and tested in
`tests/test_timecop_filter.nim`: the check that the private key is non-zero and below the order
(always yes for a valid key), and the RFC 6979 rejection loop for `k` (a candidate that is rejected
is never used; the chance is about 2^-32). The run prints how many errors each rule dropped, and
fails when a rule dropped none. Every other memcheck error fails the run.

## Not covered

RSA private operations, other curves, AES with the table-based (`aes_big`, `aes_small`) code and
the 64-bit/SSE/hardware variants (only the portable constant-time ones are called), and the
caller-side comparison of tags (the wrapper has none). dudect on a shared GitHub runner is noisy;
a case over the limit fails the run and is reported with its t and measurement count.

The CI jobs `constant-time.yml` (TIMECOP and dudect) and `coverage.yml` run in the Nim image of [zystem/nim-pkg](https://github.com/zystem/nim-pkg) (`.github/nim/Dockerfile`: the image by digest, with Valgrind, its headers and Python added), through `tools/nim_docker.py`. The Nim version is written in that one file and Renovate updates it. Run on 2027-01-01 on Linux amd64 in that image (Nim 2.4.4, gcc 14.2, Valgrind 3.25.1): TIMECOP 10 cases, 0 failed; dudect 0.02 hours, 10 cases, 0 failed; coverage 82.7 %.
