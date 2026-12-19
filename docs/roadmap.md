# Roadmap

Kind of page: **explanation** (what the project intends to do and not to do). Written 2026-12-17 for the next twelve months, to 2027-12. Dates are intentions, not promises; one maintainer ([GOVERNANCE.md](../GOVERNANCE.md)).

## Will do

| When | What |
|---|---|
| after the BearSSL release planned for 2026-12-28 | Move `bearssl/csources` to it (a new line in `bearssl/csources.versions`, a new version). It brings the strict ECDSA DER and raw decoders; the known-difference entries in `tests/test_wycheproof.nim` for P-384 and P-521 (and the DER ones of P-256) then fail by design and are removed |
| early 2027 | Fuzz targets for the parsers of untrusted input (PEM decoder, secp256r1 verify; the work exists as a draft pull request), with a seed corpus, a short run on every pull request and a long scheduled run |
| early 2027 | Make CodeQL a required check of the branch protection once its first runs are clean |
| first half of 2027 | More Wycheproof runs where BearSSL has the algorithm: SHA-3 and SHAKE, SHA-224 variants, ML-KEM-512 and 1024 if the C code gets them; ECDSA on the `i15` and `i31` implementations |
| first half of 2027 | Constant-time tests for the cases not covered today: RSA private operations, table-based AES, and the arm64 code |
| 2027 | A check of Nim dependencies against known vulnerabilities and a software bill of materials for each release; a second person with admin rights if one joins the project |
| continuous | Follow new Nim releases (the CI runs `devel`, `version-2-4`, `version-2-2` and the oldest supported `v2.2.12`); update the CA bundle daily; update pinned actions weekly |

## Will not do

- **No cryptographic primitive or protocol of our own**: cryptography stays in BearSSL.
- **No higher-level TLS client or server** (an async socket layer, an HTTP client): users build those on the engine; they belong in other projects.
- **No shared library or separate installation of BearSSL**: the C code is compiled into the user's program.
- **No support for old Nim versions** below the one in `bearssl.nimble` (`nim >= 2.2.12`).
- **No support for several release lines**: only the latest release is supported ([releasing.md](releasing.md)).
- **No algorithm that BearSSL does not have** (Ed25519, for one): a Wycheproof vector for it is reported as skipped, never faked.

## Where the plan is kept

In this file and in the issues and pull requests of the repository. A change of direction is made in a pull request that changes this file.
