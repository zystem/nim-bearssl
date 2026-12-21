# Contributing

This is `zystem/nim-bearssl`, a fork of [status-im/nim-bearssl](https://github.com/status-im/nim-bearssl): Nim bindings to the [zystem/BearSSL](https://github.com/zystem/BearSSL) fork (TLS 1.3, X25519MLKEM768). A change that is not specific to this fork is better sent upstream as well.

## How to take part

- **Bugs, questions and ideas**: open an issue at <https://github.com/zystem/nim-bearssl/issues>. Say the version (`bearssl.nimble`), the Nim version and the system, what you did and what happened. Issues are public and searchable.
- **Security problems**: never in an issue; see [SECURITY.md](SECURITY.md).
- **Changes**: a pull request from a branch of your fork (or of this repository for the maintainer) to `master`. Every change to `master` is a pull request; nobody pushes to it directly. A merged branch is deleted.
- **Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). **Who decides, and the roles**: [GOVERNANCE.md](GOVERNANCE.md). **What is planned**: [docs/roadmap.md](docs/roadmap.md).

## Requirements for a change

- **Coding standard**: Nim as the compiler checks it. `bearssl.nimble` builds everything with `--styleCheck:usages --styleCheck:error`, so a name that does not match its declaration fails the build, and the build must give no warnings. `bearssl/abi/*.nim` is generated: change `regenerate.py`, never the generated file (the CI job `Regenerate` fails when a file differs from what the generator makes). Convenience functions go into `bearssl/`, not into `bearssl/abi/`. The mapping conventions are in [README.md](README.md).
- **Tests**: a change of behaviour comes with a test that fails without it, in `tests/`, and is added to `tests/test_all.nim`. Major new functionality is not merged without a test; a fix of a bug comes with a regression test. A parser of untrusted input comes with test vectors (the Wycheproof runner in `tests/test_wycheproof.nim` is the model). A test is never switched off, loosened or skipped to get a green run; a failing check is mended.
- **Cryptography**: the wrapper adds no primitive of its own. Cryptography lives in BearSSL; a change to the C code goes to [zystem/BearSSL](https://github.com/zystem/BearSSL) and then moves here as a new line in `bearssl/csources.versions` and a new version in `bearssl.nimble` ([docs/releasing.md](docs/releasing.md)).
- **Secrets** are never committed; see [docs/security-policies.md](docs/security-policies.md).
- **Documents**: a new function, option or message gets its line in the documentation in the same change. A command in a document comes with what it prints, and a claim that was not run is written as "not run".
- **License**: by contributing you agree that your work is released under the terms of the project ([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHEv2](LICENSE-APACHEv2), at the user's option).
- **Commits**: a short subject that says what changed and why.
- **Sign-off (Developer Certificate of Origin)**: every commit of a pull request carries a `Signed-off-by: Your Name <you@example.org>` line, which `git commit -s` adds. It says that you wrote the change or have the right to pass it on under the project's licence ([developercertificate.org](https://developercertificate.org/)). The name and email must be the author's or the committer's. The check is [`dco.yml`](.github/workflows/dco.yml), which calls the shared workflow of [zystem/ci](https://github.com/zystem/ci) (pinned by commit hash); the check `dco / Signed-off-by` is required for `master`; a commit by a bot account (Dependabot) is exempt. To add the line to commits you have already made: `git rebase --signoff master`, then push again.

## When and how the tests run

- **By you, before a pull request** (Nim 2.2.12 or later; `nimble` installs `unittest2`):

  ```sh
  nimble test        # all tests, debug and release, refc and orc
  nimble test_asan   # the same under AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer (clang)
  ```

  Each run writes its result as JUnit XML to `build/junit/`, and `tools/check_junit` reads it with an XML parser: a run that ends early fails even when its exit code is 0. `nimble test_timecop` (Linux with Valgrind) and `nimble test_dudect` run the constant-time tests of [tests/ct/README.md](tests/ct/README.md).
- **Automatically**: on every push to `master` and every pull request, [`ci.yml`](.github/workflows/ci.yml) runs `nimble test_asan` and `nimble test` on Linux amd64, arm64 and i386 and on Windows amd64, with Nim `v2.2.12`, `version-2-2`, `version-2-4` and `devel`; [`constant-time.yml`](.github/workflows/constant-time.yml) runs the TIMECOP test under Valgrind on every pull request and the long dudect run weekly; [`coverage.yml`](.github/workflows/coverage.yml) measures the statement coverage of the wrapper code (`tools/coverage.py`) and fails below 80 %; [`dco.yml`](.github/workflows/dco.yml) checks the sign-off; [`codeql.yml`](.github/workflows/codeql.yml) runs CodeQL; [`scorecard.yml`](.github/workflows/scorecard.yml) runs the OpenSSF Scorecard weekly. macOS ([`macos.yml`](.github/workflows/macos.yml)) runs for information only, because GitHub often has no macOS runner. The checks that must pass before a merge are the branch protection of `master` (the Linux, Windows, `check`, `timecop` and the two CodeQL jobs); the rules apply to the administrator too (`enforce_admins`, since 2026-12-19).
