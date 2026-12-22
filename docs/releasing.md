# Releases: versions, how one is made, how to verify it, how long it is supported

Kind of page: **reference** and **how-to** (the maintainer's steps, and the user's check). State on 2026-12-17. What was run is said in each release note.

## Versions

- A release has a unique version `MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH.N` ([Semantic Versioning](https://semver.org) in spirit; the fourth number is the move of the C code: each move of `bearssl/csources` gets its own version; a release of the wrapper alone raises the third number and adds no line to `bearssl/csources.versions`). The version is in `bearssl.nimble` (`version`) and in the git tag `v<version>`.
- **What a move of the C code needs**: a new line in `bearssl/csources.versions` (version and BearSSL commit) and the new version in `bearssl.nimble`. `tests/test_csources_version.nim` fails until both agree with the submodule.
- The list of all releases, newest first: <https://github.com/zystem/nim-bearssl/releases>; the changes: [CHANGELOG.md](../CHANGELOG.md).

## How a release is made (maintainer)

1. The change is merged to `master` through a pull request with all required checks green ([CONTRIBUTING.md](../CONTRIBUTING.md)). The working tree is clean.
2. The version is raised in `bearssl.nimble` (and `bearssl/csources.versions` for a move of the C code) in that pull request; `CHANGELOG.md` gets its entry in the same change.
3. The maintainer creates an **annotated tag signed with an SSH key**: `git tag -s v<version> -m "v<version>: <what changed>"`, and pushes it.
   [`release.yml`](../.github/workflows/release.yml) then runs the tests and calls the shared workflow `release-library.yml` of [zystem/ci](https://github.com/zystem/ci): it fails unless the tag is annotated, signed with a key of [`docs/allowed_signers`](allowed_signers) and on `master`.
4. The maintainer publishes the **GitHub release** for the tag, with the release notes: what is in it, the BearSSL commit, the security fixes (every fixed vulnerability that has a CVE or a GitHub advisory is named, with the identifier; a release that fixes none says that it fixes none), what was run and what was not.
5. `macos.yml` builds the latest release on macOS every hour until one run passes and records the result as the commit status `macOS build` ([`.github/workflows/macos.yml`](../.github/workflows/macos.yml)); it is information and never holds a release.

A release has **no binary assets**: the library is source, compiled into the user's program. The "assets" of a release are the source of the tag (and the pinned submodule it names).

## Verify a release (user)

A release is identified by the **tag and the commit it points to**, which is a cryptographic hash of the whole tree (and, through the submodule entry, of the C code).

```sh
git clone --branch v0.3.2 --recurse-submodules https://github.com/zystem/nim-bearssl
cd nim-bearssl
git rev-parse HEAD            # the commit of the tag
git submodule status          # the commit of the C code; it must be the one in bearssl/csources.versions
```

The tag is signed with an SSH key that is registered as the maintainer's signing key on GitHub; GitHub shows the tag as *Verified* on the release page. To check it yourself, take the key from GitHub and verify with git:

```sh
curl -s https://api.github.com/users/zystem/ssh_signing_keys      # the public key(s) of the signer
# put the key into a file "allowed_signers" as:  <email-or-*> <the key line>
git -c gpg.ssh.allowedSignersFile=allowed_signers tag -v v0.3.2
```

The signature binds the tag to the key that GitHub lists for the account of the repository owner. It does not say more: the **expected author** is the owner of `zystem/nim-bearssl` (the maintainer, see [GOVERNANCE.md](../GOVERNANCE.md)), and nothing else signs releases. Install by tag, not by branch (`nimble install bearssl@0.3.2`, or a `requires "bearssl == 0.3.2"`).

The release has no signed binary, no SBOM and no signed manifest of hashes: it has no binary to sign, and the tag is the manifest (one hash of the tree). A claim of provenance for build outputs would be meaningless for a source release and is not made.

## Support

- **Only the latest release is supported**: it gets security and bug fixes. Older releases get none; the upgrade path is the next version (the fourth number changes only when the C code moves; read the release notes).
- **Duration**: until the next release of this project is published. A release stops receiving security updates the day the next one is published; the note of the next release says so when it fixes a security problem.
- The C code has its own policy: [zystem/BearSSL SECURITY.md](https://github.com/zystem/BearSSL/blob/master/SECURITY.md).
