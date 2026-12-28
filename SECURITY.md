# Security policy

## Supported versions

Only the latest release of this fork (`zystem/nim-bearssl`) gets fixes, and it keeps getting them until the next release is published ([docs/releasing.md](docs/releasing.md), "Support"). The C code is [zystem/BearSSL](https://github.com/zystem/BearSSL), the submodule `bearssl/csources`; each move of it has its own version here (`bearssl/csources.versions`).

## Reporting a vulnerability

Do not open a public issue. Use GitHub's **private vulnerability reporting**: the **Security** tab of <https://github.com/zystem/nim-bearssl>, then **Report a vulnerability**. This is the security contact of the project; it reaches the maintainer (`zystem`) directly and nobody else. Say which version, what the input is, and what happens; a proof of concept helps.

A fault in the C code itself (not in the Nim wrapper or the generated ABI) is reported the same way to [zystem/BearSSL](https://github.com/zystem/BearSSL); if you are not sure, report it here and it will be passed on.

## What happens next (coordinated disclosure)

1. **First answer within 7 days** (the target is 3); the report is confirmed or questions are asked. A report that is not answered in 14 days may be raised in a public issue that holds no details.
2. **Assessment and fix**: the maintainer reproduces the problem, rates the severity, and prepares a fix in a private fork or advisory. A fix for a critical or high problem is aimed at within 14 days of confirmation, a medium one within 60 days.
3. **Release and disclosure**: the fix is released as a new version, and the problem is published at the same time, no later than 90 days after the report unless you and the maintainer agree to another date. The release notes and `CHANGELOG.md` name every fixed vulnerability, with its CVE or GitHub advisory identifier when there is one.
4. **Credit**: the reporter is named in the advisory and the release notes, unless they ask to stay anonymous.

## Where the data about vulnerabilities is published

- **GitHub security advisories** of this repository (<https://github.com/zystem/nim-bearssl/security/advisories>), with the affected and fixed versions, severity and, where assigned, a CVE.
- The **release notes** and [CHANGELOG.md](CHANGELOG.md).
- As of 2026-12-17 no advisory has been published and no vulnerability with a CVE has been fixed in this project.

A vulnerability in a component that this project builds but is **not affected by** (for example, a C file of BearSSL that the wrapper does not compile or call) is recorded in the advisory or release notes of the version that has it, as "not affected" with the reason, so that a scanner's report on it can be dismissed. No such case exists yet.

## What to expect from the software

[docs/security.md](docs/security.md) says what a user can and cannot expect, the threat model and the assurance case. The security policies of the project (secrets, dependencies, static analysis) are in [docs/security-policies.md](docs/security-policies.md).

## Verifying a release

Release tags are signed with the maintainer's SSH key (`git tag -s`), from `v0.3.1.4` on; the earlier tags are not signed. The library is distributed as source: a tag is the release, and there is no binary to sign. The public key is in [docs/allowed_signers](docs/allowed_signers) (key type ed25519, fingerprint `SHA256:lW4afK66UsIcTD4xXiwz2vutEsLvEYqYk+pTx+MuPHo`) and in the maintainer's GitHub account as a signing key, so GitHub shows "Verified" on the tag. The file has a second key, of the second maintainer (Juliesergienko), with the principal `*` (any tagger name), so that she can cut a release when the owner cannot: key type ed25519, fingerprint `SHA256:CJ6sDaGpNVxXxgfEprcfe2dzmDGtEaJmmhc2vsnVSgU`. No tag has been signed with it yet, so it is not checked with `git tag -v`; the first one will be. The release workflow (`.github/workflows/release.yml`) refuses a tag that is not annotated, not signed with a key of that file, or not on `master`. To check one yourself:

```sh
git -c gpg.ssh.allowedSignersFile=docs/allowed_signers tag -v v0.3.2
```

It prints (checked on 2026-12-24; the tag message is cut):

```
Good "git" signature for 10708003+zystem@users.noreply.github.com with ED25519 key SHA256:lW4afK66UsIcTD4xXiwz2vutEsLvEYqYk+pTx+MuPHo
object b1d6d43bc1974cf88adff772af2d933ecd2f1c98
type commit
tag v0.3.2
tagger andrii.zagriadskyi <10708003+zystem@users.noreply.github.com> 1797810009 +0200
...
```

The output must say `Good "git" signature` and show the fingerprint above; compare the fingerprint with the one on the maintainer's GitHub profile, since the file in the repository is only as trustworthy as the repository. A change of the key is announced in the release notes and made in a commit that the previous key signed.
