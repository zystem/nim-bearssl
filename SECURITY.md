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
