# Security policy

## Supported versions

Only the latest release of this fork (`zystem/nim-bearssl`) gets fixes. The C code is
[zystem/BearSSL](https://github.com/zystem/BearSSL), the submodule `bearssl/csources`; each move of
it has its own version here (`bearssl/csources.versions`).

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private reporting: the **Security** tab of the repository,
then **Report a vulnerability**. Say which version, what the input is, and what happens. A first
answer is sent within 7 days; a fix is released as a new version and named in the release notes.

A fault in the C code itself (not in the Nim wrapper or the generated ABI) is reported the same way
to [zystem/BearSSL](https://github.com/zystem/BearSSL).
