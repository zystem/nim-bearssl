# Governance

`zystem/nim-bearssl` is run by one maintainer. This file says how, so that a contributor knows what to expect and a user knows what the controls are. One maintainer is a known weakness, written down below.

## Members and roles

| Member | Role | Access to sensitive resources |
|---|---|---|
| `zystem` (the owner of the repository) | maintainer: decides, reviews and merges, makes releases (creates and signs the tag, writes the release notes), answers security reports, holds the settings of the repository (branch protection, security settings, Dependabot, code scanning) and the OpenSSF badge entry | admin of the repository and its settings. The CI has no long-lived secret set ([docs/security-policies.md](docs/security-policies.md)) |
| contributors | anyone who sends a pull request or an issue | none |

This is the complete list of members with access to sensitive resources (as GitHub shows it on 2026-12-17: the owner is the only collaborator). The list is changed in this file when a permission is granted or removed.

## How the project is run

- **Decisions** are made by the maintainer, in the open: in issues and pull requests, with the reasons in the commit message or in `docs/`. What the project plans to do and not to do is in [docs/roadmap.md](docs/roadmap.md).
- **Contributions** come as pull requests and follow [CONTRIBUTING.md](CONTRIBUTING.md).
- **Escalated permissions** (write access to the repository, the right to publish releases, access to the settings) are given only to a person who has contributed accepted changes over time, whose identity is known to the owner, who uses two-factor authentication (GitHub requires it of anyone who contributes code), and who has been reviewed by the owner before the permission is granted. Nobody has them besides the owner.
- **Releases** are made as in [docs/releasing.md](docs/releasing.md).
- **Review of changes**: every change to `master` is a pull request that the automatic checks gate (build and tests on four platforms, sanitizers, constant-time test; see [CONTRIBUTING.md](CONTRIBUTING.md)). An approval by a person other than the author is **not** required: with one active author a required approval would stop every merge, so the checks must pass and nothing more is required. This is a decision, not an oversight.
- **Security reports** go as in [SECURITY.md](SECURITY.md).

## If the maintainer cannot go on

There is no second person who can take over today: the settings, the releases and the security reports stay with the owner. The licences (MIT or Apache 2.0, at the user's option) let anyone who has a copy carry on, and the CI keeps no secret that a person could lose. A second maintainer with admin rights, or a move to an organisation with two owners, would remove this single point; it is open work, not a promise.

The BearSSL fork that this project wraps has one author too ([zystem/BearSSL](https://github.com/zystem/BearSSL), its own [GOVERNANCE.md](https://github.com/zystem/BearSSL/blob/master/GOVERNANCE.md)).
