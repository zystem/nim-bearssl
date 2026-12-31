# Governance

`zystem/nim-bearssl` is run by two maintainers, one of whom writes nearly all the code. This file says how it is run, so that a contributor knows what to expect, a user knows what the controls are, and the project can go on if one of the two cannot.

## Members and roles

| Member | Role | Access to sensitive resources |
|---|---|---|
| `zystem` (the owner of the repository) | maintainer: decides, reviews and merges, makes releases (creates and signs the tag, writes the release notes), answers security reports, holds the settings of the repository (branch protection, security settings, Renovate, code scanning) and the OpenSSF badge entry | admin of the repository and its settings. The CI has no long-lived secret set ([docs/security-policies.md](docs/security-policies.md)) |
| `Juliesergienko` (collaborator since 2026-12-23) | second maintainer: reviews and merges pull requests, triages and closes issues, makes releases (creates and signs a tag) | write access to the repository (the most that a collaborator of a personal repository can have); no access to the settings |
| contributors | anyone who sends a pull request or an issue | none |

This is the complete list of members with access to sensitive resources (as GitHub shows it on 2026-12-31). The list is changed in this file when a permission is granted or removed.

## How the project is run

- **Decisions** are made by the maintainers, in the open: in issues and pull requests, with the reasons in the commit message or in `docs/`. What the project plans to do and not to do is in [docs/roadmap.md](docs/roadmap.md).
- **Contributions** come as pull requests and follow [CONTRIBUTING.md](CONTRIBUTING.md).
- **Escalated permissions** (write access to the repository, the right to publish releases, access to the settings) are given only to a person who has contributed accepted changes over time, whose identity is known to the owner, who uses two-factor authentication (GitHub requires it of anyone who contributes code), and who has been reviewed by the owner before the permission is granted. Nobody has them besides the owner and the second maintainer, who has write access only.
- **Releases** are made as in [docs/releasing.md](docs/releasing.md).
- **Review of changes**: every change to `master` is a pull request that the automatic checks gate (build and tests on four platforms, sanitizers, constant-time test; see [CONTRIBUTING.md](CONTRIBUTING.md)). An approval by a person other than the author is **not** required: with one active author a required approval would stop every merge, so the checks must pass and nothing more is required. This is a decision, not an oversight.
- **Security reports** go as in [SECURITY.md](SECURITY.md).

## If one maintainer cannot go on

The project must be able to create and close issues, accept changes and release a version within a week of the loss of either maintainer. What each task needs, and who can do it:

| Task | What it needs | Who can do it |
|---|---|---|
| create and close issues, label and answer | write access | either |
| review and merge a pull request | write access; the checks pass (the branch protection of `master`) | either |
| make a release | write access to push a tag; the steps in [docs/releasing.md](docs/releasing.md); the tag is signed with the SSH key of whoever makes it | either |
| update the dependencies | Renovate opens the pull requests (the actions, the pins of zystem/ci, the Nim version); the C code moves by a pull request ([docs/releasing.md](docs/releasing.md)) | either |
| change the settings of the repository, the branch protection, the security settings, give or take access, the badge entry | admin | the owner only (a personal repository has no role between write and owner) |
| read private vulnerability reports | admin or security manager | the owner only; see [SECURITY.md](SECURITY.md) |

Nothing else is needed: the CI keeps no secret that a person could lose, there is no domain name or package account, and the licences (MIT or Apache 2.0, at the user's option) let anyone who has a copy carry on. If the **owner** cannot go on, the second maintainer carries on with write access as above; taking over the settings needs the owner's account to be handed over or the repository to be transferred. A move to an organisation with two owners would remove that single point; it is open work ([docs/roadmap.md](docs/roadmap.md)).

The BearSSL fork that this project wraps has one author too ([zystem/BearSSL](https://github.com/zystem/BearSSL), its own [GOVERNANCE.md](https://github.com/zystem/BearSSL/blob/master/GOVERNANCE.md)).
