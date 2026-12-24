# Security policies

Kind of page: **reference** (the rules the project follows). State on 2026-12-17; where a rule is not yet enforced by a machine, it says so.

## Secrets and credentials

- **Nothing secret is committed.** GitHub secret scanning and push protection are on for the repository (Settings, Code security). The test data (keys in the Wycheproof vectors and in `tests/`) are public test values, never keys of anyone.
- **The CI keeps no long-lived secret.** No Actions secret is set today (the list is empty on 2026-12-17). The workflow `update-cacert.yaml` names a deploy key, `DEPLOY_KEY`, for the step that pushes a certificate update; without it that step cannot run, and nothing else depends on it. Workflows get a short-lived `GITHUB_TOKEN` with the permissions they declare, never more.
- **Storing and access**: a secret, if one is added, is an Actions secret of the repository (never in a file, a log, a command-line argument or a URL), is readable only by the workflow that needs it, and is not given to a job that runs code of a pull request from a fork (no `pull_request_target`).
- **Rotation**: a deploy key or token is replaced when a person who knew it leaves, after any suspected leak (at once), and at least once a year. A leaked credential is revoked first, then the history is looked at.
- **Account security**: the maintainer's GitHub account uses two-factor authentication; GitHub requires it for anyone who contributes code.

## Dependencies and software composition analysis

- **How they are chosen**: a dependency must be free software with an OSI-approved licence, maintained, and needed. The runtime ones are two: BearSSL (the pinned submodule `bearssl/csources`, our fork, built into the user's program) and Nim itself. The test-only one is `unittest2` (`requires` in `bearssl.nimble`). The CI uses GitHub Actions.
- **How they are obtained and tracked**: the Nim dependencies are declared in `bearssl.nimble` (a computer-readable list, read by `nimble`); the C code is a submodule pinned to a commit, with each move recorded in `bearssl/csources.versions` and checked by a test; the actions are pinned by commit hash and kept up to date by Renovate (`renovate.json`; Dependabot is not used, it does not read nimble). The dependency graph and Dependabot alerts are on since 2026-12-19. A move of the C code is a pull request with its own version.
- **Threshold for remediation**: a known vulnerability in a dependency that is exploitable through this project is fixed (the dependency updated, or the use removed) within **14 days** when its severity is critical or high, within **60 days** when medium, and in the next release when low. A licence that is not free is removed before the next release.
- **Before a release** the maintainer checks the open Dependabot and code scanning alerts; a release is not made with an open alert at or above the threshold that is overdue.
- **Not automated yet** (open work, see [roadmap.md](roadmap.md)): a check of every pull request against a database of vulnerable dependencies for the Nim dependencies, and a generated list of the dependencies of a release (SBOM).

## Static analysis (SAST)

- CodeQL (`codeql.yml`) analyses the C code of the submodule and the workflows on every pull request, on pushes to `master` and weekly; the OpenSSF Scorecard runs weekly. The compiler's own checks (style check as error, warnings) and the sanitizer runs are part of the same gate.
- **Threshold for remediation**: a finding of severity error (high or critical) is fixed before the change is merged or the release is made; a medium one within 60 days; a false positive is dismissed in code scanning with the reason written there. A finding is never made to go away by switching the check off.
- Both CodeQL jobs (`Analyze (actions)`, `Analyze (c-cpp)`) are required status checks of the branch protection of `master` (since 2026-12-19). A finding is mended or dismissed with its reason; the nine alerts of the first run were dismissed on 2026-12-19: seven for DES/3DES that BearSSL offers for legacy use, one deliberate pointer split, one checkout of a release commit (not a pull request).

## Tests

- **Policy**: major new functionality is added with automated tests, and a fixed bug with a regression test, in the same change ([CONTRIBUTING.md](../CONTRIBUTING.md)). A test is never skipped, loosened or switched off to get green; a check that cannot run in a place says so and names where it does run.
- **When and how the tests run**: [CONTRIBUTING.md](../CONTRIBUTING.md), "When and how the tests run".
- **Results** are JUnit XML, read by `tools/check_junit` with an XML parser; the exit code and the file must both say success.
- **Coverage** is not measured today (no statement-coverage figure is claimed).

## Collaborators and permissions

Escalated permissions (write access, releases, settings) are given only after the owner has reviewed the person: accepted contributions over time, a known identity, two-factor authentication ([GOVERNANCE.md](../GOVERNANCE.md)). The list of people with access is in that file; today it is the owner alone.

## Vulnerability handling

[SECURITY.md](../SECURITY.md): how to report, the response time, the disclosure policy, what is published.
