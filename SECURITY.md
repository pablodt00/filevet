# Security policy

filevet's job is to open hostile files, so a bug in filevet itself can expose the machine it runs on. Thanks for reporting security problems privately.

## Supported versions

From 1.0.0, filevet follows semantic versioning ([docs/stability.md](docs/stability.md)).

| Version | Bug fixes | Security fixes |
| --- | --- | --- |
| Latest minor of the latest major, for example 1.4 | Yes | Yes |
| Older minors of the latest major | No | Fixed in a patch of the latest minor. Upgrading within the major is safe by design |
| Older majors and 0.x | No | No |

Until 1.0.0 ships, the latest 0.x minor gets security fixes. The Docker image and the Helm chart follow the same table.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the [Security tab](https://github.com/pablodt00/filevet/security) and click **Report a vulnerability**, or go straight to the [report form](https://github.com/pablodt00/filevet/security/advisories/new).

Please don't report vulnerabilities in public issues, discussions or pull requests.

## What to include

- The filevet version (`filevet version`) and how you installed it (pip, pipx, uv, Docker).
- The file type involved.
- A minimal way to reproduce the problem.
- What you expected and what happened.

Don't attach real malware or files with real personal or financial data. Describe how to build the test case instead, for example as a short script that generates it.

## What to expect

| Step | Target |
| --- | --- |
| Acknowledge your report | Within 7 days |
| Assess it and tell you whether we accept it | Within 14 days |
| Release a fix | Within 90 days |

We'll keep you updated, agree on a disclosure date with you, and credit you in the advisory unless you'd rather stay anonymous.

## Scope

The [threat model](docs/threat-model.md) explains what filevet defends against. These count as vulnerabilities:

- A crafted file escapes the sandbox or isolation around the parsers.
- A crafted file crashes or hangs the scanner, or exhausts its memory or disk (denial of service).
- A crafted file makes filevet read, write or send host files, or reach the network.
- filevet leaks file contents into logs or reports beyond the documented, truncated evidence.
- Problems in our release process that could let someone tamper with published packages or images.

These are normal bugs, so please open a regular issue:

- A missed detection: a malicious file that filevet doesn't flag.
- A false positive: a legitimate file that gets flagged.

## Supply chain

OSV-Scanner checks `uv.lock` on every pull request and weekly, and checks the published image weekly. Results go to code scanning. Ignored advisories live in [osv-scanner.toml](osv-scanner.toml), each with a reason and an expiry date.

Release artifacts and their SLSA level, as the workflows stand today:

| Artifact | Evidence | SLSA Build level |
| --- | --- | --- |
| PyPI wheel and sdist | `actions/attest-build-provenance` attestation, built in `publish.yml` | L2: the build and the attestation run in one workflow, not in an isolated reusable builder |
| Container image | `actions/attest-build-provenance` attestation (also pushed to the registry), BuildKit `provenance: mode=max`, cosign keyless signature and SPDX SBOM attestation | L2: same workflow as the wheel |

L3 needs the build to run in a reusable workflow that the release job can't alter, such as `slsa-framework/slsa-github-generator`. We stay at L2 for now: `publish.yml` only runs from release tags and `master`, the actions are pinned by SHA, and the `pypi` environment gates the upload. Verify with `gh attestation verify` as shown in each release's notes.
