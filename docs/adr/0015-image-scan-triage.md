# 15. Triage of the image scan

Date: 2026-12-04

## Status

Accepted

## Context

The weekly OSV-Scanner run on the published image reported 93 advisories, almost all in Debian base packages. Checked against the Debian security tracker for trixie, 13 were OpenSSL CVEs with a fix, one (DSA-6682-1) had no tracker entry, and the rest had no fix or were rated unimportant.

## Decision

13 OpenSSL CVEs are fixed in `openssl 3.5.10-1~deb13u1`. DSA-6682-1 is not in the tracker data and is left unignored, so the next scan shows whether the rebuild closed it. The `Dockerfile` runs `apt-get upgrade`, but the CI image build restored that layer from the GitHub Actions cache, so the `image-scan` job kept scanning `openssl 3.5.9` and failed on master since `ed311e7`. The final stage is now named `runtime` and the `docker-build` job passes `no-cache-filters: runtime`, so the upgrade runs on every build.

The other advisories have no Debian fix. They are listed in `osv-scanner.toml` with a reason and `ignoreUntil = 2027-03-04`, so they come back for review at expiry. Packages the Python runtime links against (glibc, sqlite3, openssl) can't be dropped from the slim image.

The image scan keeps `continue-on-error: true`. A failing gate today would be red on advisories nobody can fix, and the base is rebuilt weekly. Revisit the gate once the ignore list is empty of high and critical entries, and then fail only on fixable high or critical findings.

## Consequences

Findings that gain a Debian fix after the ignore was written still show up as ignored until expiry. Re-run the triage when the ignores expire or the base image digest changes.
