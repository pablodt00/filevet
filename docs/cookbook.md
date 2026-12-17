# Policy cookbook

Recipes for common needs. Each policy recipe is a complete file you can pass to `--policy`, to `Policy.load()` or to `FILEVET_POLICY`. The format is described in [Policies](policies.md), and `filevet schema policy` prints its JSON schema.

Try a policy on sample files before rolling it out:

```sh
make corpus
filevet policy test ./our-policy.yaml --corpus tmp-samples/corpus
```

## Start from the default

The built-in `default` policy is short. Copy it and change what you need:

```yaml
policy_version: 1
name: ours
rules:
  - match: { severity: [critical, high] }
    action: block
  - match: { rule_id: format.iso20022_schema }
    action: allow
  - match: { severity: medium }
    action: review
default_action: pass_with_findings
```

Rules are checked in order and the first match wins, so put specific rules above general ones.

## Block a rule whatever its severity

Macros have no place in an invoice. Block every `malware.office_macros` finding, including the medium ones for macros that don't auto-run:

```yaml
policy_version: 1
name: no-macros
rules:
  - match: { rule_id: malware.office_macros }
    action: block
  - match: { severity: [critical, high] }
    action: block
  - match: { severity: medium }
    action: review
default_action: pass_with_findings
```

## Lower the severity of plain links

A PDF with a `/URI` link is common and rarely dangerous. An override changes the severity in the report before the rules run:

```yaml
policy_version: 1
name: links-are-low
overrides:
  - match: { rule_id: malware.pdf_active_content, evidence_contains: "/URI" }
    severity: low
rules:
  - match: { severity: [critical, high] }
    action: block
  - match: { severity: medium }
    action: review
default_action: pass_with_findings
```

## Review only when tampering signals combine

One integrity signal on its own is often innocent: a statement that was saved twice, or a date at the edge of a period. Send a file to review only when two or more appear together:

```yaml
policy_version: 1
name: combined-integrity
rules:
  - match: { severity: [critical, high] }
    action: block
  - match: { rule_id: "integrity.*" }
    action: review
    when: { min_count: 2 }
  - match: { rule_id: "integrity.*" }
    action: pass_with_findings
  - match: { severity: medium }
    action: review
default_action: pass_with_findings
```

The third rule catches the single integrity findings that the second one skipped, so they don't fall through to the medium rule.

## Never pass a file that wasn't fully scanned

When an analyzer crashes or times out, or a recursion limit stops the scan, filevet adds `pipeline.analyzer_error` or `pipeline.limit_exceeded`. Both are `high`, so every policy that blocks `high` already blocks them. If your policy is more lenient, keep a rule for them at the top:

```yaml
policy_version: 1
name: lenient
rules:
  - match: { rule_id: "pipeline.*" }
    action: block
  - match: { severity: critical }
    action: block
  - match: { severity: high }
    action: review
default_action: pass_with_findings
```

## Roll out in review-only mode

While you learn what your traffic looks like, block only `critical` findings and send everything else to review:

```yaml
policy_version: 1
name: shadow
rules:
  - match: { severity: critical }
    action: block
  - match: { severity: [high, medium, low] }
    action: review
default_action: pass_with_findings
```

## Silence one rule for one known file

Use a suppression instead of a policy change when a single file is the problem. It names the file's SHA-256, gives a reason and expires:

```yaml
suppressions:
  - rule_id: parser.csv_formula_injection
    sha256: 50d858e0985ecc7f60418aaf0cc5ab587f42c2570a884095a9e8ccacd0f6545c
    reason: Supplier export with HYPERLINK formulas, checked by the AP team
    expires: 2027-03-31
```

```sh
filevet scan export.csv --suppressions suppressions.yaml
```

## Scan a folder and quarantine

`filevet scan` takes files, not folders, so hand it the list from `find`. With `--format json` you get one report per file, in the order you passed them, or a single report when there is only one file. When `filevet` runs on its own, its exit code is the strictest verdict of the batch (see [Exit codes](https://github.com/pablodt00/filevet#exit-codes)). The command below only lists verdicts. Behind `xargs` and `jq` the exit code is not filevet's: `xargs` turns `1` to `125` into `123`, and a pipeline ends with `jq`'s status.

```sh
find inbox -type f -print0 | xargs -0 filevet scan --format json \
  | jq -r 'if type == "array" then .[] else . end | "\(.verdict)\t\(.artifacts[0].name)"'
```

```text
pass_with_findings	camt053-statement-camt053.xml
pass_with_findings	xlsx-hidden-lookup-sheet-statement.xlsx
block	pdf-hidden-white-prompt-invoice.pdf
pass	csv-bank-statement-statement.csv
block	csv-with-embedded-pe-export.csv
block	exe-named-pdf-invoice.pdf
```

`--fail-on review` makes the exit code `1` when any file is `review` or `block`, and `0` otherwise, and `--fail-on block` does the same for blocked files only. That suits a gate that stops a whole batch. Run it without `xargs`, for example `filevet scan --fail-on review ./*.pdf > report.json`, and read its status directly. Exit code `3` (bad input) and `4` (internal error) stay as they are.

A batch is all or nothing: if one file is over the size limit or has vanished, `filevet` exits `3` for the whole batch and reports nothing. For a folder that keeps filling up, scan each file on its own, so that one oversized file can't stop the rest. This script moves every file out of the inbox, so no file is scanned twice: `block/` and `review/` for those verdicts, `passed/` for the rest, and `unscannable/` for files over the size limit. It skips files changed in the last minute, which may still be uploading. If `filevet` fails on a file (exit `4`, for example when the user can't read it) or can't be started at all (exit `127`), the file stays in the inbox and the script exits `1` after the loop, so cron mails you and systemd marks the unit failed.

```sh
#!/bin/bash
set -euo pipefail
in=${1:?inbox}; out=${2:?quarantine}
mkdir -p "$out"/{block,review,unscannable,passed}

failed=0
while IFS= read -r -d '' f; do
  status=0
  report=$(filevet scan --format json "$f" < /dev/null) || status=$?
  case $status in
    0|1|2) verdict=$(jq -r .verdict <<< "$report") ;;
    3) [[ -e $f ]] || continue; verdict=unscannable ;;
    *) echo "filevet failed on $f (exit $status)" >&2; failed=1; continue ;;
  esac
  case $verdict in
    block|review|unscannable) dest=$verdict ;;
    *) dest=passed ;;
  esac
  mv --backup=numbered -- "$f" "$out/$dest/" || failed=1
done < <(find "$in" -maxdepth 1 -type f -mmin +1 -print0)
exit $failed
```

`--backup=numbered` (GNU `mv`) keeps a second `invoice.pdf` as `invoice.pdf.~1~` instead of overwriting the first one. On the six samples above, `./quarantine.sh inbox quarantine` moves the three blocked files to `quarantine/block/` and the other three to `quarantine/passed/`. An uploader that renames a finished file into the inbox, rather than writing it there, never needs the one-minute wait. Run it as a user that can write to the two folders and nowhere else. Don't open anything in `quarantine/` with a viewer.

### Run it on a schedule

Cron runs with a minimal `PATH` (`/usr/bin:/bin`), so set it, or `filevet` and `jq` won't be found and nothing gets quarantined. Use the directory where `filevet` is installed, for example `/usr/local/bin` or `~/.local/bin` for pipx. A cron entry every five minutes:

```cron
PATH=/usr/local/bin:/usr/bin:/bin
*/5 * * * * flock -n /run/lock/filevet-quarantine.lock /usr/local/bin/quarantine.sh /srv/inbox /srv/quarantine
```

`flock -n` skips a run while the previous one is still going. For a systemd timer, the service can mount the whole file system read-only except the two folders, and cut off the network:

```ini
# /etc/systemd/system/filevet-quarantine.service
[Service]
Type=oneshot
User=filevet
ExecStart=/usr/local/bin/quarantine.sh /srv/inbox /srv/quarantine
ProtectSystem=strict
ReadWritePaths=/srv/inbox /srv/quarantine
PrivateTmp=yes
PrivateNetwork=yes
NoNewPrivileges=yes
TimeoutStartSec=30min
```

```ini
# /etc/systemd/system/filevet-quarantine.timer
[Timer]
OnCalendar=*:0/5
Persistent=true

[Install]
WantedBy=timers.target
```

`PrivateTmp` is there because filevet writes each file and its extracted children to a temporary directory while it scans. A systemd service doesn't overlap with itself, so no lock is needed.

### Large files

Every analyzer runs in its own process with a wall-clock timeout (`--timeout`, 30 seconds by default) and a memory cap, and an analyzer that hits either one adds `pipeline.analyzer_error`, which blocks the file. A 4 MB CSV takes about 7 seconds, and a batch is scanned one file at a time, so a large folder takes a while. Set `TimeoutStartSec` or your cron schedule with that in mind. [Capacity planning](capacity.md) has scan times per file type and explains the size and memory limits.
