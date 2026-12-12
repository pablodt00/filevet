# Integrations

## GitHub Action

The repository is a GitHub Action. It scans the documents a pull request adds or changes and uploads the findings to code scanning as SARIF.

```yaml
jobs:
  filevet:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: pablodt00/filevet@v1.0.0  # pin to a release tag
        with:
          policy: strict
```

| Input | Default | Effect |
| --- | --- | --- |
| `pattern` | common document extensions | Extended regular expression for the paths to scan |
| `policy` | `default` | Built-in policy name or path to a policy file |
| `fail-on` | `block` | Severity or verdict that fails the step |
| `version` | latest | filevet version to install from PyPI |

The action skips symbolic links and deleted files, and passes file names after `--` so a name can't be read as an option.

## pre-commit

```yaml
repos:
  - repo: https://github.com/pablodt00/filevet
    rev: v1.0.0
    hooks:
      - id: filevet
```

The hook fails the commit when a staged document gets a `block` verdict.

## Other CI systems

Any CI can run the CLI. Pick the output with `--format`:

| Format | For |
| --- | --- |
| `sarif` | GitHub code scanning and other SARIF 2.1.0 tools. Each rule links to its page in the rule reference |
| `junit` | CI dashboards. One test case per file, failed on `review` or `block` |
| `markdown` | Pull request comments |
| `udm` | Google Security Operations. One event per finding plus a summary event with the verdict |
| `splunk-hec` | Splunk HTTP Event Collector. One event per finding plus a summary event |
| `table` | People at a terminal |

```sh
filevet scan --format junit --output filevet.xml --fail-on review -- docs/*.pdf
```

`--fail-on <severity|verdict>` makes the exit code `1` when any file reaches that severity or verdict and `0` otherwise.

## SIEMs

`udm` and `splunk-hec` write one JSON event per line. Each file gets one event per finding and one summary event with the verdict. Evidence is escaped and capped at 256 characters, as in every format.

```sh
filevet scan --format udm --output filevet.ndjson -- incoming/*.pdf
```

Ship the file with your log shipper, or POST the lines to the SIEM's ingestion endpoint. To push results from the REST API instead, use the [signed webhooks](api.md#webhooks) and convert the report in the receiver.

### Google Security Operations (UDM)

Events are `SCAN_FILE`. The rule ID goes to `security_result.rule_id`, the severity to `security_result.severity`, the file name and hashes to `target.file`, and the verdict to a `verdict` detection field. A file inside an archive is shown as `archive.zip!/inner/name`.

```json
{"metadata": {"event_timestamp": "2026-01-02T03:04:05+00:00", "event_type": "SCAN_FILE", "vendor_name": "filevet", "product_name": "filevet", "product_version": "0.5.1"}, "target": {"file": {"full_path": "invoice.zip!/inner/x.csv", "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "md5": "dddddddddddddddddddddddddddddddd", "size": "10", "mime_type": "zip"}}, "security_result": [{"rule_id": "parser.csv_formula_injection", "rule_name": "Formula injection", "severity": "HIGH", "confidence_score": 1.0, "summary": "Formula injection", "description": "A cell starts with a formula character.", "detection_fields": [{"key": "evidence", "value": "=cmd|' /C calc'!A0"}, {"key": "verdict", "value": "block"}]}]}
```

The summary event has the policy's reason in `security_result.summary` and `action` `BLOCK` for a `block` verdict, `QUARANTINE` for `review` and `ALLOW` otherwise.

### Splunk (HEC)

Each line is a HEC event with `source` `filevet` and sourcetype `filevet:finding` or `filevet:summary`.

```json
{"time": 1767323045.0, "source": "filevet", "sourcetype": "filevet:finding", "event": {"file_path": "invoice.zip!/inner/x.csv", "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "md5": "dddddddddddddddddddddddddddddddd", "size": 10, "file_type": "zip", "rule_id": "parser.csv_formula_injection", "title": "Formula injection", "description": "A cell starts with a formula character.", "severity": "high", "confidence": 1.0, "evidence": "=cmd|' /C calc'!A0", "analyzer": "parser.csv_formula_injection", "verdict": "block"}}
```

```sh
curl -H "Authorization: Splunk $HEC_TOKEN" --data-binary @filevet.ndjson https://splunk.example.com:8088/services/collector/event
```

## Python applications

The `examples/` directory in the repository has four small integrations:

| Example | Does |
| --- | --- |
| `fastapi_upload.py` | An upload endpoint that scans with `ascan` and refuses blocked files |
| `django_upload.py` | The same for Django, with `scan`. Returns 201, 202 for review or 422 for block |
| `s3_quarantine.py` | An S3 event handler that moves blocked or reviewed files to a quarantine bucket |
| `rag_ingestion.py` | Scans with the `ai-ingestion` policy and indexes only the visible text |

## Docker Compose

`docker-compose.yml` runs the API, a worker, Redis and ClamAV. The worker and Redis sit on an internal network with no route out.

```sh
export FILEVET_SPOOL_KEY=... FILEVET_API_KEYS=...
docker compose up -d
```

See [REST API](api.md) for the settings and [Kubernetes](kubernetes.md) for the Helm chart.
