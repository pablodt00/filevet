# Detection and false positives

These numbers describe regression coverage, not real-world accuracy. The corpus is synthetic and written by this project, so every malicious case was built by someone who knew the rule it should trigger. filevet hasn't been measured against real-world traffic.

## Results

Run on the corpus in `tests/corpus/cases/`: 91 malicious cases (`must_find` isn't empty) and 54 benign ones (`must_find` is empty). A file counts as flagged when the policy gives it the verdict `review` or `block`.

| Policy | Malicious cases blocked or reviewed | Benign cases passed clean | Benign cases flagged |
| --- | --- | --- | --- |
| default | 89 of 91 | 54 of 54 | 0 |
| strict | 91 of 91 | 47 of 54 | 7 |
| ai-ingestion | 89 of 91 | 52 of 54 | 2 |

By rule family, counting malicious cases whose `must_find` names a rule in that family:

| Rule family | Malicious cases | Cases with a finding in the family |
| --- | --- | --- |
| `ai` | 16 | 16 |
| `basic` | 2 | 2 |
| `format` | 2 | 2 |
| `integrity` | 14 | 14 |
| `malware` | 26 | 26 |
| `parser` | 32 | 32 |

A case can name rules from more than one family, so the rows add up to more than 91. The second column is 100% by construction: the corpus test fails when a `must_find` rule is missing, so this table can only drop below that if a case is skipped.

## Method

```bash
uv run python -I scripts/detection_table.py
```

The script generates each case with its generator, scans it, applies each policy to the findings and prints both tables. Nothing is committed and no file is kept. Rerun it on each release and update this page.

## Limits

- The benign cases are look-alikes written to test specific rules. Real invoices and statements are messier.
- `strict` flags more benign files on purpose. It trades false positives for fewer misses.
- The tables don't include the AI test runs. Those are one-off adversarial sessions, not a stable set, and their results are in [`ai-tests/metrics.csv`](https://github.com/pablodt00/filevet/blob/master/ai-tests/metrics.csv).
- The corpus runs without ClamAV, so signature detection of known malware isn't part of these numbers.

## Known misses

- [False negatives](https://github.com/pablodt00/filevet/issues?q=label%3Afalse-negative): files filevet should have flagged.
- [False positives](https://github.com/pablodt00/filevet/issues?q=label%3Afalse-positive): files it flagged and shouldn't have.
- [`tests/corpus/regressions/cases.yaml`](https://github.com/pablodt00/filevet/blob/master/tests/corpus/regressions/cases.yaml): cases found by AI tests, kept as regression tests.
- Each [rule page](rules/index.md) lists the rule's known false positives. The README's Limitations section lists what filevet doesn't try to catch.
