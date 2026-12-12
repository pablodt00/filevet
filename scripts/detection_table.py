import os
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from filevet.core.analyzer import Expected  # noqa: E402
from filevet.core.pipeline import scan  # noqa: E402
from filevet.policies import Policy  # noqa: E402
from tests.corpus import generators  # noqa: E402
from tests.corpus.generators import SAMPLES_ROOT  # noqa: E402
from tests.corpus.test_corpus import MESSAGES  # noqa: E402

POLICIES = ("default", "strict", "ai-ingestion")
FLAGGED = ("review", "block")


def main() -> None:
    os.environ.pop("FILEVET_CLAMD", None)
    policies = {name: Policy.load(name) for name in POLICIES}
    verdicts: dict[str, dict[str, list[str]]] = {n: defaultdict(list) for n in POLICIES}
    families: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    SAMPLES_ROOT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SAMPLES_ROOT) as tmp:
        sample_dir = Path(tmp)
        for message in MESSAGES:
            generators.iso20022_xsd(sample_dir, message=message)
        os.environ["FILEVET_XSD_DIR"] = str(sample_dir)
        for path in sorted((ROOT / "tests" / "corpus" / "cases").glob("*/expected.yaml")):
            case = yaml.safe_load(path.read_text())
            sample = getattr(generators, case["generator"])(sample_dir, **case["args"])
            report = scan(sample, expected=Expected.model_validate(case.get("context", {})))
            kind = "malicious" if case["must_find"] else "benign"
            for name, policy in policies.items():
                verdict = policy.apply(
                    report.artifacts, report.findings, report.analyzer_runs
                ).verdict
                verdicts[name][kind].append(verdict)
            found = {f.rule_id for f in report.findings}
            for family in {r.split(".")[0] for r in case["must_find"]}:
                families[family][0] += 1
                families[family][1] += any(r.startswith(family + ".") for r in found)
            sample.unlink()

    print(
        "| Policy | Malicious cases blocked or reviewed | Benign cases passed clean "
        "| Benign cases flagged |"
    )
    print("| --- | --- | --- | --- |")
    for name in POLICIES:
        bad, good = verdicts[name]["malicious"], verdicts[name]["benign"]
        caught = sum(v in FLAGGED for v in bad)
        flagged = sum(v in FLAGGED for v in good)
        print(
            f"| {name} | {caught} of {len(bad)} "
            f"| {len(good) - flagged} of {len(good)} | {flagged} |"
        )
    print()
    print("| Rule family | Malicious cases | Cases with a finding in the family |")
    print("| --- | --- | --- |")
    for family, (total, hit) in sorted(families.items()):
        print(f"| `{family}` | {total} | {hit} |")


if __name__ == "__main__":
    main()
