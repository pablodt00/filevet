import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from defusedxml.ElementTree import fromstring

from filevet.core.artifact import Artifact
from filevet.core.finding import Finding
from filevet.core.report import Report
from filevet.interfaces import formats
from filevet.policies import Policy

TOP = Artifact(
    name="a", size=0, sha256="", md5="", declared_type=None, detected_type="zip", path=Path()
)
GOLDEN = Path(__file__).parent / "golden"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _report(*findings: Finding) -> Report:
    child = Artifact.model_validate(
        {**TOP.model_dump(), "name": "inner/x.csv", "depth": 1, "path": Path()}
    )
    stamped = [f.model_copy(update={"artifact_id": child.id}) for f in findings]
    return Policy.load("default").apply([TOP, child], stamped, [])


HOSTILE = Finding(
    rule_id="parser.csv_formula_injection",
    title="Formula <b>|`x`",
    description="d\x01",
    severity="high",
    evidence="=cmd|' /C calc'!A0",
)


def test_sarif() -> None:
    log = json.loads(formats.sarif([("dir/a.zip", _report(HOSTILE)), ("b.pdf", _report())]))
    assert log["version"] == "2.1.0"
    [result] = log["runs"][0]["results"]
    assert (result["ruleId"], result["level"]) == ("parser.csv_formula_injection", "error")
    location = result["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "dir/a.zip"
    assert location["logicalLocations"] == [{"name": "inner/x.csv", "kind": "member"}]
    rule = log["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["helpUri"].endswith("docs/rules/parser.csv_formula_injection.md")


def test_junit_is_valid_xml_and_escaped() -> None:
    xml = formats.junit([("a<&>.zip", _report(HOSTILE)), ("b.pdf", _report())])
    root = fromstring(xml.split("\n", 1)[1])
    assert (root.get("tests"), root.get("failures")) == ("2", "1")
    cases = list(root)
    assert cases[0].get("name") == "a<&>.zip"
    assert cases[0][0].get("message") == "block"
    assert len(cases[1]) == 0


def test_markdown_escapes_markup() -> None:
    text = formats.markdown([("a`b.zip", _report(HOSTILE))])
    assert "<b>" not in text
    assert "&lt;b&gt;" in text
    assert "`a'b.zip`" in text
    row = next(line for line in text.splitlines() if line.startswith("| high"))
    assert row.count(" | ") == 3


def _golden_report() -> Report:
    top = TOP.model_copy(update={"size": 10, "sha256": "a" * 64, "md5": "b" * 32})
    child = top.model_copy(
        update={"name": "inner/x.csv", "depth": 1, "sha256": "c" * 64, "md5": "d" * 32}
    )
    stamped = [f.model_copy(update={"artifact_id": child.id}) for f in (HOSTILE, HOSTILE)]
    return Policy.load("default").apply([top, child], stamped[:1], [])


def _check_golden(name: str, text: str) -> None:
    for line in text.splitlines():
        json.loads(line)
    assert text + "\n" == (GOLDEN / name).read_text()


def test_udm_golden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(formats, "__version__", "0.0.0")
    _check_golden("udm.ndjson", formats.udm([("a.zip", _golden_report())], NOW))


def test_splunk_hec_golden() -> None:
    _check_golden("splunk_hec.ndjson", formats.splunk_hec([("a.zip", _golden_report())], NOW))


def test_siem_evidence_stays_escaped_and_capped() -> None:
    long = Finding.model_validate({**HOSTILE.model_dump(), "evidence": "\x00\n" * 500})
    scanned = [("a.zip", _report(long))]
    udm = [json.loads(x) for x in formats.udm(scanned, NOW).splitlines()]
    hec = [json.loads(x) for x in formats.splunk_hec(scanned, NOW).splitlines()]
    values = [
        d["value"]
        for d in udm[0]["security_result"][0]["detection_fields"]
        if d["key"] == "evidence"
    ] + [hec[0]["event"]["evidence"]]
    assert len(values) == 2
    for value in values:
        assert len(value) <= 256 and "\x00" not in value and "\n" not in value


def test_siem_summary_event_for_clean_file() -> None:
    [event] = (json.loads(x) for x in formats.udm([("b.pdf", _report())], NOW).splitlines())
    assert event["security_result"][0]["action"] == ["ALLOW"]
    [hec] = (json.loads(x) for x in formats.splunk_hec([("b.pdf", _report())], NOW).splitlines())
    assert hec["sourcetype"] == "filevet:summary"


def test_fails() -> None:
    report = _report(HOSTILE)
    assert formats.fails(report, "high") and formats.fails(report, "block")
    assert not formats.fails(report, "critical")
    assert not formats.fails(_report(), "pass_with_findings")


def test_xml_drops_only_forbidden_characters() -> None:
    assert formats._xml("a\x00b\x08c\x0bd\x1fe\tf\ng\r\ufffe<") == "abcde\tf\ng\r&lt;"


def test_explanation_reaches_sarif_and_markdown() -> None:
    f = HOSTILE.model_copy(update={"explanation": "It means *this*.", "mitigation": "Do that."})
    rule = json.loads(formats.sarif([("a.csv", _report(f))]))["runs"][0]["tool"]["driver"]["rules"][
        0
    ]
    assert rule["help"]["text"] == "It means *this*.\n\nDo that."
    assert "It means \\*this\\*\\. Do that\\." in formats.markdown([("a.csv", _report(f))])
