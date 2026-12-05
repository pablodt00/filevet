import html
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime

from filevet import __version__
from filevet.core.artifact import Artifact
from filevet.core.finding import Finding, Severity
from filevet.core.report import Report

Scanned = Sequence[tuple[str, Report]]
RULES_URL = "https://github.com/pablodt00/filevet/blob/master/docs/rules/{}.md"
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}
UDM_ACTION = {"block": "BLOCK", "review": "QUARANTINE"}
XML_INVALID = dict.fromkeys([*range(0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0xFFFE, 0xFFFF])
MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~])")


def sarif(scanned: Scanned) -> str:
    results, rules = [], {}
    for path, report in scanned:
        names = {a.id: a.name for a in report.artifacts if a.depth}
        for f in report.findings:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.rule_id},
                "helpUri": RULES_URL.format(f.rule_id),
            }
            if f.explanation and f.mitigation:
                rules[f.rule_id]["help"] = {"text": f"{f.explanation}\n\n{f.mitigation}"}
            location: dict[str, object] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": 1},
                }
            }
            inner = names.get(f.artifact_id) if f.artifact_id else None
            if inner:
                location["logicalLocations"] = [{"name": inner, "kind": "member"}]
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "note"),
                    "message": {"text": _message(f)},
                    "locations": [location],
                    "properties": {
                        "severity": f.severity,
                        "confidence": f.confidence,
                        "verdict": report.verdict,
                    },
                }
            )
    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "filevet",
                        "version": __version__,
                        "informationUri": "https://github.com/pablodt00/filevet",
                        "rules": sorted(rules.values(), key=lambda r: str(r["id"])),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)


def junit(scanned: Scanned) -> str:
    failures = sum(r.verdict in {"review", "block"} for _, r in scanned)
    cases = []
    for path, report in scanned:
        body = ""
        if report.verdict in {"review", "block"}:
            text = "\n".join(f"{f.severity} {f.rule_id}: {_message(f)}" for f in report.findings)
            body = f'<failure message="{_xml(report.verdict)}">{_xml(text)}</failure>'
        cases.append(f'<testcase classname="filevet" name="{_xml(path)}">{body}</testcase>')
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<testsuite name="filevet" tests="{len(scanned)}" failures="{failures}">'
        + "".join(cases)
        + "</testsuite>"
    )


def markdown(scanned: Scanned) -> str:
    out = []
    for path, report in scanned:
        out.append(f"### filevet: `{_md_code(path)}` is **{report.verdict}**\n")
        out.append(f"{_md(report.decision.reason)}\n")
        if report.findings:
            out.append("| Severity | Rule | Title | Evidence |\n| --- | --- | --- | --- |")
            for f in sorted(report.findings, key=lambda f: -f.severity.rank):
                cells = (f.severity, f.rule_id, _md(f.title), f"`{_md_code(f.evidence)}`")
                out.append("| " + " | ".join(cells) + " |")
            out.append("")
            for rule_id, f in sorted({f.rule_id: f for f in report.findings}.items()):
                if f.explanation and f.mitigation:
                    out.append(f"**`{rule_id}`**: {_md(f.explanation)} {_md(f.mitigation)}\n")
    return "\n".join(out)


def udm(scanned: Scanned, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).isoformat()
    events = []
    for path, report in scanned:
        top = report.artifacts[0]
        base: dict[str, object] = {
            "event_timestamp": stamp,
            "event_type": "SCAN_FILE",
            "vendor_name": "filevet",
            "product_name": "filevet",
            "product_version": __version__,
        }
        for f in report.findings:
            full_path, artifact = _member(path, report, f)
            result = {
                "rule_id": f.rule_id,
                "rule_name": f.title,
                "severity": "INFORMATIONAL" if f.severity == "info" else f.severity.upper(),
                "confidence_score": f.confidence,
                "summary": f.title,
                "description": f.description,
                "detection_fields": [
                    {"key": "evidence", "value": f.evidence},
                    {"key": "verdict", "value": report.verdict},
                ],
            }
            events.append(_udm_event(base, full_path, artifact, result))
        result = {
            "summary": report.decision.reason,
            "action": [UDM_ACTION.get(report.verdict, "ALLOW")],
            "detection_fields": [
                {"key": "verdict", "value": report.verdict},
                {"key": "policy", "value": report.decision.policy},
                {"key": "findings", "value": str(len(report.findings))},
            ],
        }
        events.append(_udm_event(base, path, top, result))
    return "\n".join(json.dumps(e) for e in events)


def splunk_hec(scanned: Scanned, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).timestamp()
    events = []
    for path, report in scanned:
        for f in report.findings:
            full_path, artifact = _member(path, report, f)
            event = {
                **_hec_file(full_path, artifact),
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "analyzer": f.analyzer,
                "verdict": report.verdict,
            }
            events.append(_hec(stamp, "filevet:finding", event))
        event = {
            **_hec_file(path, report.artifacts[0]),
            "verdict": report.verdict,
            "policy": report.decision.policy,
            "reason": report.decision.reason,
            "summary": report.summary,
        }
        events.append(_hec(stamp, "filevet:summary", event))
    return "\n".join(json.dumps(e) for e in events)


def fails(report: Report, threshold: str) -> bool:
    if threshold in {s.value for s in Severity}:
        floor = Severity(threshold).rank
        return any(f.severity.rank >= floor for f in report.findings)
    order = ["pass", "pass_with_findings", "review", "block"]
    return order.index(report.verdict) >= order.index(threshold)


def _message(f: Finding) -> str:
    return f"{f.title}. {f.description}".strip() + (
        f" Evidence: {f.evidence}" if f.evidence else ""
    )


def _member(path: str, report: Report, f: Finding) -> tuple[str, Artifact]:
    by_id = {a.id: a for a in report.artifacts}
    artifact = by_id.get(f.artifact_id) if f.artifact_id else None
    if artifact is None or not artifact.depth:
        return path, report.artifacts[0]
    return f"{path}!/{artifact.name}", artifact


def _udm_event(
    base: dict[str, object], full_path: str, artifact: Artifact, result: dict[str, object]
) -> dict[str, object]:
    file = {
        "full_path": full_path,
        "sha256": artifact.sha256,
        "md5": artifact.md5,
        "size": str(artifact.size),
        "mime_type": artifact.detected_type,
    }
    return {"metadata": base, "target": {"file": file}, "security_result": [result]}


def _hec_file(full_path: str, artifact: Artifact) -> dict[str, object]:
    return {
        "file_path": full_path,
        "sha256": artifact.sha256,
        "md5": artifact.md5,
        "size": artifact.size,
        "file_type": artifact.detected_type,
    }


def _hec(stamp: float, sourcetype: str, event: dict[str, object]) -> dict[str, object]:
    return {"time": stamp, "source": "filevet", "sourcetype": sourcetype, "event": event}


def _xml(text: str) -> str:
    return html.escape(text.translate(XML_INVALID), quote=True)


def _md(text: str) -> str:
    return MARKDOWN_SPECIAL.sub(r"\\\1", html.escape(" ".join(text.split()), quote=False))


def _md_code(text: str) -> str:
    return " ".join(text.split()).replace("`", "'").replace("|", "\\|")
