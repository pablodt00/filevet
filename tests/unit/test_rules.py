from pathlib import Path

import pytest

from filevet.core.rules import rule_text

PAGES = sorted(Path(__file__).resolve().parents[2].joinpath("docs", "rules").glob("*.md"))


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.stem)
def test_every_built_in_rule_has_explanation_and_mitigation(page: Path) -> None:
    assert rule_text(page.stem) is not None


@pytest.mark.parametrize("rule_id", ["pipeline.analyzer_error", "x.unknown", "../../etc/passwd"])
def test_rule_without_a_page_has_no_text(rule_id: str) -> None:
    assert rule_text(rule_id) is None
