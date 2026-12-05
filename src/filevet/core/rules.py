import re
from functools import cache
from pathlib import Path

HERE = Path(__file__).resolve()
DIRS = (HERE.parents[1] / "rules", HERE.parents[3] / "docs" / "rules")
SECTION = re.compile(r"^## (.+)$", re.M)


@cache
def rule_text(rule_id: str) -> tuple[str, str] | None:
    if not re.fullmatch(r"[a-z]+\.[a-z0-9_]+", rule_id):
        return None
    for folder in DIRS:
        page = folder / f"{rule_id}.md"
        if page.is_file():
            parts = SECTION.split(page.read_text(encoding="utf-8"))
            sections = {
                title: body.strip() for title, body in zip(parts[1::2], parts[2::2], strict=True)
            }
            explanation = sections.get("What it means")
            mitigation = sections.get("How to fix the file")
            return (explanation, mitigation) if explanation and mitigation else None
    return None
