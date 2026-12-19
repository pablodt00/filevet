from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_EVIDENCE = 256


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    page: int | None = None
    sheet: str | None = None
    cell: str | None = None
    xpath: str | None = None
    offset: int | None = None
    archive_path: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(pattern=r"^[a-z]+\.[a-z0-9_]+$")
    title: str
    description: str = ""
    severity: Severity
    confidence: float = Field(default=1.0, ge=0, le=1)
    artifact_id: UUID | None = None
    location: Location | None = None
    evidence: str = ""
    references: list[str] = []
    analyzer: str = ""
    explanation: str | None = None
    mitigation: str | None = None

    @field_validator("evidence", mode="before")
    @classmethod
    def _escape(cls, value: object) -> object:
        if isinstance(value, bytes):
            return "".join(
                chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}" for b in value
            )[:MAX_EVIDENCE]
        if isinstance(value, str):
            # Escape only control characters. Keeping printable Unicode and
            # backslashes intact makes validation idempotent: a finding
            # serialized in the sandbox and re-validated in the parent does
            # not get escaped a second time.
            return "".join(
                ch if ch == " " or ch.isprintable() else f"\\x{ord(ch):02x}" if ord(ch) <= 0xFF else f"\\u{ord(ch):04x}"
                for ch in value
            )[:MAX_EVIDENCE]
        return value
