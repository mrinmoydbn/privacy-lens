"""Validated data exchanged by the firewall, vault, and retrieval service."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


Identifier = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
]
Text = Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
Count = Annotated[int, Field(ge=0)]


class Entity(StrEnum):
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    IFSC = "IFSC"
    UPI_ID = "UPI_ID"
    IN_PHONE = "IN_PHONE"
    EMAIL = "EMAIL"
    PERSON_NAME = "PERSON_NAME"


class RedactionMode(StrEnum):
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"


class PIISpan(Model):
    entity: Entity
    start: Count
    end: Count
    confidence: float = Field(ge=0, le=1)

    @model_validator(mode="after")
    def ordered_offsets(self) -> "PIISpan":
        if self.end <= self.start:
            raise ValueError("end must be greater than start")
        return self


class RedactionRequest(Model):
    principal_id: Identifier
    text: Text
    mode: RedactionMode = RedactionMode.REVERSIBLE


class RedactionResponse(Model):
    redacted_text: str
    spans: tuple[PIISpan, ...]


class RehydrationRequest(Model):
    principal_id: Identifier
    text: Annotated[str, StringConstraints(min_length=1, max_length=1_200_000)]


class RehydrationResponse(Model):
    text: str


class Consent(Model):
    purpose: Identifier
    consent_granted_at: AwareDatetime
    expires_at: AwareDatetime

    @model_validator(mode="after")
    def ordered_dates(self) -> "Consent":
        if self.expires_at <= self.consent_granted_at:
            raise ValueError("consent must expire after it was granted")
        return self

    def active_at(self, timestamp: datetime) -> bool:
        return self.consent_granted_at <= timestamp < self.expires_at


class RAGDocument(Model):
    document_id: Identifier
    principal_id: Identifier
    consent: Consent
    text: Text


class SearchRequest(Model):
    query: Text
    purpose: Identifier
    limit: int = Field(default=5, ge=1, le=100)


class SearchResult(Model):
    chunk_id: int
    document_id: Identifier
    principal_id: Identifier
    redacted_text: str
    score: float
    vector_rank: int | None
    lexical_rank: int | None


class DeletionCertificate(Model):
    principal_id: Identifier
    chunks_removed: Count
    vault_entries_removed: Count
    post_erasure_hits: Count
    timestamp_utc: AwareDatetime
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")


class AuditVerification(Model):
    valid: bool
    checked_rows: Count
    corrupted_row_id: int | None = None


def utc_now() -> datetime:
    return datetime.now(UTC)
