"""
File: backend/ingestion/event_schema.py

Purpose:
Defines the canonical Pydantic `Event` schema shared by all ThreatGuard event sources.

Why this file is used:
Events arrive in different formats from the Moto simulator, Live AWS, and historical
CloudTrail replay files. Validating every record into one strict `Event` model guarantees
downstream window aggregation and ML scoring receive clean, UTC-normalized fields.

Project module:
Backend Event Ingestion Layer (`backend.ingestion`)

Interactions with other modules:
- `backend/ingestion/validator.py`: Instantiates `Event(**raw)` to validate and deduplicate records.
- `backend/ingestion/stream.py`: Receives validated `Event` objects from `validate(...)`.
"""

# Standard library imports for UTC timestamp normalization and optional fields.
from datetime import datetime, timezone
from typing import Optional

# Third-party Pydantic import for strict runtime schema validation and field validators.
from pydantic import BaseModel, Field, field_validator


class Event(BaseModel):
    """
    Canonical internal CloudTrail-style event model for ThreatGuard.

    Every event source (`simulator`, `replay`, `live`) must conform to this schema
    before entering the 5-minute rolling window aggregator or ML detector.
    """

    event_id: str = Field(min_length=1)
    event_time: datetime
    event_source: str = Field(min_length=1)
    event_name: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    source_ip: Optional[str] = None
    aws_region: str = "us-east-1"
    error_code: Optional[str] = None
    source: str

    @field_validator("event_time")
    @classmethod
    def to_utc(cls, v: datetime) -> datetime:
        """Normalize naive or offset datetimes into UTC so 5-minute window boundaries align."""
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)

    @field_validator("source")
    @classmethod
    def known_source(cls, v: str) -> str:
        """Ensure event provenance is one of simulator, replay, or live."""
        if v not in {"simulator", "replay", "live"}:
            raise ValueError("unknown source")
        return v
