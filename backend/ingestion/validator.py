"""
File: backend/ingestion/validator.py

Purpose:
Validates incoming raw event dictionaries against `Event` and deduplicates by `event_id`.

Why this file is used:
Replaying log chunks or polling CloudTrail can deliver duplicate or malformed records.
This module drops invalid or repeated `event_id` entries safely without crashing the server.

Project module:
Backend Event Ingestion Layer (`backend.ingestion`)

Interactions with other modules:
- `backend/ingestion/event_schema.py`: Imports the Pydantic `Event` model.
- `backend/ingestion/stream.py`: Calls `validate(raw)` for every ingested event.
"""

# Standard library logging for recording rejected or duplicate events.
import logging
from typing import Any, Dict, Optional, Set

# Third-party Pydantic ValidationError caught when incoming payloads fail schema checks.
from pydantic import ValidationError

from .event_schema import Event

log = logging.getLogger("threatguard.ingest")

# In-memory set of already processed event_ids for idempotent deduplication.
_seen: Set[str] = set()


def reset() -> None:
    """Clear the seen `event_id` deduplication cache (used in test harnesses)."""
    _seen.clear()


def validate(raw: Dict[str, Any]) -> Optional[Event]:
    """
    Validate a raw event dictionary and reject duplicates without raising exceptions.

    Args:
        raw: Dictionary containing event fields matching `Event`.

    Returns:
        Validated `Event` object, or None if schema validation fails or `event_id` was seen.
    """
    try:
        ev = Event(**raw)
    except (ValidationError, TypeError) as e:
        log.warning("rejected event: %s", str(e)[:200])
        return None
    if ev.event_id in _seen:
        log.info("duplicate event %s skipped", ev.event_id)
        return None
    _seen.add(ev.event_id)
    return ev
