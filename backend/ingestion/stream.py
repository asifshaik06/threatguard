"""
File: backend/ingestion/stream.py

Purpose:
Implements `EventStreamPipeline`, connecting schema validation, 5-minute behavioral
window aggregation, ML anomaly scoring, and StateStore telemetry recording.

Why this file is used:
Every cloud API call (from simulator attacks, live AWS, or dataset replay) flows through
this single pipeline so validation, feature engineering, and scoring behave identically
everywhere in ThreatGuard.

Project module:
Backend Event Ingestion Layer (`backend.ingestion`)

Interactions with other modules:
- `app.py`: Instantiates `EventStreamPipeline(store, aggregator, detector)`.
- `backend/replay.py`: Calls `pipeline.ingest(...)` for each replayed CloudTrail record.
- `backend/ingestion/validator.py`: Validates and deduplicates incoming event dictionaries.
- `backend/ml_engine/window_aggregator.py`: Updates the principal's 5-minute window and computes 12 features.
- `backend/ml_engine/detector.py`: Scores the 12-feature vector with `models/baseline_v1.joblib` + XAI.
- `backend/state.py`: Persists recent events, telemetry logs, anomaly scores, and active flags.
"""

# Standard library imports for UTC timestamps, logging, typing, and fallback event IDs.
from datetime import datetime, timezone
import logging
from typing import Any, Callable, Dict, Optional, Tuple
import uuid

# Internal ThreatGuard modules for schema validation, ML aggregation/scoring, and state storage.
from backend.ingestion.event_schema import Event
from backend.ingestion.validator import validate
from backend.ml_engine.detector import RuntimeDetector
from backend.ml_engine.window_aggregator import StreamingWindowAggregator
from backend.state import StateStore

logger = logging.getLogger("threatguard.stream")


class EventStreamPipeline:
    """End-to-end event ingestion, feature extraction, and ML anomaly scoring pipeline."""

    def __init__(
        self,
        store: StateStore,
        aggregator: Optional[StreamingWindowAggregator] = None,
        detector: Optional[RuntimeDetector] = None,
        on_anomaly: Optional[Callable[[str, list], None]] = None,
    ) -> None:
        """
        Wire together StateStore, StreamingWindowAggregator, and RuntimeDetector.

        Args:
            store: Thread-safe `StateStore` for events and anomaly telemetry.
            aggregator: Optional `StreamingWindowAggregator` (creates 5-min default if omitted).
            detector: Optional `RuntimeDetector` (loads `models/baseline_v1.joblib` if omitted).
            on_anomaly: Optional callback invoked when `score_window` flags an anomaly.
        """
        self.store = store
        self.aggregator = aggregator or StreamingWindowAggregator()
        self.detector = detector or RuntimeDetector()
        self.on_anomaly = on_anomaly

    def ingest(
        self,
        event_name: str,
        service: str,
        principal_id: str,
        country: str = "IN",
        source: str = "simulator",
        source_ip: Optional[str] = None,
        error_code: Optional[str] = None,
        event_time: Optional[datetime] = None,
        aws_region: str = "us-east-1",
        event_id: Optional[str] = None,
    ) -> Tuple[Optional[Event], Optional[Dict[str, Any]]]:
        """
        Validate, store, aggregate, and score a single cloud API event.

        How the 5-step pipeline executes:
        1. Normalize fields and validate/deduplicate via `validate(raw)`.
        2. Push a summary record into `StateStore` for the Overview recent-events feed.
        3. Add the event to `StreamingWindowAggregator` to update the principal's 12 features.
        4. Score the 12-feature vector with `RuntimeDetector` and log score/classification.
        5. If `is_anomaly` is True, activate the anomaly flag and notify `on_anomaly`.

        Args:
            event_name: AWS API operation name (e.g., "ListBuckets").
            service: AWS service name or domain (e.g., "s3" or "s3.amazonaws.com").
            principal_id: IAM username, role, or ARN executing the call.
            country: Country tag for telemetry display.
            source: Provenance label ("simulator", "replay", or "live").
            source_ip: Caller IPv4/IPv6 string (defaults to "10.0.0.1").
            error_code: Optional AWS error code if the call failed (increases `error_ratio`).
            event_time: Event timestamp (defaults to current UTC time).
            aws_region: AWS region name (default: "us-east-1").
            event_id: Optional deterministic ID for deduplication.

        Returns:
            Tuple `(validated_event, detection_result)`, or `(None, None)` if invalid/duplicate.
        """
        now_dt = event_time or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)

        raw = {
            "event_id": event_id or f"ev-{uuid.uuid4().hex[:12]}",
            "event_time": now_dt,
            "event_source": (
                f"{service}.amazonaws.com"
                if not service.endswith(".com")
                else service
            ),
            "event_name": event_name,
            "principal_id": principal_id,
            "source_ip": source_ip or "10.0.0.1",
            "aws_region": aws_region,
            "error_code": error_code,
            "source": source,
        }

        # 1. Pydantic schema validation & deduplication.
        ev = validate(raw)
        if ev is None:
            logger.debug("Rejected or duplicate event: %s", raw["event_id"])
            return None, None

        # 2. Append summary event to dashboard ring buffer.
        time_str = ev.event_time.strftime("%H:%M:%S")
        self.store.append_event(
            {
                "t": time_str,
                "name": ev.event_name,
                "src": ev.event_source.split(".")[0],
                "user": ev.principal_id,
                "country": country,
                "mode": "Live AWS" if source == "live" else "Simulator",
            }
        )

        # 3. Update rolling 5-minute window and compute 12 behavioral features.
        features, _ = self.aggregator.add_event(
            principal=ev.principal_id,
            event_name=ev.event_name,
            service=ev.event_source.split(".")[0],
            event_time=ev.event_time,
            source_ip=ev.source_ip,
            error=bool(ev.error_code),
        )

        # 4. Multi-detector ML scoring with Tree-Path XAI feature attribution.
        det_result = self.detector.score_window(features)
        kind = "attack" if det_result["is_anomaly"] else "baseline"

        self.store.log_telemetry_event(
            name=ev.event_name,
            src=ev.event_source.split(".")[0],
            user=ev.principal_id,
            country=country,
            kind=kind,
            mode="Live AWS" if source == "live" else "Simulator",
        )
        self.store.add_anomaly_score(det_result["score"], kind)

        # 5. Flag anomaly state and trigger optional callback when threshold is exceeded.
        if det_result["is_anomaly"]:
            self.store.set_anomaly_active(True)
            if self.on_anomaly:
                self.on_anomaly("key", det_result["explanations"])

        return ev, det_result
