"""
File: backend/replay.py

Purpose:
Replays recorded AWS CloudTrail datasets (Splunk attack logs and flaws.cloud chunks)
through ThreatGuard's live event ingestion and ML anomaly detection pipeline.

Why this file is used:
Demonstrating ML threat detection against real-world CloudTrail JSON/GZIP logs requires
a repeatable way to stream historical events into the same `EventStreamPipeline` used
in live/simulator mode without modifying the underlying dataset files.

Project module:
Backend Log Replay & Evaluation Bridge (`backend`)

Interactions with other modules:
- `app.py`: Registers `/api/replay/datasets` and `/api/replay/<dataset_id>` via `register_replay_api(app, pipeline)`.
- `backend/ml_engine/pipeline.py`: Uses `read_records` to parse `.json` and `.json.gz` CloudTrail files.
- `backend/ingestion/stream.py`: Streams parsed events into `pipeline.ingest(...)` for validation,
  5-minute window aggregation, and Isolation Forest scoring.
- `backend/security.py`: Protects `POST /api/replay/<dataset_id>` with `@require_auth`.
"""

# Standard library imports for UTC timestamp parsing, file lookup, logging, OS checks, and typing.
from datetime import datetime, timezone
import glob
import logging
import os
from typing import Any, Dict, List, Optional
import uuid

# Third-party Flask import for HTTP endpoint registration and JSON serialization.
from flask import Flask, jsonify, request

# Internal ThreatGuard modules: ingestion pipeline, CloudTrail file parser, auth guard, and StateStore.
from backend.ingestion.stream import EventStreamPipeline
from backend.ml_engine.pipeline import read_records
from backend.security import (
    is_admin_authenticated,
    is_demo_mode,
    require_auth,
    run_with_heavy_op_limit,
)
from backend.state import StateStore

logger = logging.getLogger("threatguard.replay")

# Registry of curated local CloudTrail datasets available for on-demand replay.
# Shipped Apache-2.0 redacted fixtures under `data/fixtures/splunk/` are preferred,
# falling back to local gitignored copies under `datasets/raw/` when present.
AVAILABLE_DATASETS: Dict[str, Dict[str, Any]] = {
    "splunk_s3_public_bucket": {
        "path": "data/fixtures/splunk/splunk_s3_public_bucket.json",
        "fallback_paths": ["datasets/raw/new/splunk_s3_public_bucket.json"],
        "title": "Splunk S3 Public Bucket Attack",
        "description": "T1530 S3 public policy tampering & enumeration",
    },
    "splunk_bedrock": {
        "path": "data/fixtures/splunk/splunk_bedrock.json",
        "fallback_paths": ["datasets/raw/new/splunk_bedrock.json"],
        "title": "Splunk Bedrock Attack Simulation",
        "description": "Unauthorized LLM foundation model access",
    },
    "splunk_security_scanner": {
        "path": "datasets/raw/new/splunk_security_scanner.json",
        "fallback_paths": [],
        "title": "Splunk High-Velocity Scanner",
        "description": "Rapid automated reconnaissance bursts",
    },
    "flaws_chunk00": {
        "path": "datasets/raw/flaws/flaws_cloudtrail_logs/flaws_cloudtrail00.json.gz",
        "fallback_paths": [],
        "title": "flaws.cloud Chunk 00",
        "description": "Real unlabelled production CloudTrail chunk",
    },
}


def resolve_dataset_path(info: Dict[str, Any]) -> str:
    """Return the first existing dataset path (fixture first, then raw fallback)."""
    candidates = [info["path"], *info.get("fallback_paths", [])]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return info["path"]


def _extract_principal(r: Dict[str, Any]) -> str:
    """
    Extract a normalized IAM principal name from a raw CloudTrail `userIdentity` block.

    Args:
        r: Single CloudTrail record dictionary.

    Returns:
        Username, ARN suffix, principalId, accessKeyId, or "replay-user" fallback.
    """
    u = r.get("userIdentity") or {}
    return (
        u.get("userName")
        or u.get("arn", "").split("/")[-1]
        or u.get("principalId")
        or u.get("accessKeyId")
        or "replay-user"
    )


def replay_file(
    file_path: str,
    pipeline: EventStreamPipeline,
    limit: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Parse CloudTrail records from disk and stream them through `EventStreamPipeline`.

    Args:
        file_path: Path to a `.json` or `.json.gz` CloudTrail log file.
        pipeline: Active `EventStreamPipeline` instance connected to StateStore and RuntimeDetector.
        limit: Optional maximum number of records to replay (prevents long blocking HTTP calls).

    Returns:
        Summary dictionary with `ok`, `dataset`, `events_replayed`, and `anomalies_detected`.
    """
    if not os.path.exists(file_path):
        return {"ok": False, "error": f"File not found: {file_path}"}

    records = read_records(file_path)
    if not records:
        return {"ok": False, "error": f"No records could be parsed from {file_path}"}

    if limit:
        records = records[:limit]

    replayed = 0
    anomalies = 0
    batch_id = uuid.uuid4().hex[:8]

    for idx, r in enumerate(records):
        if not isinstance(r, dict):
            continue
        # Some Splunk datasets wrap the CloudTrail payload inside an outer {"event": {...}} key.
        if "eventName" not in r and isinstance(r.get("event"), dict):
            r = r["event"]

        ev_name = r.get("eventName")
        if not ev_name:
            continue

        service = (r.get("eventSource") or "unknown.amazonaws.com").split(".")[0]
        principal = _extract_principal(r)
        ip = r.get("sourceIPAddress") or "203.0.113.1"
        err = r.get("errorCode")

        t_raw = r.get("eventTime")
        try:
            ev_time = (
                datetime.fromisoformat(t_raw.replace("Z", "+00:00"))
                if t_raw
                else datetime.now(timezone.utc)
            )
        except Exception:
            ev_time = datetime.now(timezone.utc)

        ev, det = pipeline.ingest(
            event_name=ev_name,
            service=service,
            principal_id=principal,
            country="US" if ip.startswith("203.") else "IN",
            source="replay",
            source_ip=ip,
            error_code=err,
            event_time=ev_time,
            event_id=f"replay-{batch_id}-{idx}-{ev_name}",
        )

        if ev is not None:
            replayed += 1
            if det and det.get("is_anomaly"):
                anomalies += 1

    pipeline.store.append_audit_entry(
        f"REPLAY completed for {os.path.basename(file_path)}: "
        f"{replayed} events replayed, {anomalies} anomalies flagged."
    )

    return {
        "ok": True,
        "dataset": os.path.basename(file_path),
        "events_replayed": replayed,
        "anomalies_detected": anomalies,
    }


def register_replay_api(app: Flask, pipeline: EventStreamPipeline) -> None:
    """
    Register CloudTrail replay discovery and execution endpoints on the Flask app.

    Args:
        app: Active Flask application instance.
        pipeline: Shared `EventStreamPipeline` instance.
    """

    @app.get("/api/replay/datasets")
    def list_datasets() -> Any:
        """List curated CloudTrail replay datasets that exist on disk."""
        out = []
        for d_id, info in AVAILABLE_DATASETS.items():
            p = resolve_dataset_path(info)
            if not os.path.exists(p):
                continue
            size = os.path.getsize(p)
            out.append(
                dict(
                    id=d_id,
                    title=info["title"],
                    description=info["description"],
                    path=p,
                    exists=True,
                    size_kb=round(size / 1024, 1),
                )
            )
        return jsonify(out)

    @app.post("/api/replay/<dataset_id>")
    @require_auth(allow_demo=True)
    def run_replay(dataset_id: str) -> Any:
        """Replay up to 200 records from the selected dataset into the live ML detection pipeline."""
        if dataset_id not in AVAILABLE_DATASETS:
            return (
                jsonify(
                    ok=False,
                    error=(
                        f"Unknown dataset '{dataset_id}'. "
                        f"Available: {list(AVAILABLE_DATASETS.keys())}"
                    ),
                ),
                404,
            )

        info = AVAILABLE_DATASETS[dataset_id]
        resolved_path = resolve_dataset_path(info).replace("\\", "/")
        if is_demo_mode() and not is_admin_authenticated(request):
            if not resolved_path.startswith("data/fixtures/"):
                return (
                    jsonify(
                        ok=False,
                        error="Forbidden: Demo visitors may only replay shipped fixtures.",
                    ),
                    403,
                )

        return run_with_heavy_op_limit(
            lambda: jsonify(replay_file(resolved_path, pipeline, limit=200))
        )
