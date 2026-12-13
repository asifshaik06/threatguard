"""
File: backend/state.py

Purpose:
Thread-safe central state store and tamper-evident SHA-256 hash-chained SQLite ledger.

Why this file is used:
ThreatGuard runs multiple concurrent threads (Flask HTTP requests, the 2-second CIS
drift scanner, and the telemetry/posture background loops). Sharing plain Python
dictionaries across threads would cause race conditions, and plain log files could
be edited silently. This module solves both problems with `RLock` synchronization
and cryptographic SHA-256 hash chaining in SQLite WAL mode.

Project module:
Backend State & Cryptographic Audit Persistence Layer (`backend`)

Interactions with other modules:
- `app.py`: Instantiates `store = StateStore()` and shares it across all subsystems.
- `backend/dashboard_api.py`: Queries hash-chained audit rows via `query_audit_trail`.
- `backend/telemetry.py`: Records posture samples, anomaly scores, and event logs.
- `backend/ingestion/stream.py`: Appends validated CloudTrail events and ML scores.
- `backend/soc/store.py`: Records SOC alerts, incidents, and remediation audit entries.
- `backend/cost/reports.py`: Persists immutable FinOps Cost Optimization Reports.
"""

# Standard library imports: deque provides fixed-capacity ring buffers; hashlib computes SHA-256;
# sqlite3 persists audit chains and cost reports; threading protects concurrent access.
from collections import deque
import copy
import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple


class StateStore:
    """
    Thread-safe central state container and SQLite audit ledger for ThreatGuard.

    Why two locks (`_lock` and `_db_lock`) are used:
    `_lock` (a reentrant `RLock`) protects fast in-memory structures (findings,
    ring buffers, metrics), while `_db_lock` serializes SQLite disk writes so
    audit hash chaining (`prev_hash -> entry_hash`) stays strictly sequential.
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        check_same_thread: bool = False,
    ) -> None:
        """
        Initialize in-memory telemetry buffers and SQLite audit/report tables.

        Args:
            db_path: Path to the SQLite database file (default: CG_AUDIT_DB_PATH or "cg_audit.db").
            check_same_thread: SQLite thread-affinity flag (False allows safe use with `_db_lock`).
        """
        self._lock = threading.RLock()
        self._db_lock = threading.Lock()
        self._db_path = db_path or os.getenv("CG_AUDIT_DB_PATH", "cg_audit.db")

        # Bounded in-memory telemetry buffers (deques automatically drop oldest items).
        self._findings: Dict[str, Dict[str, Any]] = {}
        self._events: deque = deque(maxlen=30)
        self._evlog: deque = deque(maxlen=3000)
        self._audit_mem: deque = deque(maxlen=100)
        self._posture: deque = deque(maxlen=720)
        self._anomaly_scores: deque = deque(maxlen=600)
        self._polls: Dict[str, int] = {"n": 0, "ms": 0}
        self._t0: Dict[str, float] = {}
        self._anom: Dict[str, bool] = {"on": False}
        self._resource_ids: Dict[str, str] = {}
        self._ev_seq: int = 0
        self._demo_last_activity_ts: float = time.time()
        self._demo_reset_banner_until: float = 0.0
        self._demo_auto_reset_count: int = 0
        self._demo_dirty: bool = False

        # Initialize SQLite database in Write-Ahead Logging (WAL) mode for concurrent reads.
        self._db = sqlite3.connect(self._db_path, check_same_thread=check_same_thread)
        with self._db_lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS audit ("
                "i INTEGER PRIMARY KEY, "
                "text TEXT, "
                "prev TEXT, "
                "hash TEXT)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS cost_reports ("
                "report_id TEXT PRIMARY KEY, "
                "title TEXT NOT NULL, "
                "generated_at TEXT NOT NULL, "
                "reporting_period TEXT NOT NULL, "
                "service_filter TEXT, "
                "environment TEXT NOT NULL, "
                "currency TEXT NOT NULL, "
                "pricing_version TEXT NOT NULL, "
                "total_monthly_cost REAL NOT NULL, "
                "potential_monthly_savings REAL NOT NULL, "
                "optimized_monthly_cost REAL NOT NULL, "
                "resource_count INTEGER NOT NULL, "
                "findings_count INTEGER NOT NULL, "
                "snapshot_json TEXT NOT NULL)"
            )
            self._db.commit()

    # ---- Findings Thread-Safe Methods ----

    def get_finding(self, key: str) -> Optional[Dict[str, Any]]:
        """Return a shallow copy of a finding by rule key, or None if not present."""
        with self._lock:
            f = self._findings.get(key)
            return dict(f) if f else None

    def get_all_findings(self) -> List[Dict[str, Any]]:
        """Return a thread-safe snapshot list of copies of all active findings."""
        with self._lock:
            return [dict(f) for f in self._findings.values()]

    def get_findings_map(self) -> Dict[str, Dict[str, Any]]:
        """Return a thread-safe copy of the `{rule_key: finding_dict}` mapping."""
        with self._lock:
            return {k: dict(v) for k, v in self._findings.items()}

    def set_finding(self, key: str, finding_dict: Dict[str, Any]) -> None:
        """Store or replace a finding dictionary under `key`."""
        with self._lock:
            self._findings[key] = dict(finding_dict)

    def update_finding(self, key: str, **kwargs: Any) -> Optional[Dict[str, Any]]:
        """Update fields on an existing finding and return a copy of the updated record."""
        with self._lock:
            if key not in self._findings:
                return None
            self._findings[key].update(kwargs)
            return dict(self._findings[key])

    def pop_finding(self, key: str) -> Optional[Dict[str, Any]]:
        """Remove and return a finding dictionary if present."""
        with self._lock:
            return self._findings.pop(key, None)

    def clear_findings(self) -> None:
        """Clear all stored findings (used by test fixtures)."""
        with self._lock:
            self._findings.clear()

    # ---- Anomaly & Timing State ----

    def is_anomaly_active(self) -> bool:
        """Return True if an ML behavioral anomaly is currently flagged active."""
        with self._lock:
            return bool(self._anom.get("on", False))

    def set_anomaly_active(self, active: bool) -> None:
        """Set whether the ML behavioral anomaly state is active."""
        with self._lock:
            self._anom["on"] = bool(active)

    def record_attack_start(
        self,
        key: str,
        timestamp: Optional[float] = None,
    ) -> None:
        """Record the UNIX timestamp when a simulated attack began (for Time-to-Detect)."""
        with self._lock:
            self._t0[key] = timestamp or time.time()

    def get_attack_start(self, key: str) -> Optional[float]:
        """Return the recorded attack start timestamp for rule `key`, or None."""
        with self._lock:
            return self._t0.get(key)

    def set_resource_id(self, key: str, value: str) -> None:
        """Store a cloud/Moto resource identifier (e.g., EC2 security group ID or IAM key ID)."""
        with self._lock:
            self._resource_ids[key] = value

    def get_resource_id(self, key: str, default: str = "") -> str:
        """Retrieve a stored cloud/Moto resource identifier by key."""
        with self._lock:
            return self._resource_ids.get(key, default)

    def get_all_resource_ids(self) -> Dict[str, str]:
        """Return a snapshot copy of all stored resource IDs."""
        with self._lock:
            return dict(self._resource_ids)

    # ---- Event Logging Methods ----

    def append_event(self, event_data: Dict[str, Any]) -> None:
        """Push a recent summary event onto the front of the 30-item UI event ring buffer."""
        with self._lock:
            self._events.appendleft(dict(event_data))

    def get_recent_events(self) -> List[Dict[str, Any]]:
        """Return the latest 30 summary events for dashboard state polling."""
        with self._lock:
            return list(self._events)

    def log_telemetry_event(
        self,
        name: str,
        src: str,
        user: str,
        country: str,
        kind: str,
        mode: str,
    ) -> Dict[str, Any]:
        """
        Append a detailed telemetry event to the 3000-item Event Viewer log.

        Args:
            name: AWS API action name.
            src: AWS service name.
            user: IAM principal name.
            country: Source country tag.
            kind: Event classification ("baseline" or "attack").
            mode: Execution mode label ("Simulator" or "Live AWS").

        Returns:
            Newly created event dictionary with monotonically increasing sequence ID.
        """
        with self._lock:
            self._ev_seq += 1
            entry = dict(
                id=self._ev_seq,
                ts=time.time(),
                t=time.strftime("%H:%M:%S"),
                name=name,
                src=src,
                user=user,
                country=country,
                kind=kind,
                mode=mode,
            )
            self._evlog.appendleft(entry)
            return entry

    def get_telemetry_events(
        self,
        kind: Optional[str] = None,
        query: Optional[str] = None,
        limit: int = 300,
    ) -> List[Dict[str, Any]]:
        """
        Query recent telemetry events filtered by classification kind and search text.

        Args:
            kind: Optional filter ("baseline" or "attack").
            query: Optional case-insensitive substring matched across name, user, src, country.
            limit: Maximum number of matching rows to return.

        Returns:
            List of matching event dictionaries, newest first.
        """
        with self._lock:
            events_copy = list(self._evlog)

        q = (query or "").lower().strip()
        filtered = []
        for e in events_copy:
            if kind and e.get("kind") != kind:
                continue
            if q:
                search_text = (
                    f"{e.get('name', '')}{e.get('user', '')}"
                    f"{e.get('src', '')}{e.get('country', '')}"
                ).lower()
                if q not in search_text:
                    continue
            filtered.append(e)
            if len(filtered) >= limit:
                break
        return filtered

    def get_telemetry_events_count(self) -> int:
        """Return total number of telemetry events currently retained in `_evlog`."""
        with self._lock:
            return len(self._evlog)

    def get_minute_buckets(self, window_minutes: int = 15) -> List[Dict[str, Any]]:
        """
        Aggregate telemetry event counts into continuous 1-minute buckets for charting.

        Why continuous buckets are built:
        Pre-populating every minute in `[now - window_minutes + 1, now]` guarantees
        the Event Activity bar chart has no missing time gaps during quiet periods.

        Args:
            window_minutes: Number of trailing 1-minute intervals to include.

        Returns:
            Chronologically sorted list of `{t, baseline, attack}` dictionaries.
        """
        with self._lock:
            events_copy = list(self._evlog)

        cur_m = int(time.time() // 60)
        start_m = cur_m - window_minutes + 1
        out: Dict[int, Dict[str, int]] = {
            m: {"baseline": 0, "attack": 0} for m in range(start_m, cur_m + 1)
        }
        for e in events_copy:
            m = int(e.get("ts", 0) // 60)
            if m in out:
                k = e.get("kind", "baseline")
                if k in out[m]:
                    out[m][k] += 1
                else:
                    out[m]["baseline"] += 1

        return [dict(t=m * 60, **v) for m, v in sorted(out.items())]

    # ---- Posture & Anomaly Score Telemetry ----

    def add_posture_sample(self, score: int, open_findings: int) -> None:
        """Append a timestamped security posture score sample to the time-series buffer."""
        with self._lock:
            self._posture.append(dict(t=time.time(), score=score, open=open_findings))

    def get_posture_samples(self) -> List[Dict[str, Any]]:
        """Return all retained posture score time-series samples."""
        with self._lock:
            return list(self._posture)

    def add_anomaly_score(self, score: float, kind: str) -> None:
        """Append an ML anomaly score observation (`baseline` or `attack`) for plotting."""
        with self._lock:
            self._anomaly_scores.append(
                dict(t=time.time(), score=round(score, 4), kind=kind)
            )

    def get_anomaly_scores(self, limit: int = 400) -> List[Dict[str, Any]]:
        """Return up to `limit` most recent ML anomaly score observations."""
        with self._lock:
            return list(self._anomaly_scores)[-limit:]

    def update_polls(
        self,
        n_delta: int = 1,
        latency_ms: Optional[int] = None,
    ) -> None:
        """Increment the background CIS scanner poll count and record average check latency."""
        with self._lock:
            self._polls["n"] += n_delta
            if latency_ms is not None:
                self._polls["ms"] = latency_ms

    def get_polls(self) -> Dict[str, int]:
        """Return current scanner poll count and latency in milliseconds."""
        with self._lock:
            return dict(self._polls)

    # ---- Hash-Chained SQLite Audit Trail ----

    def append_audit_entry(
        self,
        raw_text: str,
        redact_fn: Optional[Callable[[str], str]] = None,
    ) -> str:
        """
        Atomically append a tamper-evident SHA-256 hash-chained entry to SQLite.

        How tamper evidence works:
        Each row stores `hash = SHA256(prev_hash || entry_text)` where `prev_hash` is
        the previous row's `hash` (or 64 zeros for row 0). Modifying or deleting any past
        row breaks the cryptographic link for all subsequent rows.

        Args:
            raw_text: Audit message text before timestamping.
            redact_fn: Optional sanitization callback to mask secrets before persistence.

        Returns:
            Timestamped and redacted entry string.
        """
        redacted = redact_fn(raw_text) if redact_fn else raw_text
        timestamp = time.strftime("%H:%M:%S")
        entry_text = f"[{timestamp}] {redacted}"

        with self._db_lock:
            row = self._db.execute(
                "SELECT hash, i FROM audit ORDER BY i DESC LIMIT 1"
            ).fetchone()
            prev_hash, idx = (row[0], row[1] + 1) if row else ("0" * 64, 0)
            entry_hash = hashlib.sha256(
                (prev_hash + entry_text).encode("utf-8")
            ).hexdigest()
            self._db.execute(
                "INSERT INTO audit (i, text, prev, hash) VALUES (?, ?, ?, ?)",
                (idx, entry_text, prev_hash, entry_hash),
            )
            self._db.commit()

        with self._lock:
            self._audit_mem.appendleft(entry_text)

        return entry_text

    def get_recent_memory_audit(self) -> List[str]:
        """Return the latest 100 in-memory audit lines for quick `/api/state` snapshots."""
        with self._lock:
            return list(self._audit_mem)

    def query_audit_trail(
        self,
        query: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        """
        Verify full SHA-256 hash-chain integrity across SQLite rows and return filtered results.

        Args:
            query: Optional case-insensitive text search filter.
            limit: Maximum number of matching rows to return (newest first).

        Returns:
            Dictionary with `chain_ok`, `first_bad`, `count`, `matched`, and `rows`.
        """
        q = (query or "").lower().strip()
        with self._db_lock:
            rows = self._db.execute(
                "SELECT i, text, prev, hash FROM audit ORDER BY i ASC"
            ).fetchall()

        # Recompute every hash sequentially from genesis ("0" * 64) to detect any tampering.
        prev_hash = "0" * 64
        chain_ok = True
        first_bad: Optional[int] = None

        for i, text, p, h in rows:
            expected = hashlib.sha256((p + text).encode("utf-8")).hexdigest()
            if p != prev_hash or h != expected:
                chain_ok = False
                first_bad = i
                break
            prev_hash = h

        # Apply search filter and reverse so newest entries appear at top of UI table.
        matched_rows = [r for r in rows if not q or q in r[1].lower()]
        display_rows = [
            dict(i=r[0], text=r[1], hash=r[3][:12]) for r in matched_rows[-limit:]
        ][::-1]

        return {
            "chain_ok": chain_ok,
            "first_bad": first_bad,
            "count": len(rows),
            "matched": len(matched_rows),
            "rows": display_rows,
        }

    def count_rollback_events(self) -> int:
        """Count total rollback entries recorded in the SQLite audit trail."""
        with self._db_lock:
            row = self._db.execute(
                "SELECT COUNT(*) FROM audit WHERE text LIKE ?",
                ("%ROLLED BACK%",),
            ).fetchone()
            return int(row[0]) if row else 0

    def get_audit_lines(self) -> List[str]:
        """Fetch all raw audit text lines in chronological ascending order."""
        with self._db_lock:
            rows = self._db.execute("SELECT text FROM audit ORDER BY i ASC").fetchall()
            return [r[0] for r in rows]

    # ---- Cost Optimization Report Persistence ----

    def save_cost_report(self, report: Dict[str, Any]) -> None:
        """
        Persist an immutable Cost Optimization Report snapshot in SQLite.

        Args:
            report: Complete 11-section FinOps report dictionary from `backend.cost.reports`.

        Raises:
            ValueError: If `report_information.report_id` is missing.
        """
        info = report.get("report_information") or {}
        overview = report.get("cost_overview") or {}
        comparison = report.get("cost_comparison") or {}
        resources = report.get("resource_level_analysis") or []
        findings = report.get("cost_optimization_findings") or []

        report_id = str(info.get("report_id") or "")
        if not report_id:
            raise ValueError("report_id is required to persist cost report.")

        snapshot_json = json.dumps(report, default=str)
        with self._db_lock:
            self._db.execute(
                "INSERT OR REPLACE INTO cost_reports ("
                "report_id, title, generated_at, reporting_period, service_filter, "
                "environment, currency, pricing_version, total_monthly_cost, "
                "potential_monthly_savings, optimized_monthly_cost, "
                "resource_count, findings_count, snapshot_json"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report_id,
                    str(info.get("report_title") or "ThreatGuard Cost Optimization Report"),
                    str(info.get("generated_at") or ""),
                    str(info.get("reporting_period") or "monthly"),
                    str(info.get("service_filter") or "all"),
                    str(info.get("environment") or "Moto Simulated Cloud"),
                    str(info.get("currency") or "USD"),
                    str(info.get("pricing_dataset_version") or "unknown"),
                    float(overview.get("estimated_monthly_cost") or 0.0),
                    float(comparison.get("potential_monthly_savings") or 0.0),
                    float(comparison.get("optimized_estimated_monthly_cost") or 0.0),
                    len(resources),
                    len(findings),
                    snapshot_json,
                ),
            )
            self._db.commit()

    def list_cost_reports(
        self,
        service_filter: Optional[str] = None,
        reporting_period: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        List stored Cost Optimization Report metadata ordered newest first.

        Args:
            service_filter: Optional service filter ("ec2", "ebs", "s3", etc.).
            reporting_period: Optional period filter ("monthly", "quarterly", "annual").
            limit: Maximum number of report metadata rows (clamped 1..200).

        Returns:
            List of report summary metadata dictionaries.
        """
        clauses: List[str] = []
        params: List[Any] = []
        if service_filter:
            clauses.append("LOWER(service_filter) = ?")
            params.append(service_filter.strip().lower())
        if reporting_period:
            clauses.append("LOWER(reporting_period) = ?")
            params.append(reporting_period.strip().lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT report_id, title, generated_at, reporting_period, service_filter, "
            "environment, currency, pricing_version, total_monthly_cost, "
            "potential_monthly_savings, optimized_monthly_cost, resource_count, findings_count "
            f"FROM cost_reports {where_sql} ORDER BY generated_at DESC, rowid DESC LIMIT ?"
        )
        params.append(max(1, min(200, int(limit))))

        with self._db_lock:
            rows = self._db.execute(sql, tuple(params)).fetchall()

        return [
            {
                "report_id": r[0],
                "title": r[1],
                "generated_at": r[2],
                "reporting_period": r[3],
                "service_filter": r[4],
                "environment": r[5],
                "currency": r[6],
                "pricing_version": r[7],
                "total_monthly_cost": r[8],
                "potential_monthly_savings": r[9],
                "optimized_monthly_cost": r[10],
                "resource_count": r[11],
                "findings_count": r[12],
            }
            for r in rows
        ]

    def get_cost_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve the full immutable JSON snapshot for a stored Cost Optimization Report."""
        with self._db_lock:
            row = self._db.execute(
                "SELECT snapshot_json FROM cost_reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def record_demo_activity(self, is_mutation: bool = False) -> None:
        """Update last demo activity timestamp and dirty flag."""
        with self._lock:
            self._demo_last_activity_ts = time.time()
            if is_mutation:
                self._demo_dirty = True

    def should_auto_reset_demo(self, idle_seconds: float) -> bool:
        """Return True if hosted demo sandbox has dirty state older than idle_seconds."""
        with self._lock:
            if not self._demo_dirty:
                return False
            return (time.time() - self._demo_last_activity_ts) > idle_seconds

    def reset_volatile_demo_state(self, banner_ttl: float = 120.0) -> int:
        """Clear volatile in-memory findings/events/anomalies and activate reset banner."""
        now = time.time()
        with self._lock:
            self._findings.clear()
            self._events.clear()
            self._evlog.clear()
            self._anom["on"] = False
            self._ev_seq = 0
            self._demo_dirty = False
            self._demo_last_activity_ts = now
            self._demo_reset_banner_until = now + banner_ttl
            self._demo_auto_reset_count += 1
            return self._demo_auto_reset_count

    def get_demo_reset_status(self) -> Dict[str, Any]:
        """Return auto-reset banner active flag and total count for UI banner."""
        with self._lock:
            return {
                "demo_reset_banner": time.time() < self._demo_reset_banner_until,
                "demo_auto_reset_count": self._demo_auto_reset_count,
            }

    def close(self) -> None:
        """Safely close the underlying SQLite database connection."""
        with self._db_lock:
            try:
                self._db.close()
            except Exception:
                pass
