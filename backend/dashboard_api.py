"""
File: backend/dashboard_api.py

Purpose:
Registers dashboard API endpoints and wraps finding/remediation callbacks with
cryptographic state-version fingerprinting, stale-approval rejection, and rollback.

Why this file is used:
If a resource's configuration changes between the time an alert was detected and the
moment an operator clicks "Approve", blindly applying the old fix could overwrite newer
changes. This module computes a 12-character SHA-256 fingerprint (`ver(k)`) of the
cloud state and rejects stale approvals or unsafe rollbacks. It also serves `/api/audit`,
`/api/rules`, `/api/ml`, and `/api/datasets`.

Project module:
Backend Dashboard & Audit API Layer (`backend`)

Interactions with other modules:
- `app.py`: Calls `register(app, context)` to mount routes and wrap `R[k]["fix"]`,
  `raise_finding`, and `decide`.
- `backend/state.py`: Reads/writes findings and queries hash-chained audit logs.
- `backend/security.py`: Uses `require_auth` and `redact_sensitive_data`.
- `models/baseline_v1.joblib`: Loaded read-only in `/api/ml` to expose the Model Card
  (features, window size, threshold rule, and calibrated thresholds).
"""

# Standard library imports for CSV reading, globbing metadata files, SHA-256 hashing, JSON, logging, OS, and timing.
import csv
import glob
import hashlib
import io
import json
import logging
import os
import time
from typing import Any, Callable, Dict, Optional

# Third-party imports: Flask for route registration and JSON responses; joblib to read the trusted Model Card.
from flask import Flask, jsonify, make_response, request
import joblib

# Internal ThreatGuard modules for safe execution, authentication/redaction, and central state storage.
from backend.aws_guard import safe_execute_remediation
from backend.security import redact_sensitive_data, require_auth
from backend.state import StateStore

logger = logging.getLogger("threatguard.dashboard_api")


def register(app: Flask, g: Dict[str, Any]) -> None:
    """
    Mount dashboard, audit, rule, ML benchmark, and dataset routes on the Flask app.

    How it wraps core callbacks:
    - Wraps each `R[k]["fix"]` with before/after cloud-state capture (`before`, `after`, `after_ver`).
    - Wraps `g["raise_finding"]` to record the initial detection state fingerprint (`ver`).
    - Wraps `g["decide"]` to reject approvals if the resource changed since detection.

    Args:
        app: Active Flask application instance.
        g: Shared application context dictionary created in `app.py`.
    """
    # Retrieve shared dependencies from the application context dictionary.
    store: StateStore = g.get("state_store") or StateStore()
    g["state_store"] = store

    R = g["R"]
    s3, ct, ec2, iam = g["s3"], g["ct"], g["ec2"], g["iam"]
    BUCKET, TRAIL, USER, PERM = g["BUCKET"], g["TRAIL"], g["USER"], g["PERM"]

    def audit(text: Any) -> str:
        """Append a redacted audit entry to the hash-chained SQLite ledger."""
        return store.append_audit_entry(
            str(text),
            lambda t: redact_sensitive_data(t, g.get("MASK", True)),
        )

    g["audit"] = audit

    # ---- Live Resource State Extractors ----
    # Used both for state fingerprinting (ver) and for showing before/after diffs in the UI.

    def pab() -> Optional[Dict[str, Any]]:
        """Fetch current S3 Public Access Block configuration for BUCKET."""
        try:
            return s3.get_public_access_block(Bucket=BUCKET)[
                "PublicAccessBlockConfiguration"
            ]
        except Exception:
            return None

    def cidrs() -> list:
        """Fetch sorted list of ingress CIDR blocks on the monitored EC2 security group."""
        try:
            sg_id = store.get_resource_id("sg")
            gp = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
            return sorted(
                r["CidrIp"] for p in gp["IpPermissions"] for r in p["IpRanges"]
            )
        except Exception:
            return []

    def key_status() -> list:
        """Return `[iam_key_status, anomaly_active_flag]` for the monitored IAM user."""
        try:
            meta = iam.list_access_keys(UserName=USER)["AccessKeyMetadata"]
            st = meta[0]["Status"] if meta else "Inactive"
        except Exception:
            st = "Inactive"
        return [st, store.is_anomaly_active()]

    STATE: Dict[str, Callable[[], Any]] = {
        "s3": pab,
        "ct": lambda: (
            ct.get_trail_status(Name=TRAIL).get("IsLogging", False)
            if TRAIL
            else False
        ),
        "sg": cidrs,
        "key": key_status,
    }
    g["state_fn"] = lambda k: STATE[k]() if k in STATE else None

    def ver(k: str) -> str:
        """
        Compute a 12-character SHA-256 fingerprint of a resource's current configuration.

        Args:
            k: Rule key ("s3", "ct", "sg", or "key").

        Returns:
            12-hex-character hash representing the exact current resource state.
        """
        try:
            state_val = STATE[k]() if k in STATE else None
            return hashlib.sha256(
                json.dumps(state_val, sort_keys=True).encode("utf-8")
            ).hexdigest()[:12]
        except Exception as exc:
            logger.warning("Error computing version fingerprint for %s: %s", k, exc)
            return "000000000000"

    g["ver_fn"] = ver

    # ---- Rollback (Undo) Actions ----

    def u_key() -> None:
        """Restore IAM access key to Active and re-flag anomaly on rollback."""
        key_id = store.get_resource_id("key")
        if key_id:
            iam.update_access_key(UserName=USER, AccessKeyId=key_id, Status="Active")
        store.set_anomaly_active(True)

    def u_sg() -> None:
        """Restore the 0.0.0.0/0 SSH ingress rule on security group rollback."""
        sg_id = store.get_resource_id("sg")
        if sg_id:
            ec2.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=PERM("0.0.0.0/0"),
            )

    UNDO: Dict[str, Callable[[], None]] = {
        "s3": lambda: s3.delete_public_access_block(Bucket=BUCKET),
        "ct": lambda: ct.stop_logging(Name=TRAIL),
        "sg": u_sg,
        "key": u_key,
    }

    # Wrap each rule's remediation function with pre/post state snapshot capture.
    def wrap_fix(k: str, fix_fn: Callable[[], Any]) -> Callable[[], Any]:
        """Decorator recording `before`, `after`, `after_ver`, and `t_fix` around `fix_fn`."""

        def wrapped() -> Any:
            before_state = STATE[k]() if k in STATE else None
            store.update_finding(k, before=before_state)
            res = fix_fn()
            after_state = STATE[k]() if k in STATE else None
            after_v = ver(k)
            store.update_finding(
                k,
                after=after_state,
                after_ver=after_v,
                t_fix=time.time(),
            )
            return res

        return wrapped

    for k in R:
        R[k]["fix"] = wrap_fix(k, R[k]["fix"])

    # Wrap raise_finding to capture the initial state version fingerprint at detection time.
    orig_raise = g.get("raise_finding")

    def raise_finding_with_ver(
        k: str,
        explain: Optional[list] = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Invoke `raise_finding` and attach the resource state version fingerprint."""
        if orig_raise:
            orig_raise(k, explain, *args, **kwargs)
        v = ver(k)
        det = STATE[k]() if k in STATE else None
        store.update_finding(k, ver=v, t0=time.time(), detected=det)

    g["raise_finding"] = raise_finding_with_ver

    # Wrap decide to enforce optimistic concurrency control (stale-approval rejection).
    orig_decide = g.get("decide")

    def decide_with_stale_check(k: str, ok: bool, via: str) -> None:
        """Reject approval if the cloud resource state changed after the finding was raised."""
        f = store.get_finding(k)
        if f and f.get("status") == "pending" and ok:
            current_ver = ver(k)
            recorded_ver = f.get("ver")
            if recorded_ver and recorded_ver != current_ver:
                audit(
                    f"STALE approval rejected for {k}: the resource changed after detection "
                    f"(detected {recorded_ver}, now {current_ver}), re-detecting"
                )
                store.pop_finding(k)
                return

        if orig_decide:
            orig_decide(k, ok, via)

    g["decide"] = decide_with_stale_check

    # ---- Flask API Endpoints ----

    @app.post("/api/rollback/<k>")
    @require_auth(allow_demo=True)
    def rollback(k: str) -> Any:
        """Roll back a previously applied remediation if cloud state has not drifted since fix."""
        if k not in R:
            return jsonify(ok=False, error=f"Unknown resource target: '{k}'"), 404

        f = store.get_finding(k)
        if not f or f.get("status") != "fixed":
            return jsonify(ok=False, error="nothing to roll back"), 400

        current_ver = ver(k)
        after_ver = f.get("after_ver")
        if after_ver and current_ver != after_ver:
            audit(f"ROLLBACK refused for {k}: the resource changed after the fix")
            return (
                jsonify(
                    ok=False,
                    error="the resource changed after the fix, so rollback was refused",
                ),
                409,
            )

        if k in UNDO:
            UNDO[k]()

        new_ver = ver(k)
        store.update_finding(k, status="pending", ver=new_ver)
        audit(f"ROLLED BACK {k} to its pre-fix state, awaiting approval again")
        return jsonify(ok=True)

    @app.get("/api/audit")
    def audit_api() -> Any:
        """Query cryptographic hash-chained audit trail with optional `?q=` text filter."""
        q = request.args.get("q", "")
        res = store.query_audit_trail(query=q, limit=200)
        return jsonify(res)

    @app.get("/api/audit/export")
    @require_auth
    def export_audit_ledger() -> Any:
        """Admin-only download of the tamper-evident audit ledger in JSON or CSV format."""
        fmt = (request.args.get("format") or "json").strip().lower()
        res = store.query_audit_trail(limit=10000)
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["index", "text", "hash"])
            for row in res.get("rows", []):
                writer.writerow(
                    [
                        row.get("i", ""),
                        redact_sensitive_data(str(row.get("text", ""))),
                        row.get("hash", ""),
                    ]
                )
            resp = make_response(buf.getvalue())
            resp.headers["Content-Type"] = "text/csv; charset=utf-8"
            resp.headers["Content-Disposition"] = (
                "attachment; filename=threatguard_audit_ledger.csv"
            )
            resp.headers["Cache-Control"] = "no-store"
            return resp

        safe_rows = [
            {
                "i": r.get("i"),
                "text": redact_sensitive_data(str(r.get("text", ""))),
                "hash": r.get("hash"),
            }
            for r in res.get("rows", [])
        ]
        payload = {
            "chain_ok": res.get("chain_ok"),
            "first_bad": res.get("first_bad"),
            "count": res.get("count"),
            "rows": safe_rows,
        }
        resp = make_response(json.dumps(payload, indent=2))
        resp.headers["Content-Type"] = "application/json; charset=utf-8"
        resp.headers["Content-Disposition"] = (
            "attachment; filename=threatguard_audit_ledger.json"
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/api/rules")
    def rules() -> Any:
        """List active CIS/MITRE rules and their live pass/fail compliance status."""
        out = []
        for r_id, r in R.items():
            try:
                ok = bool(r["check"]())
            except Exception:
                ok = False
            out.append(
                dict(
                    id=r_id,
                    name=r["res"],
                    title=r["title"],
                    ref=r["ref"],
                    sev=r["sev"],
                    ok=ok,
                )
            )
        return jsonify(out)

    def _read_file(p: str) -> str:
        """Read UTF-8 file text if present, or return an empty string."""
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fp:
                return fp.read()
        return ""

    @app.get("/api/ml")
    def ml() -> Any:
        """
        Return ML benchmark metrics, trusted Model Card metadata, and top review windows.

        Security note:
        Only loads `models/baseline_v1.joblib` (locally trained artifact from `scripts/train_eval.py`)
        because joblib/pickle deserialization executes arbitrary Python objects on untrusted files.
        """
        res_json = json.loads(_read_file("docs/ml_results.json") or "{}")
        card: Dict[str, Any] = {}
        from backend.ml_engine.trainer import DEFAULT_DETECTOR_MODE, DEFAULT_MODEL_PATH

        env_model = os.getenv("THREATGUARD_MODEL_PATH")
        if env_model and os.path.exists(env_model):
            model_path = env_model
        elif os.path.exists(DEFAULT_MODEL_PATH):
            model_path = DEFAULT_MODEL_PATH
        elif os.path.exists("models/runtime_v2.joblib"):
            model_path = "models/runtime_v2.joblib"
        else:
            model_path = "models/baseline_v1.joblib"
        if os.path.exists(model_path):
            try:
                m = joblib.load(model_path)
                card = dict(
                    model_artifact=os.path.basename(model_path),
                    features=m.get("features", []),
                    thresholds={
                        k: round(v, 3) for k, v in m.get("thresholds", {}).items()
                    },
                    ensemble_thresholds={
                        k: round(v, 3)
                        for k, v in (m.get("ensemble_thresholds") or {}).items()
                    },
                    window=m.get("window", "5min"),
                    threshold_rule=m.get("threshold_rule", ""),
                    ensemble_threshold_rule=m.get("ensemble_threshold_rule", ""),
                    detector_mode=(
                        os.getenv("DETECTOR_MODE", "").strip().lower()
                        or m.get("default_detector_mode", DEFAULT_DETECTOR_MODE)
                    ),
                    detector_modes=m.get("detector_modes", ["ensemble", "isolation_forest"]),
                    metadata=m.get("metadata", {}),
                )
            except Exception as e:
                logger.warning("Error reading %s: %s", model_path, e)

        top = []
        p = "datasets/processed/flaws_top_alerts_for_review.csv"
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as fp:
                    top = list(csv.DictReader(fp))[:10]
            except Exception as e:
                logger.warning("Error reading top alerts: %s", e)

        return jsonify(
            results=res_json,
            card=card,
            multi=_read_file("docs/multi_seed_results.md"),
            top=top,
        )

    @app.get("/api/datasets")
    def datasets() -> Any:
        """Return dataset provenance markdown files from `datasets/metadata/`."""
        meta_dir = "datasets/metadata"
        if not os.path.isdir(meta_dir):
            return jsonify([])
        files = sorted(glob.glob(os.path.join(meta_dir, "*.md")))
        return jsonify(
            [dict(name=os.path.basename(f), text=_read_file(f)) for f in files]
        )
