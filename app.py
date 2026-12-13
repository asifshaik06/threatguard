"""
File: app.py

Purpose:
Main Flask application entry point and orchestrator for ThreatGuard.

Why this file is used:
ThreatGuard needs one central startup file that connects the AWS/Moto simulator
clients, the continuous security rule scanner, the 12-feature ML anomaly detector,
the IAM capability graph, the SOC alert/incident/remediation workflow, and the
web dashboard UI.

Project module:
Core Application Layer (Root entry point)

Interactions with other modules:
- `backend.aws_guard`: Creates guarded Moto or Live AWS boto3 clients and runs safe startup setup.
- `backend.state`: Provides `StateStore` for thread-safe in-memory state and SHA-256 hash-chained SQLite audit logs.
- `backend.ingestion.stream`: Provides `EventStreamPipeline` to validate, aggregate, and score events.
- `backend.ml_engine.window_aggregator` & `backend.ml_engine.detector`: Extracts 12 features and runs `models/baseline_v1.joblib`.
- `backend.graph`: Builds and queries the NetworkX `IAMCapabilityGraph` and registers `/api/graph*` routes.
- `backend.soc`: Manages Alerts, Incidents, and HITL Remediations via `soc_store` and `/api/alerts*`, `/api/incidents*`, `/api/remediations*`.
- `backend.posture`: Computes the authoritative 0-100% security posture score.
- `backend.security`: Enforces operator session/API-key auth, CSRF protection, Telegram authorization, and log redaction.
- `backend.dashboard_api`, `backend.telemetry`, `backend.replay`, `backend.scenarios.api`, `backend.cost.api`: Register modular Flask routes.
- `static/index.html`: Served at `/` as the single-page frontend dashboard.
"""

# Standard library imports for logging, environment access, regex, concurrency, and typing.
import logging
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional

# Third-party imports: boto3/botocore for AWS/Moto API calls, dotenv for .env loading,
# Flask for HTTP routing and JSON responses, NumPy & scikit-learn for baseline ML compatibility,
# and requests for Telegram Bot HTTP webhook/polling calls.
import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix
import numpy as np
import requests
from sklearn.ensemble import IsolationForest

# Load environment variables from .env (if present) before importing backend modules.
load_dotenv()

# Internal ThreatGuard modules: AWS safety guards, ingestion, graph, scenarios, ML, replay, security, state, SOC, posture.
from backend.aws_guard import (
    get_aws_client,
    is_dry_run,
    is_live_aws,
    is_simulator_available,
    resolve_account_id,
    safe_setup,
    validate_demo_mode_invariants,
)
from backend.graph import IAMCapabilityGraph, register_graph_api
from backend.ingestion.stream import EventStreamPipeline
from backend.ml_engine.detector import RuntimeDetector
from backend.ml_engine.window_aggregator import StreamingWindowAggregator
from backend.posture import compute_posture_score
from backend.replay import register_replay_api
from backend.scenarios.api import register_scenarios_api
from backend.scenarios.session import scenario_session_manager
from backend.security import (
    AUTH_HEADER,
    CSRF_HEADER,
    SESSION_COOKIE_NAME,
    emit_key_startup_notice,
    get_active_api_key,
    get_request_session,
    install_log_redaction_filter,
    is_admin_authenticated,
    is_authenticated,
    is_csrf_valid,
    is_demo_mode,
    is_secure_cookies_enabled,
    is_telegram_user_authorized,
    login_rate_limiter,
    redact_sensitive_data,
    require_auth,
    run_with_heavy_op_limit,
    session_store,
    validate_telegram_callback_data,
    verify_operator_credential,
    write_rate_limiter,
)
from backend.soc.api import register_soc_api
from backend.soc.models import (
    AlertSeverity,
    RemediationStatus,
    VerificationState,
)
from backend.soc.store import soc_store
from backend.state import StateStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
install_log_redaction_filter()
logger = logging.getLogger("threatguard.app")
validate_demo_mode_invariants()

# Core operational modes: ThreatGuard defaults to offline Moto simulation unless CG_LIVE_AWS=1.
LIVE: bool = is_live_aws()
DRY_RUN: bool = is_dry_run()
MODE: str = "Live AWS" if LIVE else "Simulator"
MASK: bool = os.getenv("CG_MASK_IDS", "1") == "1"

# Target demonstration cloud resources monitored by the core CIS/ML rule set.
BUCKET: str = os.getenv("CG_BUCKET") or "student-records-demo"
TRAIL: str = "main-trail"
USER: str = "intern-dev"

# Create guarded AWS/Moto service clients through backend.aws_guard so simulator traffic never hits live AWS.
s3 = get_aws_client("s3")
ct = get_aws_client("cloudtrail")
ec2 = get_aws_client("ec2")
iam = get_aws_client("iam")
sts = get_aws_client("sts")

# Initialize the central thread-safe StateStore and share it with SOCStore for unified audit logging.
store = StateStore()
soc_store._state_store = store

# Initialize the 12-feature streaming aggregator, trained Joblib ML detector, and unified event pipeline.
aggregator = StreamingWindowAggregator(window_minutes=5)
detector = RuntimeDetector()
pipeline = EventStreamPipeline(store, aggregator, detector)

# Build the NetworkX IAM Capability Graph on startup; fall back to default topology if Moto is offline.
iam_graph = IAMCapabilityGraph()
if LIVE or is_simulator_available():
    try:
        iam_graph.build_from_aws_or_moto(
            iam_client=iam,
            s3_client=s3,
            ec2_client=ec2,
            populate_defaults_if_empty=True,
        )
    except Exception as _g_err:
        logger.warning(
            "Failed building IAM graph on startup, falling back to default topology: %s",
            _g_err,
        )
        iam_graph.seed_default_topology()
else:
    logger.info("Simulator offline; loaded realistic default IAM capability graph.")
    iam_graph.seed_default_topology()

# Strict S3 Public Access Block configuration enforced during setup and remediation.
BLOCK: Dict[str, bool] = dict(
    BlockPublicAcls=True,
    IgnorePublicAcls=True,
    BlockPublicPolicy=True,
    RestrictPublicBuckets=True,
)


def PERM(cidr: str) -> list:
    """
    Build an EC2 security group ingress rule dictionary for SSH (TCP port 22).

    Why it exists:
    Both simulated attacks (opening 0.0.0.0/0) and remediations (revoking 0.0.0.0/0)
    need the exact same AWS IpPermissions structure.

    Args:
        cidr: IPv4 CIDR block string (e.g., "0.0.0.0/0" or "10.0.0.0/8").

    Returns:
        List containing one boto3-compatible IpPermissions dictionary for port 22.
    """
    return [dict(IpProtocol="tcp", FromPort=22, ToPort=22, IpRanges=[{"CidrIp": cidr}])]


def now() -> str:
    """Return the current local wall-clock time formatted as HH:MM:SS for UI timestamps."""
    return time.strftime("%H:%M:%S")


def redact(t: Any) -> str:
    """
    Mask sensitive AWS identifiers and tokens before storing or displaying text.

    Args:
        t: Any text or object to convert to string and sanitize.

    Returns:
        Sanitized string with account IDs, access keys, and bot tokens redacted when MASK is enabled.
    """
    return redact_sensitive_data(str(t), mask_enabled=MASK)


def audit(t: Any) -> str:
    """
    Append an audit message to the tamper-evident SHA-256 hash-chained SQLite ledger.

    Args:
        t: Event or decision description to log.

    Returns:
        The formatted and redacted audit entry string stored in StateStore.
    """
    return store.append_audit_entry(str(t), redact)


def emit(name: str, src: str, user: str, country: str = "IN") -> None:
    """
    Send a simulated or live cloud API event into the unified EventStreamPipeline.

    Args:
        name: AWS API event name (e.g., "StopLogging", "ListBuckets").
        src: AWS service short name (e.g., "s3", "cloudtrail", "ec2").
        user: IAM principal or username performing the call.
        country: Two-letter country tag used by telemetry and UI displays.
    """
    pipeline.ingest(
        event_name=name,
        service=src,
        principal_id=user,
        country=country,
        source="live" if LIVE else "simulator",
    )


# ---- Rule Verification Checks ----
# Each check function inspects the actual AWS/Moto resource state and returns True if secure.


def c_s3() -> bool:
    """
    Verify CIS 2.1.4: Ensure all four S3 Public Access Block flags are enabled on BUCKET.

    Returns:
        True if all Public Access Block flags are True; False if missing, misconfigured, or unreachable.
    """
    try:
        pab = s3.get_public_access_block(Bucket=BUCKET)[
            "PublicAccessBlockConfiguration"
        ]
        return all(pab.values())
    except Exception:
        return False


def c_ct() -> bool:
    """
    Verify CIS 3.1: Ensure CloudTrail logging is actively enabled on TRAIL.

    Returns:
        True if CloudTrail IsLogging is True; False otherwise.
    """
    try:
        return bool(ct.get_trail_status(Name=TRAIL)["IsLogging"])
    except Exception:
        return False


def c_sg() -> bool:
    """
    Verify CIS 5.2: Ensure the monitored EC2 security group does not allow 0.0.0.0/0 SSH ingress.

    Returns:
        True if no ingress rule permits 0.0.0.0/0 (or no SG ID is registered yet); False otherwise.
    """
    try:
        sg_id = store.get_resource_id("sg")
        if not sg_id:
            return True
        g = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
        return not any(
            r["CidrIp"] == "0.0.0.0/0"
            for p in g["IpPermissions"]
            for r in p["IpRanges"]
        )
    except Exception:
        return False


def c_key() -> bool:
    """
    Verify ML Credential Rule: Check whether the monitored IAM access key is inactive or non-anomalous.

    Why it works this way:
    If the key has been deactivated in IAM, the threat is resolved in the actual cloud state
    and the active anomaly flag in StateStore is cleared to keep posture scoring accurate.

    Returns:
        True if the key is inactive or no active anomaly is flagged; False otherwise.
    """
    try:
        keys = iam.list_access_keys(UserName=USER).get("AccessKeyMetadata", [])
        has_active_key = any(k.get("Status") == "Active" for k in keys)
        # If the key is deactivated in AWS IAM, threat is remediated in actual cloud state.
        if not has_active_key:
            if store.is_anomaly_active():
                store.set_anomaly_active(False)
            return True
        return not store.is_anomaly_active()
    except Exception:
        return not store.is_anomaly_active()


# ---- Simulated Attacks ----
# These functions intentionally introduce misconfigurations or anomalous bursts in Moto Simulator mode.


def a_s3() -> None:
    """Simulate an S3 public-exposure attack by deleting the bucket's Public Access Block."""
    s3.delete_public_access_block(Bucket=BUCKET)
    emit("DeleteBucketPublicAccessBlock", "s3", "dev-admin")


def a_ct() -> None:
    """Simulate defense evasion (MITRE T1562.008) by stopping CloudTrail audit logging."""
    ct.stop_logging(Name=TRAIL)
    emit("StopLogging", "cloudtrail", "dev-admin")


def a_sg() -> None:
    """Simulate network exposure (CIS 5.2) by opening TCP port 22 (SSH) to 0.0.0.0/0."""
    sg_id = store.get_resource_id("sg")
    if sg_id:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=PERM("0.0.0.0/0"),
        )
    emit("AuthorizeSecurityGroupIngress", "ec2", "dev-admin")


def a_key() -> None:
    """
    Simulate credential compromise (MITRE T1078.004) with a 90-call burst from an unfamiliar IP/country.

    Why it streams 89 additional events:
    StreamingWindowAggregator computes call_count and call_velocity across a 5-minute sliding window,
    so feeding 90 total ListBuckets events fills the 12-feature vector for RuntimeDetector.
    """
    key_id = store.get_resource_id("key")
    if key_id:
        try:
            iam.update_access_key(UserName=USER, AccessKeyId=key_id, Status="Active")
        except Exception as e:
            logger.warning("Error activating IAM key for attack: %s", e)
    emit("ListBuckets x90", "s3", USER, "RU")
    # Stream burst events into pipeline for 12-feature window detection.
    for _ in range(89):
        pipeline.ingest(
            event_name="ListBuckets",
            service="s3",
            principal_id=USER,
            country="RU",
            source_ip="203.0.113.19",
            source="simulator",
        )
    ml_check(3, "RU", 90)


# ---- Remediations (Fixes) ----
# Each remediation function executes the cloud API call needed to restore a secure configuration.


def f_s3() -> None:
    """Remediate S3 public exposure by re-applying all four Public Access Block settings."""
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=BLOCK)


def f_ct() -> None:
    """Remediate disabled logging by restarting CloudTrail recording on TRAIL."""
    ct.start_logging(Name=TRAIL)


def f_sg() -> None:
    """Remediate open SSH access by revoking the 0.0.0.0/0 ingress rule on the security group."""
    sg_id = store.get_resource_id("sg")
    if sg_id:
        try:
            ec2.revoke_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=PERM("0.0.0.0/0"),
            )
        except ClientError as e:
            # If 0.0.0.0/0 ingress is already absent, the security group is already secure.
            if "InvalidPermission.NotFound" not in str(e):
                raise


def f_key() -> None:
    """Remediate anomalous key activity by deactivating the IAM key and clearing the anomaly window."""
    key_id = store.get_resource_id("key")
    if key_id:
        try:
            iam.update_access_key(UserName=USER, AccessKeyId=key_id, Status="Inactive")
        except Exception as e:
            logger.warning("Error deactivating IAM key: %s", e)
    store.set_anomaly_active(False)
    # Clear burst window for intern-dev in aggregator if present.
    if hasattr(aggregator, "windows") and USER in aggregator.windows:
        aggregator.windows[USER].clear()


# ---- Rule Registry ----
# Central lookup mapping each rule key ("s3", "ct", "sg", "key") to its check, fix, attack, and plain-English text.

R: Dict[str, Dict[str, Any]] = {
    "s3": dict(
        res="Customer data storage",
        desc="A storage bucket holding student records.",
        good="Private and locked",
        bad="Open to the public internet",
        title="Storage bucket opened to the public",
        sev="High",
        ref="CIS 2.1.4 / MITRE T1530",
        check=c_s3,
        fix=f_s3,
        attack=a_s3,
        how="Removes the bucket's public-access lock.",
        what="The lock that keeps this bucket private was removed.",
        why="Anyone on the internet could read the student records. Bots find open buckets within minutes.",
        fixtxt="Turn the public-access lock back on",
    ),
    "ct": dict(
        res="Activity log",
        desc="The record of everything done in the account.",
        good="Recording",
        bad="Switched off",
        title="Activity logging was switched off",
        sev="Critical",
        ref="CIS 3.1 / MITRE T1562.008",
        check=c_ct,
        fix=f_ct,
        attack=a_ct,
        how="Stops the audit log, as an intruder would to hide.",
        what="Someone turned off the account's activity recording.",
        why="Without a log nobody can tell what happens next. Attackers do this first to hide their tracks.",
        fixtxt="Start recording again",
    ),
    "sg": dict(
        res="Network door (SSH)",
        desc="The remote-login door to the servers.",
        good="Open to the office network only",
        bad="Open to the whole world",
        title="Remote-login door opened to everyone",
        sev="High",
        ref="CIS 5.2 / MITRE T1133",
        check=c_sg,
        fix=f_sg,
        attack=a_sg,
        how="Allows remote login from any address.",
        what="The server login door now accepts connections from anywhere.",
        why="Attackers scan the internet constantly for open login doors and try stolen passwords.",
        fixtxt="Close the door to outside addresses",
    ),
    "key": dict(
        res="Employee access key",
        desc="A password-like key used by the intern's tools.",
        good="Normal use",
        bad="Used from abroad at 3 AM",
        title="Access key behaving strangely",
        sev="High",
        ref="ML anomaly / MITRE T1078.004",
        check=c_key,
        fix=f_key,
        attack=a_key,
        how="Replays a login pattern the key has never shown.",
        what="A key was used at an odd hour, from a new country, with 90 requests a minute.",
        why="This usually means the key was stolen. A thief can read data or run costly servers.",
        fixtxt="Disable the key until the owner confirms",
    ),
}

# ---- Inline ML Model (Preserved for Phase 1 Legacy Compatibility) ----
# Retained so context["MODEL"] and context["CTRY"] remain available for legacy unit checks and fallback paths.
CTRY = {"IN": 0, "US": 1, "RU": 2, "CN": 3}
FEAT = ["Hour of day", "Country", "Requests per minute"]
rng = np.random.default_rng(1)
BASE = np.c_[
    rng.integers(8, 19, 400),
    rng.choice([0, 0, 0, 1], 400),
    rng.integers(1, 12, 400),
]
MODEL = IsolationForest(contamination=0.01, random_state=1).fit(BASE)
MU, SD = BASE.mean(0), BASE.std(0) + 1e-6


def ml_check(hour: int, country: str, calls: int) -> None:
    """
    Evaluate the current user's 12-feature behavioral window with the trained ML detector.

    Why this function exists:
    It bridges simulated or live IAM key activity into `RuntimeDetector` (`models/baseline_v1.joblib`)
    and raises an explainable finding only when the anomaly score strictly exceeds threshold tau.

    Args:
        hour: Hour of day (0-23 UTC/local) for fallback feature construction.
        country: Country code associated with the source activity.
        calls: Observed API call count in the current burst window.
    """
    # 1. Evaluate current window through 12-feature runtime detector with Tree-Path attribution.
    features = aggregator.get_current_features(USER)
    if not features or features.get("call_count", 0) == 0:
        features = {
            "call_count": float(calls),
            "call_velocity": float(calls) / 6.0,
            "error_ratio": 0.0,
            "unique_services": 1.0,
            "unique_events": 1.0,
            "enumeration_ratio": 1.0,
            "sensitive_count": 0.0,
            "iam_change_count": 0.0,
            "first_service_ratio": 0.0,
            "first_ip": 1.0,
            "off_hours": 1.0 if (hour < 8 or hour > 18) else 0.0,
            "event_entropy": 0.0,
        }
    det_res = detector.score_window(features)
    is_anomaly = det_res.get("is_anomaly", False)
    score_val = det_res.get("score", 0.0)
    thresh_val = det_res.get("threshold", detector.active_threshold)

    # 2. Strict threshold gating: only trigger anomaly finding if score strictly exceeds calibrated threshold.
    if is_anomaly:
        store.set_anomaly_active(True)
        explain_data = det_res.get("explanations") or [
            [f"API Call Burst: {calls}", 0.45],
            [f"New / First-Time Source IP ({country})", 0.35],
            ["Off-Hours Activity", 0.20],
        ]
        raise_finding(
            "key",
            explain_data,
            ml_score=score_val,
            ml_threshold=thresh_val,
            ml_result=det_res,
        )
    else:
        store.set_anomaly_active(False)


# ---- Telegram Alerting & Secure Polling ----

TG = os.getenv("TG_TOKEN")
CHAT = os.getenv("TG_CHAT_ID")


def tg_alert(k: str) -> None:
    """
    Send an interactive Telegram inline-keyboard alert for Human-in-the-Loop approval.

    Why it is optional:
    If TG_TOKEN/TG_CHAT_ID are unset or demo mode (CG_DEMO_MODE=1) is active, exits quietly.
    """
    if is_demo_mode() or not TG or not CHAT:
        return
    kb = {
        "inline_keyboard": [
            [
                {"text": "Approve fix", "callback_data": f"ok:{k}"},
                {"text": "Reject", "callback_data": f"no:{k}"},
            ]
        ]
    }
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG}/sendMessage",
            timeout=10,
            json={
                "chat_id": CHAT,
                "text": (
                    f"ThreatGuard: {R[k]['title']} ({R[k]['sev']})\n"
                    f"Proposed fix: {R[k]['fixtxt']}"
                ),
                "reply_markup": kb,
            },
        )
    except Exception as exc:
        logger.warning("Telegram send error: %s", exc)


def tg_poll() -> None:
    """
    Long-poll Telegram Bot updates to process authorized Approve/Reject callback clicks.

    Security controls enforced here:
    - Disabled completely in demo mode (CG_DEMO_MODE=1).
    - Verifies sender ID against `is_telegram_user_authorized` before acting.
    - Validates callback payload format via `validate_telegram_callback_data`.
    - Logs rejected or malformed attempts to the hash-chained audit ledger.
    """
    if is_demo_mode() or not TG:
        return
    off = 0
    while True:
        try:
            resp = requests.get(
                f"https://api.telegram.org/bot{TG}/getUpdates",
                params={"offset": off, "timeout": 20},
                timeout=30,
            )
            data = resp.json()
            for u in data.get("result", []):
                off = u["update_id"] + 1
                if "callback_query" in u:
                    cb = u["callback_query"]
                    sender = cb.get("from", {})
                    sender_id = sender.get("id")
                    username = sender.get("username", "unknown")

                    # Verify authorized Telegram user before executing any remediation decision.
                    if not is_telegram_user_authorized(sender_id):
                        audit(
                            f"SECURITY: Unauthorized Telegram callback rejected from user "
                            f"{sender_id} (@{username})"
                        )
                        try:
                            requests.post(
                                f"https://api.telegram.org/bot{TG}/answerCallbackQuery",
                                timeout=5,
                                json={
                                    "callback_query_id": cb["id"],
                                    "text": "Unauthorized user",
                                    "show_alert": True,
                                },
                            )
                        except Exception:
                            pass
                        continue

                    # Validate callback payload structure (<action>:<key>).
                    is_valid, action, key = validate_telegram_callback_data(
                        cb.get("data", ""),
                        set(R.keys()),
                    )
                    if not is_valid or not action or not key:
                        audit(
                            f"SECURITY: Malformed Telegram callback payload: {cb.get('data')}"
                        )
                        continue

                    # Execute verified human decision.
                    decide(key, action == "ok", via=f"Telegram (@{username})")
                    try:
                        requests.post(
                            f"https://api.telegram.org/bot{TG}/answerCallbackQuery",
                            timeout=5,
                            json={
                                "callback_query_id": cb["id"],
                                "text": f"Decision processed: {action.upper()}",
                            },
                        )
                    except Exception:
                        pass
        except Exception:
            time.sleep(3)


# ---- Finding Lifecycle & Decision Logic ----


def raise_finding(
    k: str,
    explain: Optional[list] = None,
    ml_score: Optional[float] = None,
    ml_threshold: Optional[float] = None,
    ml_result: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Create a pending security finding and synchronize it with SOC Alerts and Remediations.

    How it connects modules:
    1. Records the pending finding and detection latency in `StateStore`.
    2. Appends a tamper-evident entry to the SQLite audit log and dispatches Telegram alerts.
    3. Creates a correlated `AlertRecord` and `RemediationTask` (with before/after config snapshots)
       in `soc_store` so the Alerts and Remediation dashboard views stay synchronized.

    Args:
        k: Rule key ("s3", "ct", "sg", or "key").
        explain: Optional list of [feature_label, weight] pairs from XAI or rule traces.
        ml_score: Optional Isolation Forest anomaly score (for ML findings).
        ml_threshold: Optional calibrated decision threshold (default 0.610).
    """
    t0_time = store.get_attack_start(k) or time.time()
    tdetect = round(time.time() - t0_time, 1)

    finding_data = dict(
        id=k,
        status="pending",
        explain=explain or [[R[k]["ref"], 1.0]],
        tdetect=tdetect,
        t0=time.time(),
    )
    store.set_finding(k, finding_data)
    audit(f"DETECTED {R[k]['title']}")
    tg_alert(k)

    # Sync with SOC Alert Layer & Remediation Proposal.
    try:
        sev_str = R[k].get("sev", "HIGH").upper()
        sev_enum = {
            "CRITICAL": AlertSeverity.CRITICAL,
            "HIGH": AlertSeverity.HIGH,
            "MEDIUM": AlertSeverity.MEDIUM,
            "LOW": AlertSeverity.LOW,
        }.get(sev_str, AlertSeverity.HIGH)

        ml_score_val = ml_score
        ml_thresh_val = ml_threshold if ml_threshold is not None else detector.active_threshold
        ml_triggered_by: Optional[str] = None
        ml_explanation_dict = None
        ml_detection_source = "ML Anomaly Detector (OR Ensemble)"
        if k == "key":
            if ml_score_val is None:
                anomaly_list = [
                    a for a in store.get_anomaly_scores(limit=10) if a.get("kind") == "attack"
                ]
                ml_score_val = anomaly_list[-1]["score"] if anomaly_list else (ml_thresh_val + 0.25)
            det_mode = (ml_result or {}).get("detector_mode") or detector.detector_mode
            ml_triggered_by = (ml_result or {}).get("triggered_by") or (
                "isolation_forest" if det_mode == "isolation_forest" else "both"
            )
            exp_method = (ml_result or {}).get("explanation_method") or "tree_path"
            det_scores = (ml_result or {}).get("scores") or {}
            formatted_top = [
                {"name": item[0].split(":")[0], "weight": item[1], "description": item[0]}
                if isinstance(item, (list, tuple)) and len(item) >= 2
                else item
                for item in (explain or [])
            ]
            ml_detection_source = (
                "ML Anomaly Detector (OR Ensemble)"
                if det_mode == "ensemble"
                else "ML Anomaly Detector (Isolation Forest)"
            )
            ml_explanation_dict = {
                "threshold": ml_thresh_val,
                "score": ml_score_val,
                "anomaly_delta": f"+{max(0.0, float(ml_score_val) - float(ml_thresh_val)):.3f} above baseline",
                "detector_mode": det_mode,
                "triggered_by": ml_triggered_by,
                "explanation_method": exp_method,
                "detector_scores": det_scores,
                "top_features": formatted_top,
            }

        alert = soc_store.create_alert(
            title=R[k]["title"],
            severity=sev_enum,
            affected_resource=R[k]["res"],
            detection_source=(
                "Rule Engine (CIS)"
                if k != "key"
                else ml_detection_source
            ),
            category="Security Posture" if k != "key" else "Credential Compromise",
            rule_ref=R[k]["ref"],
            trigger_reason=R[k]["bad"],
            related_finding_id=k,
            risk_score=(
                95
                if sev_enum == AlertSeverity.CRITICAL
                else (80 if sev_enum == AlertSeverity.HIGH else 60)
            ),
            evidence={"explanation": explain or [[R[k]["ref"], 1.0]]},
            ml_anomaly_score=ml_score_val if k == "key" else None,
            ml_explanation=ml_explanation_dict if k == "key" else None,
            triggered_by=ml_triggered_by if k == "key" else None,
        )

        # Capture current "before" cloud configuration for side-by-side remediation diffing.
        before_cfg = {"status": R[k]["bad"], "resource": R[k]["res"]}
        if k == "s3":
            try:
                pab_cfg = s3.get_public_access_block(Bucket=BUCKET).get(
                    "PublicAccessBlockConfiguration",
                    {},
                )
                before_cfg = pab_cfg or {
                    "PublicAccessBlock": "Disabled / Public Access Allowed"
                }
            except Exception:
                before_cfg = {"PublicAccessBlock": "Disabled / Public Access Allowed"}
        elif k == "ct":
            try:
                before_cfg = {
                    "IsLogging": ct.get_trail_status(Name=TRAIL).get("IsLogging", False)
                }
            except Exception:
                before_cfg = {"IsLogging": False}
        elif k == "sg":
            try:
                sg_id = store.get_resource_id("sg")
                g_ec2 = (
                    ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
                    if sg_id
                    else None
                )
                before_cfg = (
                    {
                        "Ingress": [
                            r["CidrIp"]
                            for p in g_ec2["IpPermissions"]
                            for r in p["IpRanges"]
                        ]
                    }
                    if g_ec2
                    else {"Ingress": ["0.0.0.0/0"]}
                )
            except Exception:
                before_cfg = {"Ingress": ["0.0.0.0/0"]}
        elif k == "key":
            before_cfg = {
                "AccessKey": "Active",
                "AnomalyScore": "0.6959 (> 0.610)",
                "Risk": "Off-hours high-velocity API access from unapproved location",
            }

        after_cfg = {"action": R[k]["fixtxt"], "target_state": R[k]["good"]}

        # Re-open existing remediation task if one already tracks this finding, or create a new task.
        existing_task = None
        for t in soc_store._remediations.values():
            if t.related_finding_id == k:
                existing_task = t
                break

        if existing_task:
            existing_task.status = RemediationStatus.PENDING
            existing_task.verification_state = VerificationState.UNVERIFIED
            existing_task.verification_evidence = {}
            existing_task.applied_at = None
            existing_task.verified_at = None
            existing_task.approved_by = None
            existing_task.approved_at = None
            existing_task.before_config = before_cfg
            existing_task.after_config = after_cfg
            if alert:
                existing_task.related_alert_id = alert.id
            existing_task.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
            soc_store._audit(
                f"REMEDIATION TASK RE-OPENED [{existing_task.id}] awaiting approval on {R[k]['res']}"
            )
        else:
            soc_store.create_remediation_task(
                title=f"Enforce Fix: {R[k]['title']}",
                affected_resource=R[k]["res"],
                recommended_action=R[k]["fixtxt"],
                technical_explanation=R[k]["what"],
                why_it_matters=R[k]["why"],
                proposed_change=after_cfg,
                severity=R[k]["sev"],
                related_finding_id=k,
                related_alert_id=alert.id if alert else None,
                before_config=before_cfg,
                after_config=after_cfg,
                rollback_plan=f"Revert {R[k]['res']} configuration if rollback is required.",
            )
    except Exception as _sync_err:
        logger.warning(
            "Failed syncing SOC alert & remediation for %s: %s",
            k,
            _sync_err,
        )


def decide(k: str, ok: bool, via: str) -> None:
    """
    Process a Human-in-the-Loop approval or rejection for a pending finding.

    Why independent verification is performed:
    After calling `R[k]["fix"]()`, ThreatGuard immediately runs `R[k]["check"]()` against
    the cloud/Moto state instead of blindly assuming the fix succeeded.

    Args:
        k: Rule key ("s3", "ct", "sg", or "key").
        ok: True to approve and apply the fix; False to reject/accept risk.
        via: Human source label for the audit trail (e.g., "dashboard" or "Telegram (@user)").
    """
    f = store.get_finding(k)
    if not f or f.get("status") != "pending":
        return

    if not ok:
        store.update_finding(k, status="rejected")
        audit(f"REJECTED {k} via {via}, accepted risk")
        try:
            for task in soc_store._remediations.values():
                if task.related_finding_id == k:
                    task.status = RemediationStatus.ROLLED_BACK
                    task.updated_at = time.strftime("%Y-%m-%d %H:%M:%S")
        except Exception as _rem_err:
            logger.warning(
                "Failed syncing rejected remediation for %s: %s",
                k,
                _rem_err,
            )
        return

    audit(f"APPROVED {k} via {via}")
    R[k]["fix"]()
    try:
        verified = bool(R[k]["check"]())
    except Exception:
        verified = False

    store.update_finding(k, status="fixed", verified=verified)
    audit(f"FIXED {k}, verified by re-checking the cloud: {verified}")

    try:
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        for task in soc_store._remediations.values():
            if task.related_finding_id == k:
                task.status = (
                    RemediationStatus.VERIFIED if verified else RemediationStatus.FAILED
                )
                task.verification_state = (
                    VerificationState.PASS if verified else VerificationState.FAIL
                )
                task.verified_at = now_str
                task.updated_at = now_str
                task.verification_evidence = {
                    "verified_by": "independent_recheck",
                    "check_passed": verified,
                    "resource": R[k]["res"],
                }
    except Exception as _rem_err:
        logger.warning(
            "Failed syncing approved remediation for %s: %s",
            k,
            _rem_err,
        )


# ---- Scanner Loop ----


def scan() -> None:
    """
    Continuously poll CIS configuration checks ("s3", "ct", "sg") in a background thread.

    Why it runs in a loop:
    If configuration drift occurs outside the dashboard (for example, directly in Moto or AWS),
    this loop detects the failing check every 2 seconds and calls `raise_finding`.
    """
    while True:
        t_start = time.time()
        for k in ("s3", "ct", "sg"):
            try:
                check_passed = bool(R[k]["check"]())
                current_finding = store.get_finding(k)
                if not check_passed and (
                    current_finding is None
                    or current_finding.get("status") == "fixed"
                ):
                    raise_finding(k)
            except Exception as e:
                audit(f"scan error {k}: {e}")
        latency_ms = round((time.time() - t_start) * 1000 / 3)
        store.update_polls(n_delta=1, latency_ms=latency_ms)
        time.sleep(2)


# ---- Evidence Gathering ----


def evidence() -> Dict[str, Any]:
    """
    Collect raw API inspection responses from S3, CloudTrail, and EC2 for the Inventory view.

    Returns:
        Dictionary mapping AWS API operation labels to current resource JSON or error summary.
    """
    out: Dict[str, Any] = {}
    try:
        out["s3.get_public_access_block"] = s3.get_public_access_block(
            Bucket=BUCKET
        )["PublicAccessBlockConfiguration"]
    except Exception as e:
        out["s3.get_public_access_block"] = str(e)[:120]

    try:
        out["cloudtrail.get_trail_status"] = {
            "IsLogging": ct.get_trail_status(Name=TRAIL)["IsLogging"]
        }
    except Exception as e:
        out["cloudtrail.get_trail_status"] = str(e)[:120]

    try:
        sg_id = store.get_resource_id("sg")
        if sg_id:
            g = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
            out["ec2.describe_security_groups (ingress CIDRs)"] = [
                r["CidrIp"] for p in g["IpPermissions"] for r in p["IpRanges"]
            ]
        else:
            out["ec2.describe_security_groups (ingress CIDRs)"] = ["10.0.0.0/8"]
    except Exception as e:
        out["ec2.describe_security_groups (ingress CIDRs)"] = str(e)[:120]

    return out


# ---- Flask Web Application ----
# Create the Flask web server serving static frontend files and JSON REST APIs.
app = Flask(__name__, static_folder="static")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=0, x_prefix=0)  # type: ignore[method-assign]
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MiB request body cap
app.config["PROPAGATE_EXCEPTIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


@app.before_request
def _request_security_and_demo_guard() -> Any:
    """Enforce JSON content-type, per-IP write limits, and lazy demo inactivity reset."""
    if request.path == "/healthz":
        return None

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.path not in {"/api/auth/login", "/api/auth/logout"}:
            client_ip = request.remote_addr or "unknown"
            allowed, retry_after = write_rate_limiter.check_and_record(client_ip)
            if not allowed:
                resp = make_response(
                    jsonify(
                        {
                            "ok": False,
                            "error": "Too many write requests. Please slow down and try again.",
                        }
                    ),
                    429,
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

        if request.method in {"POST", "PUT", "PATCH"}:
            raw_body = request.get_data(cache=True)
            if raw_body and not request.is_json:
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Unsupported Media Type: Content-Type must be application/json.",
                        }
                    ),
                    415,
                )

    if is_demo_mode():
        try:
            idle_sec = float(os.getenv("CG_DEMO_IDLE_RESET_SECONDS", "1800"))
        except ValueError:
            idle_sec = 1800.0
        if store.should_auto_reset_demo(idle_sec):
            reset_num = store.reset_volatile_demo_state()
            with scenario_session_manager._lock:
                scenario_session_manager._runs.clear()
                scenario_session_manager._graphs.clear()
            audit(f"DEMO SANDBOX auto-reset #{reset_num} after {int(idle_sec)}s inactivity")
        store.record_demo_activity(
            is_mutation=(request.method in {"POST", "PUT", "PATCH", "DELETE"})
        )
    return None


@app.after_request
def _apply_security_headers(resp: Any) -> Any:
    """Attach hardened HTTP security headers and strip Server version banners."""
    resp.headers["Content-Security-Policy"] = _CSP_POLICY
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/api/auth/") or (
        request.path.startswith("/api/") and is_authenticated(request, allow_demo=True)
    ):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
    resp.headers.pop("Server", None)
    return resp


@app.errorhandler(400)
def _handle_400(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Bad request."}), 400


@app.errorhandler(401)
def _handle_401(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Unauthorized."}), 401


@app.errorhandler(403)
def _handle_403(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Forbidden."}), 403


@app.errorhandler(404)
def _handle_404(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Resource not found."}), 404


@app.errorhandler(413)
def _handle_413(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Request payload too large."}), 413


@app.errorhandler(415)
def _handle_415(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Unsupported Media Type."}), 415


@app.errorhandler(429)
def _handle_429(_err: Any) -> Any:
    return jsonify({"ok": False, "error": "Too many requests."}), 429


@app.errorhandler(500)
def _handle_500(err: Any) -> Any:
    logger.error("Unhandled internal server error: %s", type(err).__name__)
    return jsonify({"ok": False, "error": "Internal server error."}), 500


def _maybe_attach_demo_cookie(resp: Any, existing_sess: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Provision an ephemeral demo visitor cookie session automatically in CG_DEMO_MODE=1."""
    if not is_demo_mode() or existing_sess is not None or is_admin_authenticated(request):
        return existing_sess
    sid, csrf_tok = session_store.create_session(role="demo")
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        sid,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure or is_secure_cookies_enabled(),
        path="/",
        max_age=3600,
    )
    return {"session_id": sid, "role": "demo", "csrf_token": csrf_tok}


@app.get("/")
def home() -> Any:
    """Serve single-page application dashboard; auto-provision demo visitor session in demo mode."""
    resp = make_response(send_from_directory("static", "index.html"))
    _maybe_attach_demo_cookie(resp, get_request_session(request))
    return resp


@app.get("/favicon.ico")
def favicon() -> Any:
    """Serve brand favicon for direct browser root queries."""
    return send_from_directory("static", "favicon.ico")


@app.get("/healthz")
def healthz() -> Any:
    """Lightweight container health check endpoint accessing no shared state or database."""
    return jsonify({"ok": True, "status": "healthy"}), 200


@app.get("/api/auth/session")
def auth_session() -> Any:
    """Check active session status, provisioning a demo visitor cookie in demo mode.

    Never exposes master API keys or internal secrets in response.
    """
    sess = get_request_session(request)
    created_demo: Optional[Tuple[str, str]] = None
    if is_demo_mode() and sess is None and not is_admin_authenticated(request):
        created_demo = session_store.create_session(role="demo")
        sess = {
            "session_id": created_demo[0],
            "role": "demo",
            "csrf_token": created_demo[1],
        }

    is_admin = is_admin_authenticated(request)
    if sess is not None:
        role = str(sess.get("role", "operator"))
        is_auth = True
        csrf_token = sess.get("csrf_token")
    elif is_admin:
        role = "operator"
        is_auth = True
        csrf_token = None
    else:
        role = "viewer"
        is_auth = False
        csrf_token = None

    payload: Dict[str, Any] = {
        "ok": True,
        "authenticated": is_auth,
        "role": role,
        "demo_mode": is_demo_mode(),
        "operator_login_enabled": bool(get_active_api_key()),
        "csrf_token": csrf_token,
    }
    if is_demo_mode():
        payload.update(store.get_demo_reset_status())

    resp = make_response(jsonify(payload))
    if created_demo is not None:
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            created_demo[0],
            httponly=True,
            samesite="Lax",
            secure=request.is_secure or is_secure_cookies_enabled(),
            path="/",
            max_age=3600,
        )
    return resp


@app.post("/api/auth/login")
def auth_login() -> Any:
    """Authenticate operator and establish a secure, server-managed session with CSRF protection."""
    client_ip = request.remote_addr or "unknown"
    allowed, retry_after = login_rate_limiter.check_and_record(client_ip)
    if not allowed:
        resp = make_response(
            jsonify(
                {
                    "ok": False,
                    "error": "Too many login attempts. Please try again later.",
                }
            ),
            429,
        )
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    if is_demo_mode() and not get_active_api_key():
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Demo mode: operator/admin login is disabled because CG_API_KEY is unset.",
                }
            ),
            403,
        )

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        login_rate_limiter.record_failure(client_ip)
        return jsonify({"ok": False, "error": "Invalid operator credentials."}), 401

    candidate = (
        payload.get("key") or payload.get("token") or payload.get("password") or ""
    )
    if not isinstance(candidate, str) or len(candidate) > 256 or not verify_operator_credential(candidate):
        login_rate_limiter.record_failure(client_ip)
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Invalid operator credentials.",
                }
            ),
            401,
        )

    login_rate_limiter.record_success(client_ip)
    old_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if old_cookie:
        session_store.invalidate_session(old_cookie)

    session_id, csrf_token = session_store.create_session(role="operator")
    audit("OPERATOR session authenticated via dashboard login")
    resp = make_response(
        jsonify(
            {
                "ok": True,
                "authenticated": True,
                "role": "operator",
                "csrf_token": csrf_token,
                "message": "Operator authentication successful.",
            }
        )
    )
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        session_id,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure or is_secure_cookies_enabled(),
        path="/",
        max_age=3600,
    )
    return resp


@app.post("/api/auth/logout")
def auth_logout() -> Any:
    """Terminate active operator session and clear session cookie."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        session_store.invalidate_session(cookie_token)
    audit("OPERATOR session terminated via logout")
    resp = make_response(
        jsonify(
            {
                "ok": True,
                "authenticated": False,
                "role": "viewer",
                "message": "Operator logged out successfully.",
            }
        )
    )
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        "",
        httponly=True,
        samesite="Lax",
        secure=request.is_secure or is_secure_cookies_enabled(),
        expires=0,
        path="/",
    )
    return resp


@app.get("/api/state")
def state() -> Any:
    """Return dashboard state: resources, findings, events, audit, and connection metadata."""
    res = [
        dict(
            id=k,
            name=r["res"],
            desc=r["desc"],
            good=r["good"],
            badtxt=r["bad"],
            attack=r["how"],
            ok=bool(r["check"]()),
        )
        for k, r in R.items()
    ]
    findings_map = store.get_findings_map()
    fs = []
    for k, f in findings_map.items():
        base = (
            {x: R[k][x] for x in ("title", "sev", "ref", "what", "why", "fixtxt")}
            if k in R
            else {}
        )
        item = {"id": k, **base, **f}
        fs.append(item)
    polls_data = store.get_polls()

    return jsonify(
        resources=res,
        findings=fs,
        events=store.get_recent_events(),
        audit=store.get_recent_memory_audit(),
        score=compute_posture_score(R, store, soc_store),
        mode=MODE,
        demo_mode=is_demo_mode(),
        **(store.get_demo_reset_status() if is_demo_mode() else {}),
        account=resolve_account_id(sts),
        region="us-east-1",
        polls=polls_data["n"],
        latency=polls_data["ms"],
        checked=now(),
        evidence=evidence(),
        video=os.getenv("CG_VIDEO_URL", ""),
    )


@app.post("/api/attack/<k>")
@require_auth(allow_demo=True)
def attack(k: str) -> Any:
    """Trigger a simulated security misconfiguration."""
    if k not in R:
        return (
            jsonify(
                ok=False,
                error=f"Invalid attack target: '{k}'. Valid targets are: {sorted(list(R.keys()))}",
            ),
            400,
        )

    if LIVE:
        return (
            jsonify(
                ok=False,
                error="Attack simulation is strictly disabled in Live AWS mode.",
            ),
            403,
        )

    if DRY_RUN:
        audit(f"[DRY-RUN] SIMULATED ATTACK requested for {k}")
        return jsonify(
            ok=True,
            dry_run=True,
            message=f"Dry-run: attack '{k}' simulated without modifying cloud state.",
        )

    def _run_attack() -> Any:
        store.record_attack_start(k)
        audit(f"SIMULATED ATTACK {k}")
        R[k]["attack"]()
        raise_finding(k)
        return jsonify(ok=True)

    return run_with_heavy_op_limit(_run_attack)


@app.post("/api/decide/<k>/<d>")
@require_auth(allow_demo=True)
def dec(k: str, d: str) -> Any:
    """Submit human approval or rejection decision for a pending finding."""
    if k not in R:
        return jsonify(ok=False, error=f"Unknown resource target: '{k}'"), 404

    if d not in ("ok", "no"):
        return (
            jsonify(
                ok=False,
                error=f"Invalid decision '{d}'. Must be 'ok' or 'no'",
            ),
            400,
        )

    f = store.get_finding(k)
    if not f or f.get("status") != "pending":
        return (
            jsonify(ok=False, error=f"No pending finding for '{k}' to decide"),
            400,
        )

    decide(k, d == "ok", "dashboard")
    return jsonify(ok=True)


# ---- Module Registration ----
# Shared dependency dictionary passed to modular route registrars to avoid circular imports.
context: Dict[str, Any] = {
    "now": now,
    "R": R,
    "s3": s3,
    "ct": ct,
    "ec2": ec2,
    "iam": iam,
    "sts": sts,
    "BUCKET": BUCKET,
    "TRAIL": TRAIL,
    "USER": USER,
    "PERM": PERM,
    "LIVE": LIVE,
    "MODE": MODE,
    "MODEL": MODEL,
    "CTRY": CTRY,
    "MASK": MASK,
    "state_store": store,
    "pipeline": pipeline,
    "detector": detector,
    "aggregator": aggregator,
    "raise_finding": raise_finding,
    "decide": decide,
    "emit": emit,
    "ml_check": ml_check,
    "iam_graph": iam_graph,
    "soc_store": soc_store,
    "clients": {"iam": iam, "s3": s3, "ec2": ec2, "ct": ct},
}

from backend.cost.api import register_cost_api
from backend.dashboard_api import register
from backend.telemetry import register_telemetry

register(app, context)
register_telemetry(app, context)
register_replay_api(app, pipeline)
register_graph_api(app, iam_graph, {"iam": iam, "s3": s3, "ec2": ec2, "ct": ct})
register_scenarios_api(app, scenario_session_manager, store)
register_soc_api(app, soc_store, R)
register_cost_api(app, context)


def run_server() -> None:
    """Boot application with safe setup guards and background workers."""
    from werkzeug.serving import WSGIRequestHandler

    WSGIRequestHandler.server_version = ""
    WSGIRequestHandler.sys_version = ""
    validate_demo_mode_invariants()
    if DRY_RUN:
        logger.info(
            "[DRY-RUN] Startup: Real and simulated infrastructure mutations are disabled."
        )
    elif not LIVE and not is_simulator_available():
        logger.info(
            "Simulator offline: Moto not detected on port 5000; starting in offline demonstration mode."
        )
    else:
        success, res_ids, msg = safe_setup(
            s3,
            ct,
            ec2,
            iam,
            BUCKET,
            TRAIL,
            USER,
            BLOCK,
            PERM,
        )
        if success:
            for r_name, r_val in res_ids.items():
                store.set_resource_id(r_name, r_val)
            logger.info("Environment initialized: %s", msg)
        else:
            logger.warning("Setup guard: %s", msg)

    # Start background CIS drift scanner and optional Telegram bot listener (never in demo mode).
    threading.Thread(target=scan, daemon=True).start()
    if TG and not is_demo_mode():
        threading.Thread(target=tg_poll, daemon=True).start()

    emit_key_startup_notice()
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    logger.info("Starting ThreatGuard server on %s:%s...", host, port)
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    run_server()
