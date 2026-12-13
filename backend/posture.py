"""
File: backend/posture.py

Purpose:
Computes the authoritative 0-100% Security Posture Score for ThreatGuard.

Why this file is used:
Instead of guessing posture from UI counts or trusting unverified fix requests,
ThreatGuard combines actual cloud resource checks, finding lifecycles, and SOC
remediation verification states into one deterministic percentage score.

Project module:
Backend Security Posture Engine (`backend`)

Interactions with other modules:
- `app.py`: Calls `compute_posture_score(R, store, soc_store)` in `/api/state`.
- `backend/telemetry.py`: Calls `compute_posture_score` in `posture_loop()` to record
  time-series posture history for the Overview chart.
- `backend/soc/models.py`: Reads `RemediationStatus` and `VerificationState`.
"""

# Standard library imports for logging and static type annotations.
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger("threatguard.posture")

# Severity weights for the four core monitored rules (strictly sum to 100 points):
# - ct  (CIS 3.1 CloudTrail Logging): Critical -> 30 pts
# - s3  (CIS 2.1.4 S3 Public Access Block): High -> 25 pts
# - sg  (CIS 5.2 EC2 SSH 0.0.0.0/0): High -> 25 pts
# - key (ML Compromised IAM Key): High -> 20 pts
CORE_WEIGHTS: Dict[str, int] = {
    "ct": 30,
    "s3": 25,
    "sg": 25,
    "key": 20,
}

# Fallback severity weights for any additional rules registered dynamically.
DEFAULT_SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 30,
    "HIGH": 25,
    "MEDIUM": 15,
    "LOW": 10,
}


def compute_posture_score(
    rules: Dict[str, Dict[str, Any]],
    state_store: Optional[Any] = None,
    soc_store: Optional[Any] = None,
) -> int:
    """
    Calculate the authoritative system security posture score (0 - 100%).

    How scoring works:
    1. Starts at 100 points and checks every rule in `rules`.
    2. Deducts a rule's weight if:
       - The live/Moto cloud check `r["check"]()` fails or raises an exception, OR
       - A finding exists in `state_store` that is not both `status == "fixed"` and `verified == True`, OR
       - A linked remediation task in `soc_store` is not both `VERIFIED` and `PASS`.
    3. Clamps the final score between 0 and 100.

    Args:
        rules: Rule registry dictionary (e.g., `app.R`) mapping rule keys to check callbacks.
        state_store: Optional `StateStore` instance holding finding lifecycle states.
        soc_store: Optional `SOCStore` instance holding remediation verification states.

    Returns:
        Integer posture score from 0 (worst) to 100 (all checks passing and verified).
    """
    total_penalty = 0

    # Build a lookup map of SOC remediation tasks indexed by related_finding_id.
    soc_remediations: Dict[str, Any] = {}
    if soc_store and hasattr(soc_store, "_remediations"):
        try:
            with soc_store._lock:
                for rem in soc_store._remediations.values():
                    if rem.related_finding_id:
                        soc_remediations[rem.related_finding_id] = rem
        except Exception as exc:
            logger.warning("Error reading SOC remediations for posture score: %s", exc)

    # Evaluate each core registered rule against cloud state, finding status, and SOC verification.
    for k, r in rules.items():
        weight = CORE_WEIGHTS.get(k)
        if weight is None:
            sev_str = str(r.get("sev", "HIGH")).upper()
            weight = DEFAULT_SEVERITY_WEIGHTS.get(sev_str, 20)

        # 1. Independent cloud resource check (never trust cached UI state alone).
        check_ok = False
        try:
            check_ok = bool(r["check"]())
        except Exception as exc:
            logger.warning("Cloud check exception for %s: %s", k, exc)
            check_ok = False

        # 2. Finding lifecycle record from StateStore.
        finding = None
        if state_store and hasattr(state_store, "get_finding"):
            finding = state_store.get_finding(k)

        # 3. Correlated SOC remediation task verification state.
        rem_task = soc_remediations.get(k)

        # Determine whether unresolved risk remains active.
        risk_active = False

        if not check_ok:
            # Cloud state itself is vulnerable or failed the verification check.
            risk_active = True
        else:
            # Cloud check passed; now verify lifecycle & independent verification integrity.
            if finding is not None:
                if finding.get("status") != "fixed" or not finding.get("verified"):
                    risk_active = True

            if rem_task is not None:
                from backend.soc.models import RemediationStatus, VerificationState

                if (
                    rem_task.status != RemediationStatus.VERIFIED
                    or rem_task.verification_state != VerificationState.PASS
                ):
                    risk_active = True

        if risk_active:
            total_penalty += weight

    # Deduct penalty and clamp strictly within [0, 100].
    score = max(0, min(100, 100 - total_penalty))
    return score
