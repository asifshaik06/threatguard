"""
File: backend/soc/models.py

Purpose:
Defines Pydantic data models and lifecycle enumerations for ThreatGuard's Security
Operations Center (SOC) layer: Alerts, Incidents, and Remediation Tasks.

Why this file is used:
Alerts, Incidents, and Remediations each have distinct multi-stage workflows (e.g., an
alert can be Resolved while its escalated incident remains Open, and a remediation task
must track independent PASS/PARTIAL/FAIL verification). Having strict Pydantic schemas
ensures API responses and store operations remain consistent.

Project module:
Backend SOC Operations Layer (`backend.soc`)

Interactions with other modules:
- `backend/soc/store.py`: Instantiates, updates, and queries `AlertRecord`, `IncidentRecord`, and `RemediationTask`.
- `backend/soc/api.py`: Parses request status transitions and serializes these models as JSON.
- `app.py` & `backend/posture.py`: Inspect `AlertSeverity`, `RemediationStatus`, and `VerificationState`.
- `backend/cost/remediation.py`: Creates and verifies `RemediationTask` objects for FinOps findings.
"""

# Standard library imports for lifecycle enums, timestamps, and typing annotations.
from enum import Enum
import time
from typing import Any, Dict, List, Literal, Optional

# Third-party Pydantic import for model validation and deep copying.
from pydantic import BaseModel, Field


class AlertSeverity(str, Enum):
    """Severity levels assigned to SOC security alerts."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class AlertStatus(str, Enum):
    """Triage lifecycle states for an individual SOC alert."""

    NEW = "New"
    ACKNOWLEDGED = "Acknowledged"
    INVESTIGATING = "Investigating"
    RESOLVED = "Resolved"
    SUPPRESSED = "Suppressed"


class IncidentSeverity(str, Enum):
    """Severity tiers for escalated security incidents."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class IncidentStatus(str, Enum):
    """Six-stage SOC incident response lifecycle."""

    TRIAGE = "Triage"
    INVESTIGATION = "Investigation"
    CONTAINMENT = "Containment"
    REMEDIATION = "Remediation"
    VERIFICATION = "Verification"
    CLOSED = "Closed"


class RemediationStatus(str, Enum):
    """Governance lifecycle for Human-in-the-Loop remediation tasks."""

    PENDING = "Pending"
    APPROVED = "Approved"
    IN_PROGRESS = "In Progress"
    APPLIED = "Applied"
    VERIFICATION_PENDING = "Verification Pending"
    VERIFIED = "Verified"
    FAILED = "Failed"
    ROLLED_BACK = "Rolled Back"


class VerificationState(str, Enum):
    """Outcome of independent post-remediation security verification."""

    PASS = "PASS"
    PARTIAL = "PARTIAL"
    FAIL = "FAIL"
    UNVERIFIED = "UNVERIFIED"


class AlertRecord(BaseModel):
    """Complete SOC security alert record including ML XAI metadata and incident linkage."""

    id: str
    title: str
    severity: AlertSeverity
    affected_resource: str
    account_id: str = "123456789012"
    environment: str = "Moto Simulated Cloud"
    detection_source: str = "Rule Engine"
    category: str = "Threat Detection"
    timestamp: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    status: AlertStatus = AlertStatus.NEW
    evidence: Dict[str, Any] = Field(default_factory=dict)
    raw_event: Optional[Dict[str, Any]] = None
    rule_ref: str = ""
    trigger_reason: str = ""
    related_finding_id: Optional[str] = None
    risk_score: int = 75
    ml_anomaly_score: Optional[float] = None
    ml_explanation: Optional[Dict[str, Any]] = None
    triggered_by: Optional[str] = None
    principal_id: Optional[str] = None
    attack_path_id: Optional[str] = None
    incident_id: Optional[str] = None
    incident_status: Optional[str] = None
    assigned_analyst: Optional[str] = None
    timeline: List[Dict[str, Any]] = Field(default_factory=list)


class IncidentRecord(BaseModel):
    """Complete 6-stage SOC incident response record with containment and closure evidence."""

    id: str
    title: str
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.TRIAGE
    created_at: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    lead_responder: str = "Security Operations Team"
    description: str = ""
    summary: str = ""
    investigation_notes: List[Dict[str, Any]] = Field(default_factory=list)
    affected_assets: List[str] = Field(default_factory=list)
    linked_alert_ids: List[str] = Field(default_factory=list)
    linked_finding_ids: List[str] = Field(default_factory=list)
    linked_remediation_ids: List[str] = Field(default_factory=list)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)
    containment_evidence: Optional[Dict[str, Any]] = None
    closure_reason: Optional[str] = None
    escalation_evidence: Optional[Dict[str, Any]] = None
    detection_source: str = ""
    mitre_technique: str = ""
    region: str = ""
    account_id: str = ""


class RemediationTask(BaseModel):
    """Human-approved remediation task with before/after config diffs and verification state."""

    id: str
    related_finding_id: Optional[str] = None
    related_alert_id: Optional[str] = None
    related_incident_id: Optional[str] = None
    affected_resource: str
    severity: str = "High"
    title: str
    recommended_action: str
    technical_explanation: str = ""
    why_it_matters: str = ""
    proposed_change: Dict[str, Any] = Field(default_factory=dict)
    operational_impact: str = "Low risk to active operations in isolated sandbox."
    rollback_plan: str = "Revert to prior resource configuration and verify state."
    assigned_owner: str = "SOC Automation / Operator"
    status: RemediationStatus = RemediationStatus.PENDING
    verification_state: VerificationState = VerificationState.UNVERIFIED
    verification_evidence: Dict[str, Any] = Field(default_factory=dict)
    before_config: Optional[Any] = None
    after_config: Optional[Any] = None
    before_attack_paths_count: int = 0
    after_attack_paths_count: int = 0
    scenario_id: Optional[str] = None
    run_id: Optional[str] = None
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    applied_at: Optional[str] = None
    verified_at: Optional[str] = None
