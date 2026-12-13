"""
File: backend/scenarios/models.py

Purpose:
Defines Pydantic data models and enumerations for the ThreatGuard IAM Attack Simulation Lab.

Why this file is used:
Both the 12 predefined lab scenarios and user-submitted custom scenarios must follow
one validated schema so `ScenarioSessionManager`, `PolicyEvaluator`, and the frontend
builder always agree on identity, policy, resource, finding, and run-state fields.

Project module:
Backend Attack Simulation Lab Layer (`backend.scenarios`)

Interactions with other modules:
- `backend/scenarios/definitions.py`: Uses these schemas to declare the 12 predefined scenarios.
- `backend/scenarios/session.py`: Instantiates `ScenarioRun` and `ScenarioFinding` objects.
- `backend/scenarios/api.py`: Validates custom scenarios and policy statements via Pydantic.
- `backend/graph/policy_evaluator.py`: Uses `PathClassification` and `StatementSpec`.
"""

# Standard library imports for enums, timestamps, and typing annotations.
from enum import Enum
import time
from typing import Any, Dict, List, Literal, Optional

# Third-party Pydantic import for schema validation and JSON serialization.
from pydantic import BaseModel, Field


class ScenarioCategory(str, Enum):
    """High-level domain classification for simulation lab scenarios."""

    PRIVILEGE_ESCALATION = "Privilege Escalation"
    RESOURCE_EXPOSURE = "Resource Exposure"
    LATERAL_MOVEMENT = "Identity & Lateral Movement"
    CUSTOM = "Custom Scenario"


class ScenarioDifficulty(str, Enum):
    """Difficulty tier displayed in the Simulation Lab catalog."""

    BEGINNER = "Beginner"
    INTERMEDIATE = "Intermediate"
    ADVANCED = "Advanced"


class PathClassification(str, Enum):
    """Confidence classification assigned by `PolicyEvaluator.classify_path`."""

    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    BLOCKED = "BLOCKED"
    UNVERIFIED = "UNVERIFIED"
    THEORETICAL = "BLOCKED"

    @classmethod
    def _missing_(cls, value: object) -> Any:
        """Support case-insensitive lookup and legacy 'THEORETICAL' alias mapping to BLOCKED."""
        if isinstance(value, str):
            val_upper = value.upper()
            if val_upper in ("THEORETICAL", "BLOCKED"):
                return cls.BLOCKED
            for member in cls:
                if member.value == val_upper:
                    return member
        return super()._missing_(value)

    def __hash__(self) -> int:
        """Hash enum member consistently by uppercase value."""
        return hash(self.value.upper())

    def __eq__(self, other: Any) -> bool:
        """Allow case-insensitive string equality and THEORETICAL/BLOCKED equivalence."""
        if isinstance(other, str):
            val_upper = self.value.upper()
            oth_upper = other.upper()
            if val_upper == oth_upper:
                return True
            if val_upper == "BLOCKED" and oth_upper in ("THEORETICAL", "BLOCKED"):
                return True
        return super().__eq__(other)


class RunStatus(str, Enum):
    """Lifecycle status of an isolated scenario execution run."""

    INITIALIZED = "initialized"
    ANALYZED = "analyzed"
    REMEDIATED = "remediated"
    VERIFIED = "verified"
    RESET = "reset"


class StatementSpec(BaseModel):
    """Declarative specification for a single AWS IAM policy statement."""

    sid: Optional[str] = None
    effect: Literal["Allow", "Deny"] = "Allow"
    actions: List[str] = Field(default_factory=list)
    resources: List[str] = Field(default_factory=lambda: ["*"])
    conditions: Dict[str, Any] = Field(default_factory=dict)
    principals: Dict[str, Any] = Field(default_factory=dict)

    def to_iam_dict(self) -> Dict[str, Any]:
        """Convert this Pydantic statement into standard AWS IAM JSON dictionary format."""
        stmt: Dict[str, Any] = {
            "Effect": self.effect,
            "Action": (
                self.actions
                if len(self.actions) > 1
                else (self.actions[0] if self.actions else "*")
            ),
            "Resource": (
                self.resources
                if len(self.resources) > 1
                else (self.resources[0] if self.resources else "*")
            ),
        }
        if self.sid:
            stmt["Sid"] = self.sid
        if self.conditions:
            stmt["Condition"] = self.conditions
        if self.principals:
            stmt["Principal"] = self.principals
        return stmt


class PolicySpec(BaseModel):
    """Declarative specification of an AWS IAM managed or inline policy."""

    id: str
    name: str
    arn: Optional[str] = None
    is_managed: bool = True
    statements: List[StatementSpec] = Field(default_factory=list)

    def to_iam_document(self) -> Dict[str, Any]:
        """Convert this policy into a standard AWS IAM Policy Document (`Version: 2012-10-17`)."""
        return {
            "Version": "2012-10-17",
            "Statement": [s.to_iam_dict() for s in self.statements],
        }


class IdentitySpec(BaseModel):
    """Declarative specification of an IAM principal (User, Role, or Group)."""

    id: str
    name: str
    type: Literal["user", "role", "group"] = "user"
    arn: str
    attached_policies: List[str] = Field(default_factory=list)
    inline_policies: List[PolicySpec] = Field(default_factory=list)
    trust_policy: Optional[List[StatementSpec]] = None
    is_admin: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ResourceSpec(BaseModel):
    """Declarative specification of a target AWS resource (S3 bucket, EC2 instance, KMS key)."""

    id: str
    name: str
    type: Literal["s3", "ec2", "kms"] = "s3"
    arn: str
    is_sensitive: bool = False
    resource_policy: Optional[List[StatementSpec]] = None
    configuration: Dict[str, Any] = Field(default_factory=dict)


class RelationshipSpec(BaseModel):
    """Directed capability or trust edge connecting two nodes in a scenario graph."""

    source_id: str
    target_id: str
    relationship: str
    actions: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)


class ScenarioFinding(BaseModel):
    """Evidence-backed security finding produced dynamically during scenario analysis."""

    finding_id: str
    title: str
    severity: Literal["Critical", "High", "Medium", "Low"]
    category: str
    description: str
    remediation_advice: str
    affected_resources: List[str] = Field(default_factory=list)
    attack_path_id: Optional[str] = None
    mitre_attack: Optional[str] = None
    detected_at: str = Field(default_factory=lambda: time.strftime("%H:%M:%S"))


class ScenarioDefinition(BaseModel):
    """Complete declarative blueprint for a predefined or custom attack scenario."""

    id: str
    name: str
    description: str
    category: ScenarioCategory
    difficulty: ScenarioDifficulty
    learning_objective: str
    mitre_attack: List[str] = Field(default_factory=list)
    identities: List[IdentitySpec] = Field(default_factory=list)
    resources: List[ResourceSpec] = Field(default_factory=list)
    policies: List[PolicySpec] = Field(default_factory=list)
    relationships: List[RelationshipSpec] = Field(default_factory=list)
    expected_findings: List[str] = Field(default_factory=list)
    expected_remediation: Dict[str, Any] = Field(default_factory=dict)
    verification_criteria: str = ""
    is_predefined: bool = True


class ScenarioRun(BaseModel):
    """Runtime execution state for one isolated scenario simulation instance."""

    run_id: str
    scenario_id: str
    scenario_name: str
    status: RunStatus = RunStatus.INITIALIZED
    created_at: str = Field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    owner_session_id: Optional[str] = Field(default=None, exclude=True)
    definition: ScenarioDefinition
    findings: List[ScenarioFinding] = Field(default_factory=list)
    paths: List[Dict[str, Any]] = Field(default_factory=list)
    blast_radius: Dict[str, Any] = Field(default_factory=dict)
    remediation_applied: Optional[Dict[str, Any]] = None
    verification_result: Optional[Dict[str, Any]] = None
