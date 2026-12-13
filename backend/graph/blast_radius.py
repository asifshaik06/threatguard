"""
File: backend/graph/blast_radius.py

Purpose:
Calculates the transitive attack blast radius for any compromised IAM principal
or cloud resource in the NetworkX capability graph.

Why this file is used:
When an IAM user or role is compromised, security teams must know not only what
that identity owns directly, but everything reachable across multi-hop role
assumptions and PassRole chains (`nx.descendants`).

Project module:
Backend IAM Capability Graph Layer (`backend.graph`)

Interactions with other modules:
- `backend/graph/iam_graph.py`: Reads the NetworkX `DiGraph` and `NodeType` enums.
- `backend/graph/api.py`: Exposes blast-radius reports via `GET /api/graph/blast-radius/<target_id>`.
- `backend/telemetry.py`: Incorporates blast-radius score into `/api/finding/<k>` composite risk.
- `backend/scenarios/session.py`: Computes initial and post-remediation blast radius for lab runs.
"""

# Standard library imports for logging and typing.
import logging
from typing import Any, Dict, List, Optional, Set

# Third-party NetworkX import for fast directed graph reachability (`nx.descendants`, `nx.shortest_path_length`).
import networkx as nx

# Internal ThreatGuard IAM graph schema.
from backend.graph.iam_graph import EdgeType, IAMCapabilityGraph, NodeType

logger = logging.getLogger("threatguard.graph.blast_radius")


class BlastRadiusReport:
    """Data container holding blast-radius metrics, risk score, and mitigations for a node."""

    def __init__(
        self,
        target_id: str,
        total_reachable_nodes: int,
        reachable_principals: List[str],
        reachable_resources: List[str],
        sensitive_resources_exposed: List[str],
        admin_reachable: bool,
        max_propagation_depth: int,
        score: float,
        severity: str,
        recommendations: List[str],
    ) -> None:
        """Store computed reachability and scoring results for serialization."""
        self.target_id = target_id
        self.total_reachable_nodes = total_reachable_nodes
        self.reachable_principals = reachable_principals
        self.reachable_resources = reachable_resources
        self.sensitive_resources_exposed = sensitive_resources_exposed
        self.admin_reachable = admin_reachable
        self.max_propagation_depth = max_propagation_depth
        self.score = score
        self.severity = severity
        self.recommendations = recommendations

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the blast-radius report and plain-English summary into JSON format."""
        return {
            "target_id": self.target_id,
            "score": round(self.score, 1),
            "severity": self.severity,
            "admin_reachable": self.admin_reachable,
            "max_propagation_depth": self.max_propagation_depth,
            "total_reachable_nodes": self.total_reachable_nodes,
            "reachable_principals": self.reachable_principals,
            "reachable_resources": self.reachable_resources,
            "sensitive_resources_exposed": self.sensitive_resources_exposed,
            "recommendations": self.recommendations,
            "summary": (
                f"Compromise of {self.target_id} exposes {len(self.reachable_resources)} resources "
                f"({len(self.sensitive_resources_exposed)} sensitive) and "
                f"{len(self.reachable_principals)} identities with a max propagation depth of "
                f"{self.max_propagation_depth} hops. "
                f"{'Administrative control is reachable.' if self.admin_reachable else 'Administrative control is not directly reachable.'}"
            ),
        }


def calculate_blast_radius(
    graph_engine: IAMCapabilityGraph,
    principal_or_resource_id: str,
) -> BlastRadiusReport:
    """
    Compute transitive attack blast radius from a specified IAM node or cloud resource.

    How the 0-100 risk score is calculated:
    - Up to 45 pts: Administrative role/principal reachable.
    - Up to 30 pts: Sensitive resources (e.g., student PII buckets, audit buckets) exposed (15 pts each).
    - Up to 15 pts: Lateral-movement principals reachable (5 pts each).
    - Up to 10 pts: Total reachable cloud resources (3 pts each).

    Args:
        graph_engine: `IAMCapabilityGraph` instance containing the NetworkX `DiGraph`.
        principal_or_resource_id: Starting node ID (e.g., `"user/intern-dev"`).

    Returns:
        `BlastRadiusReport` summarizing reachable nodes, max hop depth, severity, and fixes.
    """
    g = graph_engine.graph
    if not g.has_node(principal_or_resource_id):
        logger.warning(
            "Node %s not in graph for blast radius calculation.",
            principal_or_resource_id,
        )
        return BlastRadiusReport(
            target_id=principal_or_resource_id,
            total_reachable_nodes=0,
            reachable_principals=[],
            reachable_resources=[],
            sensitive_resources_exposed=[],
            admin_reachable=False,
            max_propagation_depth=0,
            score=0.0,
            severity="Low",
            recommendations=["Verify entity exists in IAM inventory."],
        )

    # Compute all nodes reachable along directed capability edges using NetworkX BFS/DFS traversal.
    try:
        descendants = nx.descendants(g, principal_or_resource_id)
    except Exception as exc:
        logger.error(
            "Error calculating descendants for %s: %s",
            principal_or_resource_id,
            exc,
        )
        descendants = set()

    reachable_nodes = descendants | {principal_or_resource_id}

    reachable_principals: List[str] = []
    reachable_resources: List[str] = []
    sensitive_resources: List[str] = []
    admin_reachable: bool = False
    max_depth: int = 0

    for node_id in reachable_nodes:
        data = g.nodes[node_id]
        cat = data.get("category")
        is_adm = data.get("is_admin", False)
        is_sens = data.get("is_sensitive", False)

        if is_adm:
            admin_reachable = True

        if cat in (NodeType.USER, NodeType.ROLE, NodeType.GROUP):
            if node_id != principal_or_resource_id:
                reachable_principals.append(node_id)
        elif cat in (NodeType.S3, NodeType.EC2, NodeType.KMS):
            reachable_resources.append(node_id)
            if is_sens:
                sensitive_resources.append(node_id)

        # Measure shortest-path hop depth from compromised root to this reachable node.
        if node_id != principal_or_resource_id:
            try:
                path_len = nx.shortest_path_length(
                    g,
                    principal_or_resource_id,
                    node_id,
                )
                if path_len > max_depth:
                    max_depth = path_len
            except nx.NetworkXNoPath:
                pass

    # Quantitative blast-radius score (clamped to 5.0 - 100.0).
    score: float = 0.0

    # 1. Admin escalation exposure: up to 45 points.
    if admin_reachable:
        score += 45.0
    elif any("admin" in p.lower() for p in reachable_principals):
        score += 30.0

    # 2. Sensitive resource exposure: up to 30 points.
    sens_count = len(sensitive_resources)
    score += min(30.0, sens_count * 15.0)

    # 3. Lateral movement capability: up to 15 points.
    princ_count = len(reachable_principals)
    score += min(15.0, princ_count * 5.0)

    # 4. Total reachable resources: up to 10 points.
    res_count = len(reachable_resources)
    score += min(10.0, res_count * 3.0)

    score = min(100.0, max(5.0, score))

    # Severity classification based on score and administrative reachability.
    if score >= 75.0 or admin_reachable:
        severity = "Critical"
    elif score >= 50.0:
        severity = "High"
    elif score >= 25.0:
        severity = "Medium"
    else:
        severity = "Low"

    # Generate actionable remediation recommendations tailored to discovered exposures.
    recommendations: List[str] = []
    if admin_reachable:
        recommendations.append(
            "Immediately revoke privilege-escalation trust policies leading to AdministratorAccess."
        )
    if sensitive_resources:
        recommendations.append(
            f"Restrict IAM permissions to sensitive resources: {', '.join(sensitive_resources)}."
        )
    if reachable_principals:
        recommendations.append(
            "Apply Service Control Policies (SCPs) and permission boundaries to limit role assumption."
        )
    if max_depth > 1:
        recommendations.append(
            f"Break multi-hop lateral movement chains ({max_depth} hops identified)."
        )

    return BlastRadiusReport(
        target_id=principal_or_resource_id,
        total_reachable_nodes=len(reachable_nodes),
        reachable_principals=sorted(reachable_principals),
        reachable_resources=sorted(reachable_resources),
        sensitive_resources_exposed=sorted(sensitive_resources),
        admin_reachable=admin_reachable,
        max_propagation_depth=max_depth,
        score=score,
        severity=severity,
        recommendations=recommendations,
    )
