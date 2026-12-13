"""
File: backend/graph/escalation.py

Purpose:
Discovers multi-hop IAM privilege escalation and sensitive-data access paths using
NetworkX simple-path enumeration and deterministic policy classification.

Why this file is used:
Flat IAM policy checks miss chained escalation attacks (e.g., `intern-dev -> dev-role
-> cicd-deployer -> admin-role -> student-records-demo`). This module finds every
simple directed path up to a hop cutoff, scores its risk, generates a step-by-step
plain-English narrative, and classifies it as CONFIRMED, POTENTIAL, or BLOCKED.

Project module:
Backend IAM Capability Graph Layer (`backend.graph`)

Interactions with other modules:
- `backend/graph/iam_graph.py`: Provides the directed graph (`IAMCapabilityGraph`), `NodeType`, and `EdgeType`.
- `backend/graph/policy_evaluator.py`: Calls `PolicyEvaluator.classify_path` on each candidate path.
- `backend/graph/api.py`: Exposes `/api/graph/paths/<principal_id>` and `/api/graph/all-paths`.
- `backend/scenarios/session.py`: Calls `find_escalation_paths` when analyzing isolated lab scenarios.
"""

# Standard library imports for logging and typing annotations.
import logging
from typing import Any, Dict, List, Optional, Set, Union

# Third-party NetworkX import for bounded simple-path traversal (`nx.all_simple_paths`).
import networkx as nx

# Internal ThreatGuard IAM graph definitions.
from backend.graph.iam_graph import EdgeType, IAMCapabilityGraph, NodeType

logger = logging.getLogger("threatguard.graph.escalation")

# Mapping from graph edge relationship types to MITRE ATT&CK Cloud Matrix techniques.
ESCALATION_MITRE: Dict[str, Dict[str, str]] = {
    "AssumesRole": {
        "id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Privilege Escalation, Defense Evasion",
        "description": "Principal assumes an existing IAM role with broader permissions.",
    },
    "PassRole": {
        "id": "T1548.005",
        "name": "Abuse Elevation Control Mechanism: Temporary Elevated Cloud Privileges",
        "tactic": "Privilege Escalation",
        "description": (
            "Principal passes an elevated role to a compute resource (EC2, Lambda) "
            "to execute code with that role's permissions."
        ),
    },
    "CanEscalateTo": {
        "id": "T1098",
        "name": "Account Manipulation: Additional Cloud Credentials",
        "tactic": "Persistence, Privilege Escalation",
        "description": "Principal modifies IAM policies or attaches administrative policies.",
    },
    "CanAccessResource": {
        "id": "T1530",
        "name": "Data from Cloud Storage Object",
        "tactic": "Collection",
        "description": "Principal accesses or modifies confidential cloud storage.",
    },
}


class AttackPath:
    """Represents a discovered multi-hop privilege escalation or data-access path."""

    def __init__(
        self,
        source_id: str,
        target_id: str,
        nodes: List[str],
        edges: List[Dict[str, Any]],
        is_admin_escalation: bool = False,
        reaches_sensitive_data: bool = False,
        classification: Optional[Any] = None,
        classification_reason: Optional[str] = None,
        hop_evaluations: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """
        Store path nodes, edges, impact flags, and PolicyEvaluator classification results.

        Args:
            source_id: Starting IAM principal node ID.
            target_id: Ending admin role or sensitive resource node ID.
            nodes: Ordered list of node IDs from source to target.
            edges: Ordered list of edge attribute dicts along the path.
            is_admin_escalation: True if any node on the path has `is_admin=True`.
            reaches_sensitive_data: True if any node on the path has `is_sensitive=True`.
            classification: `PathClassification` (CONFIRMED, POTENTIAL, BLOCKED, UNVERIFIED).
            classification_reason: Plain-English explanation of the path classification.
            hop_evaluations: Per-hop verification records from `PolicyEvaluator`.
        """
        self.source_id = source_id
        self.target_id = target_id
        self.nodes = nodes
        self.edges = edges
        self.is_admin_escalation = is_admin_escalation
        self.reaches_sensitive_data = reaches_sensitive_data
        self.hop_count = max(0, len(nodes) - 1)
        self.classification = classification or "CONFIRMED"
        self.classification_reason = (
            classification_reason or "All path transitions verified."
        )
        self.hop_evaluations = hop_evaluations or []

    def to_dict(self) -> Dict[str, Any]:
        """
        Serialize this attack path into a JSON-ready dictionary for APIs and the UI.

        Why risk_score decreases with hop_count:
        Shorter attack paths require fewer steps and fewer assumptions, so they carry
        higher immediate exploitation risk (base 90 for admin, 75 for sensitive data,
        minus 4 points per hop).
        """
        base_points = (
            90
            if self.is_admin_escalation
            else (75 if self.reaches_sensitive_data else 50)
        )
        hop_penalty = min(20, self.hop_count * 4)
        risk_score = max(10, base_points - hop_penalty)

        cls_val = (
            self.classification.value
            if hasattr(self.classification, "value")
            else str(self.classification)
        )

        steps = []
        for i, edge in enumerate(self.edges):
            u = self.nodes[i]
            v = self.nodes[i + 1]
            rel = edge.get("relationship", "RelatesTo")
            mitre_info = ESCALATION_MITRE.get(
                rel,
                {
                    "id": "T1078",
                    "name": "Valid Accounts",
                    "tactic": "Privilege Escalation",
                    "description": "Lateral or elevated capability transition.",
                },
            )
            steps.append(
                {
                    "step": i + 1,
                    "source": u,
                    "target": v,
                    "relationship": rel,
                    "actions": edge.get("actions", []),
                    "evidence": edge.get("evidence", {}),
                    "mitre": mitre_info,
                }
            )

        return {
            "source": self.source_id,
            "target": self.target_id,
            "hops": self.hop_count,
            "nodes": self.nodes,
            "is_admin_escalation": self.is_admin_escalation,
            "reaches_sensitive_data": self.reaches_sensitive_data,
            "classification": cls_val,
            "classification_reason": self.classification_reason,
            "hop_evaluations": self.hop_evaluations,
            "risk_score": risk_score,
            "severity": (
                "Critical"
                if (self.is_admin_escalation or self.reaches_sensitive_data)
                else "High"
            ),
            "steps": steps,
            "narrative": self.generate_narrative(),
        }

    def generate_narrative(self) -> str:
        """Build a plain-English step-by-step explanation of how this attack path works."""
        if not self.edges:
            return f"Identity {self.source_id} has direct access."

        parts = [
            f"Attack Path from {self.source_id} to {self.target_id} ({self.hop_count} hops):"
        ]
        for i, edge in enumerate(self.edges):
            u = self.nodes[i]
            v = self.nodes[i + 1]
            rel = edge.get("relationship", "")
            actions = edge.get("actions", [])
            act_str = f" via {', '.join(actions[:3])}" if actions else ""

            if rel == EdgeType.ASSUMES_ROLE.value:
                parts.append(f"  Step {i + 1}: {u} assumes role {v}{act_str}.")
            elif rel == EdgeType.PASS_ROLE.value:
                parts.append(
                    f"  Step {i + 1}: {u} passes role {v} to compute resources "
                    "to execute with elevated rights."
                )
            elif rel == EdgeType.CAN_ESCALATE.value:
                parts.append(
                    f"  Step {i + 1}: {u} escalates privileges to {v}{act_str}."
                )
            elif rel == EdgeType.CAN_ACCESS.value:
                parts.append(
                    f"  Step {i + 1}: {u} accesses target resource {v}{act_str}."
                )
            elif rel == EdgeType.HAS_POLICY.value:
                parts.append(f"  Step {i + 1}: {u} possesses attached policy {v}.")
            else:
                parts.append(f"  Step {i + 1}: {u} transitions to {v} ({rel}).")

        if self.is_admin_escalation:
            parts.append(
                "Impact: Grants full administrative control over the cloud environment."
            )
        elif self.reaches_sensitive_data:
            parts.append(
                "Impact: Exposes confidential data or audit logs to unauthorized access."
            )

        return "\n".join(parts)


def find_escalation_paths(
    graph_engine: IAMCapabilityGraph,
    source_id: str,
    target_id: Optional[str] = None,
    target_admin_only: bool = False,
    cutoff: int = 5,
) -> List[Dict[str, Any]]:
    """
    Discover and classify all simple directed escalation paths from `source_id`.

    Why `nx.all_simple_paths(..., cutoff=cutoff)` is used:
    Simple paths never revisit a node (avoiding cycles), and the `cutoff` hop limit
    prevents combinatorial explosion on large IAM graphs. Each discovered path is then
    validated by `PolicyEvaluator.classify_path` for explicit Deny, trust, and MFA rules.

    Args:
        graph_engine: `IAMCapabilityGraph` instance.
        source_id: Starting principal node ID (e.g., `"user/intern-dev"`).
        target_id: Optional specific target node; if None, targets all admin and sensitive nodes.
        target_admin_only: If True, restrict targets to nodes with `is_admin=True`.
        cutoff: Maximum hop depth allowed during traversal.

    Returns:
        Sorted list of serialized `AttackPath` dictionaries.
    """
    g = graph_engine.graph
    if not g.has_node(source_id):
        logger.warning("Source node %s not found in graph.", source_id)
        return []

    # Collect target nodes (either explicit target or all admin/sensitive nodes).
    targets: Set[str] = set()
    if target_id:
        if g.has_node(target_id):
            targets.add(target_id)
    else:
        for n, data in g.nodes(data=True):
            if n == source_id:
                continue
            is_adm = data.get("is_admin", False)
            is_sens = data.get("is_sensitive", False)
            if target_admin_only:
                if is_adm:
                    targets.add(n)
            else:
                if is_adm or is_sens:
                    targets.add(n)

    from backend.graph.policy_evaluator import PolicyEvaluator
    from backend.scenarios.models import PathClassification

    discovered_paths: List[AttackPath] = []

    for tgt in targets:
        try:
            # Enumerate all cycle-free directed paths up to `cutoff` hops.
            paths = list(
                nx.all_simple_paths(g, source=source_id, target=tgt, cutoff=cutoff)
            )
            for p in paths:
                # Collect edge metadata along the hop sequence.
                edge_metadata: List[Dict[str, Any]] = []
                for i in range(len(p) - 1):
                    u = p[i]
                    v = p[i + 1]
                    e_data = dict(g[u][v]) if g.has_edge(u, v) else {}
                    edge_metadata.append(e_data)

                tgt_data = g.nodes[tgt]
                is_adm = tgt_data.get("is_admin", False) or any(
                    g.nodes[node].get("is_admin", False) for node in p
                )
                is_sens = tgt_data.get("is_sensitive", False) or any(
                    g.nodes[node].get("is_sensitive", False) for node in p
                )

                # Deterministic IAM Policy & Condition Evaluation.
                p_cls, p_reason, p_hops = PolicyEvaluator.classify_path(graph_engine, p)

                attack_path = AttackPath(
                    source_id=source_id,
                    target_id=tgt,
                    nodes=p,
                    edges=edge_metadata,
                    is_admin_escalation=is_adm,
                    reaches_sensitive_data=is_sens,
                    classification=p_cls,
                    classification_reason=p_reason,
                    hop_evaluations=p_hops,
                )
                discovered_paths.append(attack_path)

        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue

    # Sort paths: CONFIRMED first, then POTENTIAL, UNVERIFIED, BLOCKED; then admin, sensitive, shortest hops.
    cls_priority = {
        "CONFIRMED": 0,
        "POTENTIAL": 1,
        "UNVERIFIED": 2,
        "BLOCKED": 3,
        "THEORETICAL": 3,
    }
    discovered_paths.sort(
        key=lambda ap: (
            cls_priority.get(
                str(ap.classification).upper().replace("PATHCLASSIFICATION.", ""),
                4,
            ),
            0 if ap.is_admin_escalation else 1,
            0 if ap.reaches_sensitive_data else 1,
            ap.hop_count,
        )
    )

    return [ap.to_dict() for ap in discovered_paths]


def find_all_escalation_paths(
    graph_engine: IAMCapabilityGraph,
    cutoff: int = 5,
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Scan every IAM User and Role node in the graph for privilege escalation paths.

    Args:
        graph_engine: `IAMCapabilityGraph` instance.
        cutoff: Maximum hop count per path.

    Returns:
        Dictionary mapping `{principal_id: [AttackPath dict, ...]}` for principals with paths.
    """
    results: Dict[str, List[Dict[str, Any]]] = {}
    g = graph_engine.graph

    for n_id, data in g.nodes(data=True):
        cat = data.get("category")
        if cat in (NodeType.USER, NodeType.ROLE):
            paths = find_escalation_paths(
                graph_engine=graph_engine,
                source_id=n_id,
                target_admin_only=False,
                cutoff=cutoff,
            )
            if paths:
                results[n_id] = paths

    return results
