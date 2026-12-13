"""
File: backend/scenarios/session.py

Purpose:
Manages isolated attack-simulation runs (`ScenarioRun`) and their dedicated
`IAMCapabilityGraph` instances in memory with thread-safe synchronization.

Why this file is used:
Launching or remediating a simulation scenario must never corrupt ThreatGuard's
main live/Moto IAM graph or interfere with other concurrent runs. Each run gets
its own independent graph instance, pathfinding pass, blast-radius report, and
reset capability.

Project module:
Backend Attack Simulation Lab Layer (`backend.scenarios`)

Interactions with other modules:
- `app.py`: Passes the singleton `scenario_session_manager` to `register_scenarios_api`.
- `backend/scenarios/api.py`: Calls `create_run`, `get_run`, `get_graph`, `analyze_run`, and `reset_run`.
- `backend/scenarios/remediation.py`: Mutates a run's isolated graph and invokes `analyze_run`.
- `backend/graph/*`: Uses `IAMCapabilityGraph`, `find_escalation_paths`, `calculate_blast_radius`, and `PolicyEvaluator`.
"""

# Standard library imports for logging, reentrant thread safety, timestamps, typing, and UUIDs.
import logging
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

# Internal ThreatGuard graph engine and scenario Pydantic models.
from backend.graph.blast_radius import calculate_blast_radius
from backend.graph.escalation import find_escalation_paths
from backend.graph.iam_graph import EdgeType, IAMCapabilityGraph, NodeType
from backend.scenarios.models import (
    PathClassification,
    RunStatus,
    ScenarioDefinition,
    ScenarioFinding,
    ScenarioRun,
)

logger = logging.getLogger("threatguard.scenarios.session")


class ScenarioSessionManager:
    """Thread-safe registry managing isolated scenario execution runs and graphs."""

    def __init__(self) -> None:
        """Initialize run and graph dictionaries protected by a reentrant lock."""
        self._runs: Dict[str, ScenarioRun] = {}
        self._graphs: Dict[str, IAMCapabilityGraph] = {}
        self._lock = threading.RLock()

    def create_run(
        self,
        definition: ScenarioDefinition,
        owner_session_id: Optional[str] = None,
    ) -> ScenarioRun:
        """
        Create a new isolated scenario run, build its graph, and perform initial analysis.

        Args:
            definition: Predefined or custom `ScenarioDefinition` blueprint.
            owner_session_id: Optional session ID scoping demo visitor access.

        Returns:
            Analyzed `ScenarioRun` instance with `paths`, `blast_radius`, and `findings`.
        """
        with self._lock:
            run_id = f"run-{definition.id}-{uuid.uuid4().hex[:8]}"

            # 1. Build an isolated IAMCapabilityGraph from the scenario blueprint.
            graph = IAMCapabilityGraph()
            self._populate_graph_from_definition(graph, definition)

            # 2. Register graph and run model under lock.
            self._graphs[run_id] = graph
            run = ScenarioRun(
                run_id=run_id,
                scenario_id=definition.id,
                scenario_name=definition.name,
                status=RunStatus.INITIALIZED,
                owner_session_id=owner_session_id,
                definition=definition,
            )
            self._runs[run_id] = run

            # 3. Execute initial pathfinding, blast-radius, and finding synthesis.
            return self._analyze_run_internal(run_id)

    def get_run(self, run_id: str) -> Optional[ScenarioRun]:
        """Retrieve a `ScenarioRun` by ID, or None if missing."""
        with self._lock:
            return self._runs.get(run_id)

    def get_graph(self, run_id: str) -> Optional[IAMCapabilityGraph]:
        """Retrieve the isolated `IAMCapabilityGraph` associated with `run_id`."""
        with self._lock:
            return self._graphs.get(run_id)

    def list_runs(self, owner_session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return lightweight summary metadata for active scenario runs (optionally filtered by owner)."""
        with self._lock:
            return [
                {
                    "run_id": r.run_id,
                    "scenario_id": r.scenario_id,
                    "scenario_name": r.scenario_name,
                    "status": r.status.value,
                    "created_at": r.created_at,
                    "finding_count": len(r.findings),
                    "path_count": len(r.paths),
                    "remediated": r.remediation_applied is not None,
                }
                for r in self._runs.values()
                if owner_session_id is None or r.owner_session_id == owner_session_id
            ]

    def analyze_run(
        self,
        run_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> ScenarioRun:
        """Re-analyze a run's current graph state (e.g., after remediation or context change)."""
        with self._lock:
            if run_id not in self._runs:
                raise ValueError(f"Scenario run '{run_id}' not found.")
            return self._analyze_run_internal(run_id, context=context)

    def reset_run(self, run_id: str) -> ScenarioRun:
        """Rebuild the run's isolated graph from its original definition and re-analyze."""
        with self._lock:
            run = self._runs.get(run_id)
            if not run:
                raise ValueError(f"Scenario run '{run_id}' not found.")

            graph = IAMCapabilityGraph()
            self._populate_graph_from_definition(graph, run.definition)
            self._graphs[run_id] = graph

            run.status = RunStatus.RESET
            run.remediation_applied = None
            run.verification_result = None

            return self._analyze_run_internal(run_id)

    def delete_run(self, run_id: str) -> bool:
        """Delete a scenario run and free its isolated graph from memory."""
        with self._lock:
            run_existed = run_id in self._runs
            self._runs.pop(run_id, None)
            self._graphs.pop(run_id, None)
            return run_existed

    # ---- Internal Execution Helpers ----

    def _populate_graph_from_definition(
        self,
        graph: IAMCapabilityGraph,
        definition: ScenarioDefinition,
    ) -> None:
        """Translate identities, resources, policies, and relationships into NetworkX nodes/edges."""
        graph.clear()

        # 1. Add IAM identities (Users, Roles, Groups).
        for ident in definition.identities:
            evidence = dict(ident.metadata)
            if ident.trust_policy:
                evidence["trust_policy"] = [
                    s.to_iam_dict() for s in ident.trust_policy
                ]
            if ident.inline_policies:
                evidence["inline_policies"] = [
                    p.to_iam_document() for p in ident.inline_policies
                ]

            p_type = NodeType.USER
            if ident.type == "role":
                p_type = NodeType.ROLE
            elif ident.type == "group":
                p_type = NodeType.GROUP

            graph.add_principal(
                node_id=ident.id,
                name=ident.name,
                principal_type=p_type,
                is_admin=ident.is_admin,
                policies=ident.attached_policies,
                arn=ident.arn,
                evidence=evidence,
            )

        # 2. Add target AWS resources (S3, EC2, KMS).
        for res in definition.resources:
            r_type = NodeType.S3
            if res.type == "ec2":
                r_type = NodeType.EC2
            elif res.type == "kms":
                r_type = NodeType.KMS

            evidence = dict(res.configuration)
            if res.resource_policy:
                evidence["resource_policy"] = [
                    s.to_iam_dict() for s in res.resource_policy
                ]

            graph.add_resource(
                node_id=res.id,
                name=res.name,
                resource_type=r_type,
                is_sensitive=res.is_sensitive,
                arn=res.arn,
                evidence=evidence,
            )

        # 3. Add IAM policies.
        for pol in definition.policies:
            graph.add_policy(
                node_id=pol.id,
                name=pol.name,
                arn=pol.arn,
                statements=[s.to_iam_dict() for s in pol.statements],
                evidence={"is_managed": pol.is_managed},
            )

        # 4. Add directed capability and trust relationships.
        for rel in definition.relationships:
            graph.add_relationship(
                source_id=rel.source_id,
                target_id=rel.target_id,
                relationship=rel.relationship,
                actions=rel.actions,
                evidence=rel.evidence,
            )

    def _analyze_run_internal(
        self,
        run_id: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> ScenarioRun:
        """Run pathfinding, PolicyEvaluator classification, blast radius, and finding synthesis."""
        from backend.graph.policy_evaluator import PolicyEvaluator

        run = self._runs[run_id]
        graph = self._graphs[run_id]
        ctx = context or {}

        # 1. Discover attack paths originating from all non-admin identities.
        discovered_paths: List[Dict[str, Any]] = []
        g = graph.graph

        source_candidates = [
            n
            for n, d in g.nodes(data=True)
            if d.get("category") in (NodeType.USER, NodeType.ROLE)
            and not d.get("is_admin", False)
        ]

        for src in source_candidates:
            paths = find_escalation_paths(graph, source_id=src, cutoff=5)
            for p in paths:
                nodes = p.get("nodes", [])
                classification, reason, hop_evals = PolicyEvaluator.classify_path(
                    graph, nodes, ctx
                )
                p["source_id"] = p.get("source", src)
                p["target_id"] = p.get("target", nodes[-1] if nodes else "")
                p["classification"] = classification.value
                p["classification_reason"] = reason
                p["hop_evaluations"] = hop_evals
                discovered_paths.append(p)

        # Deduplicate paths that share the exact same node sequence.
        seen_seqs = set()
        unique_paths = []
        for p in discovered_paths:
            seq_key = tuple(p.get("nodes", []))
            if seq_key not in seen_seqs:
                seen_seqs.add(seq_key)
                unique_paths.append(p)

        def path_sort_key(p: Dict[str, Any]) -> Tuple[int, float]:
            cls_order = {
                "CONFIRMED": 0,
                "Confirmed": 0,
                "POTENTIAL": 1,
                "Potential": 1,
                "UNVERIFIED": 2,
                "Unverified": 2,
                "BLOCKED": 3,
                "THEORETICAL": 3,
                "Theoretical": 3,
            }
            cls_rank = cls_order.get(str(p.get("classification", "BLOCKED")), 4)
            return (cls_rank, -p.get("risk_score", 0))

        unique_paths.sort(key=path_sort_key)
        run.paths = unique_paths

        # 2. Compute transitive blast radius for the primary non-admin identity.
        primary_source = source_candidates[0] if source_candidates else None
        if primary_source:
            br_report = calculate_blast_radius(graph, primary_source)
            run.blast_radius = br_report.to_dict()
        else:
            run.blast_radius = {}

        # 3. Synthesize evidence-backed findings from unblocked paths and public resources.
        findings: List[ScenarioFinding] = []
        finding_idx = 1

        for p in unique_paths:
            if str(p.get("classification", "")).upper() in ("BLOCKED", "THEORETICAL"):
                continue

            src = p.get("source_id", "")
            tgt = p.get("target_id", "")
            is_admin = p.get("is_admin_escalation", False)
            is_sens = p.get("reaches_sensitive_data", False)
            cls_val = p.get("classification", "")

            title = (
                f"{cls_val} Privilege Escalation: {src} -> {tgt}"
                if is_admin
                else f"{cls_val} Asset Access: {src} -> {tgt}"
            )
            severity = "Critical" if is_admin else ("High" if is_sens else "Medium")

            findings.append(
                ScenarioFinding(
                    finding_id=f"FIND-{run.scenario_id}-{finding_idx}",
                    title=title,
                    severity=severity,
                    category=run.definition.category.value,
                    description=p.get(
                        "narrative",
                        f"Discovered attack path with {p.get('hop_count', 0)} hops.",
                    ),
                    remediation_advice=(
                        f"Restrict IAM permissions or trust policies between {src} and {tgt} "
                        "to eliminate this vector."
                    ),
                    affected_resources=[src, tgt],
                    attack_path_id=f"{src}->{tgt}",
                    mitre_attack="T1548.005" if is_admin else "T1530",
                )
            )
            finding_idx += 1

        # Flag resources configured with direct public access/exposure.
        for n, d in g.nodes(data=True):
            ev = d.get("evidence", {})
            if ev.get("public_access", False) or ev.get("public_exposure", False):
                findings.append(
                    ScenarioFinding(
                        finding_id=f"FIND-{run.scenario_id}-{finding_idx}",
                        title=f"Public Resource Exposure: {d.get('name', n)}",
                        severity="Critical",
                        category="Resource Exposure",
                        description=(
                            f"Resource {n} is configured with public access, exposing data "
                            "to unauthenticated callers."
                        ),
                        remediation_advice=(
                            "Enable S3 Public Access Block and revoke unrestricted bucket policies."
                        ),
                        affected_resources=[n],
                        mitre_attack="T1530",
                    )
                )
                finding_idx += 1

        run.findings = findings
        if run.status not in (RunStatus.REMEDIATED, RunStatus.VERIFIED):
            run.status = RunStatus.ANALYZED

        return run


# Global singleton instance shared across the Flask server.
scenario_session_manager = ScenarioSessionManager()
