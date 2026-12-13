"""
File: backend/graph/api.py

Purpose:
Registers Flask REST API routes for the NetworkX IAM Capability Graph, privilege
escalation pathfinding, and transitive blast-radius calculation.

Why this file is used:
Separates HTTP routing and parameter normalization from the core graph algorithms so
the frontend IAM Attack Graph view (`#graph`) can query topology, highlight attack
paths, and inspect blast radius cleanly via JSON endpoints.

Project module:
Backend IAM Capability Graph Layer (`backend.graph`)

Interactions with other modules:
- `app.py`: Calls `register_graph_api(app, iam_graph, clients)`.
- `backend/graph/iam_graph.py`: Serializes the graph to ECharts format and refreshes from AWS/Moto.
- `backend/graph/escalation.py`: Runs `find_escalation_paths` and `find_all_escalation_paths`.
- `backend/graph/blast_radius.py`: Runs `calculate_blast_radius`.
- `static/views.js` & `static/charts.js`: Consume `/api/graph`, `/api/graph/all-paths`, and `/api/graph/blast-radius/<target>`.
"""

# Standard library imports for logging and static type hints.
import logging
from typing import Any, Dict, Optional

# Third-party Flask imports for HTTP route definitions and query parameter parsing.
from flask import Flask, jsonify, request

# Internal ThreatGuard graph intelligence modules.
from backend.graph.blast_radius import calculate_blast_radius
from backend.graph.escalation import find_all_escalation_paths, find_escalation_paths
from backend.graph.iam_graph import IAMCapabilityGraph, NodeType

logger = logging.getLogger("threatguard.graph.api")


def register_graph_api(
    app: Flask,
    iam_graph: IAMCapabilityGraph,
    clients: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Register all IAM capability graph, attack-path, and blast-radius REST endpoints.

    Args:
        app: Active Flask application instance.
        iam_graph: Shared `IAMCapabilityGraph` instance built at startup.
        clients: Optional dictionary of boto3 clients (`iam`, `s3`, `ec2`) for `?refresh=1`.
    """
    cli = clients or {}
    iam_client = cli.get("iam")
    s3_client = cli.get("s3")
    ec2_client = cli.get("ec2")

    @app.get("/api/graph")
    def get_graph() -> Any:
        """Return the IAM capability graph serialized for Apache ECharts force layout."""
        refresh = request.args.get("refresh", "0") == "1"
        if refresh:
            try:
                iam_graph.build_from_aws_or_moto(
                    iam_client=iam_client,
                    s3_client=s3_client,
                    ec2_client=ec2_client,
                    populate_defaults_if_empty=True,
                )
            except Exception as exc:
                logger.warning("Error refreshing graph from AWS clients: %s", exc)

        # Optional comma-separated node IDs to highlight an attack path in red.
        hl = request.args.get("highlight", "")
        highlight_path = (
            [n.strip() for n in hl.split(",") if n.strip()] if hl else None
        )

        data = iam_graph.export_echarts(highlight_path=highlight_path)
        return jsonify(data)

    @app.get("/api/graph/paths/<path:principal_id>")
    def get_paths(principal_id: str) -> Any:
        """Find multi-hop privilege escalation paths originating from `principal_id`."""
        # Normalize short principal names (e.g. 'intern-dev' -> 'user/intern-dev').
        p_id = principal_id
        if not iam_graph.graph.has_node(p_id):
            if iam_graph.graph.has_node(f"user/{p_id}"):
                p_id = f"user/{p_id}"
            elif iam_graph.graph.has_node(f"role/{p_id}"):
                p_id = f"role/{p_id}"

        target = request.args.get("target")
        admin_only = request.args.get("admin_only", "0") == "1"
        cutoff = int(request.args.get("cutoff", 5))

        paths = find_escalation_paths(
            graph_engine=iam_graph,
            source_id=p_id,
            target_id=target,
            target_admin_only=admin_only,
            cutoff=cutoff,
        )

        return jsonify(
            principal_id=p_id,
            total_paths=len(paths),
            paths=paths,
        )

    @app.get("/api/graph/all-paths")
    def get_all_paths() -> Any:
        """Discover all privilege escalation paths across every IAM User and Role node."""
        cutoff = int(request.args.get("cutoff", 4))
        all_paths = find_all_escalation_paths(iam_graph, cutoff=cutoff)
        total = sum(len(v) for v in all_paths.values())
        return jsonify(total_escalations=total, escalations=all_paths)

    @app.get("/api/graph/blast-radius/<path:target_id>")
    def get_blast_radius(target_id: str) -> Any:
        """Compute transitive lateral movement and blast radius for a compromised entity."""
        # Normalize short node IDs against known graph node prefixes.
        t_id = target_id
        if not iam_graph.graph.has_node(t_id):
            for prefix in ("user/", "role/", "s3/", "ec2/"):
                if iam_graph.graph.has_node(f"{prefix}{t_id}"):
                    t_id = f"{prefix}{t_id}"
                    break

        report = calculate_blast_radius(iam_graph, t_id)
        return jsonify(report.to_dict())

    @app.get("/api/graph/stats")
    def get_stats() -> Any:
        """Return node, edge, admin-role, and sensitive-asset counts for the graph."""
        g = iam_graph.graph
        total_nodes = g.number_of_nodes()
        total_edges = g.number_of_edges()

        users = sum(
            1 for _, d in g.nodes(data=True) if d.get("category") == NodeType.USER
        )
        roles = sum(
            1 for _, d in g.nodes(data=True) if d.get("category") == NodeType.ROLE
        )
        admin_roles = sum(1 for _, d in g.nodes(data=True) if d.get("is_admin"))
        s3_buckets = sum(
            1 for _, d in g.nodes(data=True) if d.get("category") == NodeType.S3
        )
        sensitive_s3 = sum(
            1
            for _, d in g.nodes(data=True)
            if d.get("category") == NodeType.S3 and d.get("is_sensitive")
        )
        ec2_instances = sum(
            1 for _, d in g.nodes(data=True) if d.get("category") == NodeType.EC2
        )

        return jsonify(
            total_nodes=total_nodes,
            total_edges=total_edges,
            users=users,
            roles=roles,
            admin_roles=admin_roles,
            s3_buckets=s3_buckets,
            sensitive_s3=sensitive_s3,
            ec2_instances=ec2_instances,
        )
