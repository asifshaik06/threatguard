"""
File: backend/graph/iam_graph.py

Purpose:
Models AWS IAM principals, policies, trust relationships, and cloud resources as a
directed capability graph (`networkx.DiGraph`) and exports it for Apache ECharts.

Why this file is used:
Security analysts cannot easily see multi-step lateral movement or privilege escalation
paths in raw IAM JSON documents. Representing identities as nodes and permissions/trusts
as directed edges allows graph algorithms (`escalation.py`, `blast_radius.py`) to trace
attack trajectories and highlight them interactively on the dashboard.

Project module:
Backend IAM Capability Graph Layer (`backend.graph`)

Interactions with other modules:
- `app.py`: Instantiates `iam_graph = IAMCapabilityGraph()` at startup.
- `backend/graph/escalation.py` & `backend/graph/blast_radius.py`: Traverse `self.graph`.
- `backend/graph/policy_evaluator.py`: Inspects node/edge attributes for condition & trust checks.
- `backend/graph/api.py`: Exposes `export_echarts()` via `GET /api/graph`.
- `backend/scenarios/session.py`: Creates isolated `IAMCapabilityGraph` instances per lab run.
"""

# Standard library imports for enumerations, JSON policy parsing, logging, and typing.
from enum import Enum
import json
import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# Third-party NetworkX library for directed graph modeling (`nx.DiGraph`).
import networkx as nx

logger = logging.getLogger("threatguard.graph.iam")


class NodeType(str, Enum):
    """Supported entity categories in the IAM capability graph."""

    USER = "IAMUser"
    ROLE = "IAMRole"
    GROUP = "IAMGroup"
    POLICY = "IAMPolicy"
    S3 = "S3Bucket"
    EC2 = "EC2Instance"
    KMS = "KMSKey"


class EdgeType(str, Enum):
    """Supported directed relationship and capability transition types."""

    ASSUMES_ROLE = "AssumesRole"
    HAS_POLICY = "HasPolicy"
    CAN_ACCESS = "CanAccessResource"
    MEMBER_OF = "MemberOf"
    ATTACHED_TO = "AttachedTo"
    CAN_ESCALATE = "CanEscalateTo"
    PASS_ROLE = "PassRole"


# Visual color palette and category indices mapped to Apache ECharts graph categories.
CATEGORY_COLORS: Dict[NodeType, str] = {
    NodeType.USER: "#4dabf7",
    NodeType.ROLE: "#ffa94d",
    NodeType.GROUP: "#74c0fc",
    NodeType.POLICY: "#ffd43b",
    NodeType.S3: "#69db7c",
    NodeType.EC2: "#da77f2",
    NodeType.KMS: "#20c997",
}

CATEGORY_INDEX: Dict[NodeType, int] = {
    NodeType.USER: 0,
    NodeType.ROLE: 1,
    NodeType.GROUP: 2,
    NodeType.POLICY: 3,
    NodeType.S3: 4,
    NodeType.EC2: 5,
    NodeType.KMS: 6,
}

# IAM API actions known to enable privilege escalation when unconstrained.
CRITICAL_ESCALATION_ACTIONS: Set[str] = {
    "iam:createaccesskey",
    "iam:createkey",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:passrole",
    "sts:assumerole",
}

# Default edge colors per relationship type for ECharts rendering.
RELATIONSHIP_COLORS: Dict[str, str] = {
    EdgeType.ASSUMES_ROLE.value: "#ffa94d",
    EdgeType.PASS_ROLE.value: "#da77f2",
    EdgeType.CAN_ACCESS.value: "#69db7c",
    EdgeType.CAN_ESCALATE.value: "#ff922b",
    EdgeType.HAS_POLICY.value: "#ffd43b",
    EdgeType.MEMBER_OF.value: "#74c0fc",
    EdgeType.ATTACHED_TO.value: "#868e96",
}


class IAMCapabilityGraph:
    """Directed NetworkX graph representing AWS IAM identities, trusts, and resource access."""

    def __init__(self) -> None:
        """Initialize an empty directed graph (`nx.DiGraph`)."""
        self.graph: nx.DiGraph = nx.DiGraph()

    def clear(self) -> None:
        """Remove all nodes and edges from the graph."""
        self.graph.clear()

    # ---- Node Operations ----

    def add_principal(
        self,
        node_id: str,
        name: str,
        principal_type: Union[NodeType, str] = NodeType.USER,
        is_admin: bool = False,
        policies: Optional[List[str]] = None,
        arn: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Add an IAM User, Role, or Group node with admin and evidence metadata."""
        p_type = (
            NodeType(principal_type)
            if isinstance(principal_type, str)
            else principal_type
        )
        ev = evidence or {}
        self.graph.add_node(
            node_id,
            id=node_id,
            name=name,
            type=p_type.value,
            category=p_type,
            arn=arn or node_id,
            is_admin=is_admin,
            policies=policies or [],
            evidence=ev,
        )
        return node_id

    def add_policy(
        self,
        node_id: str,
        name: str,
        document: Optional[Dict[str, Any]] = None,
        statements: Optional[List[Dict[str, Any]]] = None,
        arn: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Add an IAM Policy node storing parsed statements and optional policy JSON."""
        ev = evidence or {}
        if document:
            ev["document"] = document
        self.graph.add_node(
            node_id,
            id=node_id,
            name=name,
            type=NodeType.POLICY.value,
            category=NodeType.POLICY,
            arn=arn or node_id,
            statements=statements or [],
            evidence=ev,
        )
        return node_id

    def add_resource(
        self,
        node_id: str,
        name: str,
        resource_type: Union[NodeType, str] = NodeType.S3,
        is_sensitive: bool = False,
        arn: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Add an AWS target resource node (S3 bucket, EC2 instance, or KMS key)."""
        r_type = (
            NodeType(resource_type)
            if isinstance(resource_type, str)
            else resource_type
        )
        ev = evidence or {}
        self.graph.add_node(
            node_id,
            id=node_id,
            name=name,
            type=r_type.value,
            category=r_type,
            arn=arn or node_id,
            is_sensitive=is_sensitive,
            evidence=ev,
        )
        return node_id

    # ---- Edge Operations ----

    def add_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship: Union[EdgeType, str],
        actions: Optional[List[str]] = None,
        effect: str = "Allow",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Add a directed capability/trust edge, merging actions if the edge already exists."""
        rel_str = (
            relationship.value
            if isinstance(relationship, EdgeType)
            else str(relationship)
        )
        act_list = actions or []
        ev = evidence or {}

        # Merge actions and evidence when multiple permissions link the same pair of nodes.
        if self.graph.has_edge(source_id, target_id):
            existing = self.graph[source_id][target_id]
            merged_actions = list(set(existing.get("actions", []) + act_list))
            existing["actions"] = merged_actions
            if ev:
                existing_ev = existing.get("evidence", {})
                existing_ev.update(ev)
                existing["evidence"] = existing_ev
        else:
            self.graph.add_edge(
                source_id,
                target_id,
                relationship=rel_str,
                actions=act_list,
                effect=effect,
                evidence=ev,
            )

    # ---- Query Helpers ----

    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve node attributes dictionary, or None if not found."""
        if self.graph.has_node(node_id):
            return dict(self.graph.nodes[node_id])
        return None

    def get_edge(self, source_id: str, target_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve edge attributes dictionary, or None if not found."""
        if self.graph.has_edge(source_id, target_id):
            return dict(self.graph[source_id][target_id])
        return None

    def node_count(self) -> int:
        """Return total number of nodes in the capability graph."""
        return self.graph.number_of_nodes()

    def edge_count(self) -> int:
        """Return total number of directed edges in the capability graph."""
        return self.graph.number_of_edges()

    # ---- Policy Parsing ----

    @staticmethod
    def parse_policy_document(
        doc_or_json: Union[str, Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Normalize an IAM JSON policy string or dict into a list of statement dicts."""
        if isinstance(doc_or_json, str):
            try:
                doc = json.loads(doc_or_json)
            except Exception:
                return []
        elif isinstance(doc_or_json, dict):
            doc = doc_or_json
        else:
            return []

        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        elif not isinstance(statements, list):
            statements = []

        norm_statements: List[Dict[str, Any]] = []
        for s in statements:
            if not isinstance(s, dict):
                continue
            effect = s.get("Effect", "Allow")
            raw_act = s.get("Action", [])
            actions = [raw_act] if isinstance(raw_act, str) else list(raw_act)
            raw_res = s.get("Resource", [])
            resources = [raw_res] if isinstance(raw_res, str) else list(raw_res)

            norm_statements.append(
                {
                    "Sid": s.get("Sid", ""),
                    "Effect": effect,
                    "Action": actions,
                    "Resource": resources,
                    "Condition": s.get("Condition", {}),
                    "Principal": s.get("Principal", {}),
                }
            )
        return norm_statements

    @staticmethod
    def is_admin_statement(stmt: Dict[str, Any]) -> bool:
        """Return True if an IAM statement grants unrestricted `Allow *` on `*`."""
        if stmt.get("Effect") != "Allow":
            return False
        actions = [a.lower() for a in stmt.get("Action", [])]
        resources = stmt.get("Resource", [])
        has_wildcard_action = "*" in actions or "*:*" in actions
        has_wildcard_resource = "*" in resources or not resources
        return has_wildcard_action and has_wildcard_resource

    # ---- AWS & Moto Ingestion ----

    def build_from_aws_or_moto(
        self,
        iam_client: Any = None,
        s3_client: Any = None,
        ec2_client: Any = None,
        populate_defaults_if_empty: bool = True,
    ) -> None:
        """
        Populate the graph by querying IAM, S3, and EC2 via Moto or Live AWS boto3 clients.

        Falls back to `seed_default_topology()` if fewer than 3 nodes are discovered so
        demonstration environments always display a complete multi-tier IAM topology.
        """
        self.clear()
        ingested_count = 0

        # 1. Ingest IAM Users and their attached/inline policies.
        if iam_client:
            try:
                users_resp = iam_client.list_users()
                for u in users_resp.get("Users", []):
                    uname = u["UserName"]
                    u_arn = u.get("Arn", f"arn:aws:iam:::user/{uname}")
                    u_id = f"user/{uname}"
                    self.add_principal(
                        u_id,
                        name=uname,
                        principal_type=NodeType.USER,
                        arn=u_arn,
                        evidence={
                            "created": str(u.get("CreateDate")),
                            "user_id": u.get("UserId"),
                        },
                    )
                    ingested_count += 1

                    # Attached managed policies
                    try:
                        att_resp = iam_client.list_attached_user_policies(
                            UserName=uname
                        )
                        for pol in att_resp.get("AttachedPolicies", []):
                            pol_name = pol["PolicyName"]
                            pol_arn = pol["PolicyArn"]
                            pol_id = f"policy/{pol_name}"
                            is_adm = "AdministratorAccess" in pol_name
                            self.add_policy(pol_id, pol_name, arn=pol_arn)
                            self.add_relationship(
                                u_id,
                                pol_id,
                                EdgeType.HAS_POLICY,
                                actions=["*"] if is_adm else [],
                                evidence={"policy_arn": pol_arn},
                            )
                            if is_adm:
                                self.graph.nodes[u_id]["is_admin"] = True
                    except Exception as err:
                        logger.debug(
                            "Failed listing attached policies for %s: %s",
                            uname,
                            err,
                        )

                    # Inline user policies
                    try:
                        in_resp = iam_client.list_user_policies(UserName=uname)
                        for in_name in in_resp.get("PolicyNames", []):
                            pol_id = f"policy/inline-{uname}-{in_name}"
                            self.add_policy(pol_id, in_name)
                            self.add_relationship(u_id, pol_id, EdgeType.HAS_POLICY)
                    except Exception as err:
                        logger.debug(
                            "Failed listing inline policies for %s: %s",
                            uname,
                            err,
                        )

            except Exception as exc:
                logger.warning("Could not ingest IAM users: %s", exc)

            # 2. Ingest IAM Roles & AssumeRole Trust Relationships.
            try:
                roles_resp = iam_client.list_roles()
                for r in roles_resp.get("Roles", []):
                    rname = r["RoleName"]
                    r_arn = r.get("Arn", f"arn:aws:iam:::role/{rname}")
                    r_id = f"role/{rname}"
                    is_admin_role = "Admin" in rname

                    self.add_principal(
                        r_id,
                        name=rname,
                        principal_type=NodeType.ROLE,
                        arn=r_arn,
                        is_admin=is_admin_role,
                        evidence={"trust_document": r.get("AssumeRolePolicyDocument")},
                    )
                    ingested_count += 1

                    # Parse Trust Policy (AssumeRolePolicyDocument) to create AssumesRole edges.
                    trust_doc = r.get("AssumeRolePolicyDocument")
                    if trust_doc:
                        stmts = self.parse_policy_document(trust_doc)
                        for stmt in stmts:
                            if stmt.get("Effect") == "Allow":
                                princ = stmt.get("Principal", {})
                                aws_princ = princ.get("AWS", [])
                                if isinstance(aws_princ, str):
                                    aws_princ = [aws_princ]
                                for p_entry in aws_princ:
                                    src_id = p_entry
                                    if "/" in p_entry:
                                        parts = p_entry.split("/")
                                        src_id = f"{parts[-2]}/{parts[-1]}"
                                    elif ":" in p_entry:
                                        src_id = p_entry.split(":")[-1]

                                    if not self.graph.has_node(src_id):
                                        self.add_principal(
                                            src_id,
                                            src_id,
                                            NodeType.USER,
                                        )
                                    self.add_relationship(
                                        src_id,
                                        r_id,
                                        EdgeType.ASSUMES_ROLE,
                                        actions=["sts:AssumeRole"],
                                        evidence={"trust_statement": stmt},
                                    )

                    # Ingest attached role policies
                    try:
                        att_roles = iam_client.list_attached_role_policies(
                            RoleName=rname
                        )
                        for pol in att_roles.get("AttachedPolicies", []):
                            pol_name = pol["PolicyName"]
                            pol_arn = pol["PolicyArn"]
                            pol_id = f"policy/{pol_name}"
                            is_adm = "AdministratorAccess" in pol_name
                            self.add_policy(pol_id, pol_name, arn=pol_arn)
                            self.add_relationship(
                                r_id,
                                pol_id,
                                EdgeType.HAS_POLICY,
                                actions=["*"] if is_adm else [],
                                evidence={"policy_arn": pol_arn},
                            )
                            if is_adm:
                                self.graph.nodes[r_id]["is_admin"] = True
                    except Exception as err:
                        logger.debug(
                            "Failed listing attached policies for role %s: %s",
                            rname,
                            err,
                        )

            except Exception as exc:
                logger.warning("Could not ingest IAM roles: %s", exc)

        # 3. Ingest S3 Buckets.
        if s3_client:
            try:
                b_resp = s3_client.list_buckets()
                for b in b_resp.get("Buckets", []):
                    bname = b["Name"]
                    b_id = f"s3/{bname}"
                    is_sens = (
                        "student" in bname or "record" in bname or "trail" in bname
                    )
                    ev_s3: Dict[str, Any] = {"created": str(b.get("CreationDate"))}

                    try:
                        pab = s3_client.get_public_access_block(Bucket=bname)
                        ev_s3["pab"] = pab.get("PublicAccessBlockConfiguration", {})
                    except Exception:
                        ev_s3["pab"] = None

                    self.add_resource(
                        b_id,
                        name=bname,
                        resource_type=NodeType.S3,
                        is_sensitive=is_sens,
                        evidence=ev_s3,
                    )
                    ingested_count += 1
            except Exception as exc:
                logger.warning("Could not ingest S3 buckets: %s", exc)

        # 4. Ingest EC2 Instances and link instance profiles to IAM roles.
        if ec2_client:
            try:
                ec2_resp = ec2_client.describe_instances()
                for res in ec2_resp.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        iid = inst["InstanceId"]
                        node_id = f"ec2/{iid}"
                        profile = inst.get("IamInstanceProfile", {}).get("Arn")
                        self.add_resource(
                            node_id,
                            name=iid,
                            resource_type=NodeType.EC2,
                            evidence={
                                "instance_type": inst.get("InstanceType"),
                                "state": inst.get("State", {}).get("Name"),
                                "profile": profile,
                            },
                        )
                        ingested_count += 1
                        if profile:
                            prof_role = profile.split("/")[-1]
                            role_id = f"role/{prof_role}"
                            if self.graph.has_node(role_id):
                                self.add_relationship(
                                    node_id,
                                    role_id,
                                    EdgeType.ASSUMES_ROLE,
                                    actions=["sts:AssumeRole"],
                                    evidence={"instance_profile": profile},
                                )
            except Exception as exc:
                logger.warning("Could not ingest EC2 instances: %s", exc)

        # Seed default multi-tier scenario if cloud/Moto account is empty.
        if populate_defaults_if_empty and ingested_count < 3:
            logger.info(
                "Ingestion returned %d nodes; seeding realistic default topology.",
                ingested_count,
            )
            self.seed_default_topology()

    def seed_default_topology(self) -> None:
        """
        Seed ThreatGuard's default multi-tier IAM capability graph for demo/offline use.

        Models `user/intern-dev -> role/dev-role -> role/cicd-deployer -> role/admin-role
        -> s3/student-records-demo` as well as `PassRole` to `ec2/bastion-ec2`.
        """
        # Nodes: Users & Roles
        self.add_principal(
            "user/intern-dev",
            name="intern-dev",
            principal_type=NodeType.USER,
            arn="arn:aws:iam::123456789012:user/intern-dev",
            evidence={
                "contractor": True,
                "department": "engineering",
                "mfa_enabled": False,
            },
        )
        self.add_principal(
            "role/dev-role",
            name="dev-role",
            principal_type=NodeType.ROLE,
            arn="arn:aws:iam::123456789012:role/dev-role",
            evidence={"trusted_service": "ec2.amazonaws.com"},
        )
        self.add_principal(
            "role/cicd-deployer",
            name="cicd-deployer",
            principal_type=NodeType.ROLE,
            arn="arn:aws:iam::123456789012:role/cicd-deployer",
            evidence={"automated": True},
        )
        self.add_principal(
            "role/admin-role",
            name="admin-role",
            principal_type=NodeType.ROLE,
            is_admin=True,
            arn="arn:aws:iam::123456789012:role/admin-role",
            evidence={"managed_by": "secops", "has_admin_policy": True},
        )

        # Nodes: Resources
        self.add_resource(
            "s3/student-records-demo",
            name="student-records-demo",
            resource_type=NodeType.S3,
            is_sensitive=True,
            arn="arn:aws:s3:::student-records-demo",
            evidence={"data_classification": "confidential", "contains_pii": True},
        )
        self.add_resource(
            "s3/main-trail-bucket",
            name="main-trail-bucket",
            resource_type=NodeType.S3,
            is_sensitive=True,
            arn="arn:aws:s3:::main-trail-bucket",
            evidence={"audit_store": True},
        )
        self.add_resource(
            "ec2/bastion-ec2",
            name="bastion-ec2",
            resource_type=NodeType.EC2,
            is_sensitive=False,
            arn="arn:aws:ec2:us-east-1:123456789012:instance/i-0a1b2c3d4e5f",
            evidence={"public_ip": "54.210.12.44", "sg": "web-sg"},
        )

        # Policies
        self.add_policy(
            "policy/AdministratorAccess",
            name="AdministratorAccess",
            arn="arn:aws:iam::aws:policy/AdministratorAccess",
            evidence={"description": "Full AWS access policy"},
        )
        self.add_policy(
            "policy/DevLimitedPolicy",
            name="DevLimitedPolicy",
            arn="arn:aws:iam::123456789012:policy/DevLimitedPolicy",
            evidence={"description": "Read-only S3 and AssumeRole"},
        )

        # Relationships
        self.add_relationship(
            "user/intern-dev",
            "policy/DevLimitedPolicy",
            EdgeType.HAS_POLICY,
            actions=["sts:AssumeRole", "s3:ListBucket"],
        )
        self.add_relationship(
            "user/intern-dev",
            "role/dev-role",
            EdgeType.ASSUMES_ROLE,
            actions=["sts:AssumeRole"],
            evidence={"trust_relationship": "sts:AssumeRole granted to intern-dev"},
        )
        self.add_relationship(
            "role/dev-role",
            "ec2/bastion-ec2",
            EdgeType.PASS_ROLE,
            actions=["iam:PassRole", "ec2:RunInstances"],
            evidence={"technique": "T1548.005", "privilege_escalation": True},
        )
        self.add_relationship(
            "role/dev-role",
            "role/cicd-deployer",
            EdgeType.CAN_ESCALATE,
            actions=["iam:PassRole", "iam:AttachRolePolicy"],
            evidence={
                "vulnerability": "Permissive role passing without resource constraint"
            },
        )
        self.add_relationship(
            "role/cicd-deployer",
            "role/admin-role",
            EdgeType.ASSUMES_ROLE,
            actions=["sts:AssumeRole"],
            evidence={"trust": "Cross-service assume role trust document"},
        )
        self.add_relationship(
            "role/admin-role",
            "policy/AdministratorAccess",
            EdgeType.HAS_POLICY,
            actions=["*"],
        )
        self.add_relationship(
            "role/admin-role",
            "s3/student-records-demo",
            EdgeType.CAN_ACCESS,
            actions=["s3:*", "s3:GetObject", "s3:DeleteBucketPublicAccessBlock"],
            evidence={"impact": "Exfiltration and public exposure"},
        )
        self.add_relationship(
            "role/admin-role",
            "s3/main-trail-bucket",
            EdgeType.CAN_ACCESS,
            actions=["s3:*", "s3:DeleteBucket"],
            evidence={"impact": "Defense evasion and log tampering"},
        )

    # ---- ECharts Visualization Serialization ----

    def export_echarts(
        self,
        highlight_path: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Serialize the NetworkX graph into Apache ECharts `series[type=graph]` JSON format.

        Args:
            highlight_path: Optional ordered list of node IDs to highlight in red while
                dimming unrelated nodes/edges.

        Returns:
            Dictionary with `categories`, `nodes`, `links`, and `stats`.
        """
        path_set = set(highlight_path) if highlight_path else set()
        path_edges: Set[Tuple[str, str]] = set()
        path_step_map: Dict[Tuple[str, str], int] = {}
        if highlight_path and len(highlight_path) > 1:
            for i in range(len(highlight_path) - 1):
                pair = (highlight_path[i], highlight_path[i + 1])
                path_edges.add(pair)
                path_step_map[pair] = i + 1

        categories = [
            {"name": "IAM User"},
            {"name": "IAM Role"},
            {"name": "IAM Group"},
            {"name": "IAM Policy"},
            {"name": "S3 Bucket"},
            {"name": "EC2 Instance"},
            {"name": "KMS Key"},
        ]

        nodes = []
        for n_id, data in self.graph.nodes(data=True):
            cat_enum = data.get("category", NodeType.USER)
            cat_idx = CATEGORY_INDEX.get(cat_enum, 0)
            is_adm = data.get("is_admin", False)
            is_sens = data.get("is_sensitive", False)
            in_path = n_id in path_set

            # Size nodes by security criticality so admin and sensitive assets stand out.
            if is_adm:
                size = 36
            elif is_sens:
                size = 32
            elif cat_enum == NodeType.USER:
                size = 28
            elif cat_enum == NodeType.ROLE:
                size = 26
            elif cat_enum == NodeType.POLICY:
                size = 22
            else:
                size = 26

            base_color = CATEGORY_COLORS.get(cat_enum, "#adb5bd")

            if highlight_path:
                node_opacity = 1.0 if in_path else 0.35
                border_color = "#ff4d4f" if in_path else "#495057"
                border_width = 3.5 if in_path else 1.0
            else:
                node_opacity = 1.0
                border_color = (
                    "#ff6b6b"
                    if is_adm
                    else ("#ffd43b" if is_sens else "#495057")
                )
                border_width = 2.5 if is_adm else (2.0 if is_sens else 1.0)

            node_obj = {
                "id": n_id,
                "name": data.get("name", n_id),
                "category": cat_idx,
                "symbolSize": size,
                "value": data.get("type", "Unknown"),
                "is_admin": is_adm,
                "is_sensitive": is_sens,
                "in_attack_path": in_path,
                "arn": data.get("arn", n_id),
                "evidence": data.get("evidence", {}),
                "itemStyle": {
                    "color": "#ff4d4f" if (in_path and is_adm) else base_color,
                    "borderColor": border_color,
                    "borderWidth": border_width,
                    "opacity": node_opacity,
                },
                "tooltip": {
                    "formatter": (
                        f"<b>{data.get('name', n_id)}</b><br/>"
                        f"Type: {data.get('type')}<br/>"
                        f"ARN: {data.get('arn', n_id)}<br/>"
                        f"{'[ADMIN] Administrator<br/>' if is_adm else ''}"
                        f"{'[SENSITIVE] Sensitive Asset<br/>' if is_sens else ''}"
                    )
                },
            }
            nodes.append(node_obj)

        links = []
        for u, v, data in self.graph.edges(data=True):
            rel = data.get("relationship", "RelatesTo")
            actions = data.get("actions", [])
            in_path = (u, v) in path_edges
            step_num = path_step_map.get((u, v))
            base_edge_color = RELATIONSHIP_COLORS.get(rel, "#868e96")

            # Varying edge curveness keeps parallel/bidirectional edges visually distinct.
            pair_hash = abs(hash(u + v)) % 3
            curv = 0.16 + (pair_hash * 0.08)

            if in_path:
                line_color = "#ff4d4f"
                line_width = 4.0
                line_type = "solid"
                edge_opacity = 1.0
                show_label = True
                label_text = f"Step {step_num}: {rel}"
            elif highlight_path:
                line_color = "#495057"
                line_width = 1.0
                line_type = "solid"
                edge_opacity = 0.18
                show_label = False
                label_text = rel
            else:
                line_color = base_edge_color
                line_width = 1.8
                line_type = (
                    "dashed"
                    if rel in (EdgeType.CAN_ESCALATE.value, EdgeType.PASS_ROLE.value)
                    else "solid"
                )
                edge_opacity = 0.75
                # Keep edge labels hidden by default to prevent label clutter in force layouts.
                show_label = False
                label_text = rel

            link_obj = {
                "source": u,
                "target": v,
                "relationship": rel,
                "actions": actions,
                "in_attack_path": in_path,
                "step_number": step_num,
                "evidence": data.get("evidence", {}),
                "lineStyle": {
                    "color": line_color,
                    "width": line_width,
                    "type": line_type,
                    "opacity": edge_opacity,
                    "curveness": curv,
                },
                "label": {
                    "show": show_label,
                    "formatter": label_text,
                    "fontSize": 11,
                    "color": "#ff4d4f" if in_path else "#ced4da",
                    "fontWeight": "bold" if in_path else "normal",
                },
            }
            links.append(link_obj)

        return {
            "categories": categories,
            "nodes": nodes,
            "links": links,
            "stats": {
                "total_nodes": len(nodes),
                "total_edges": len(links),
                "users": sum(1 for n in nodes if n["category"] == 0),
                "roles": sum(1 for n in nodes if n["category"] == 1),
                "resources": sum(1 for n in nodes if n["category"] in (4, 5, 6)),
            },
        }
