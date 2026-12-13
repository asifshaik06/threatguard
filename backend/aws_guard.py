"""
File: backend/aws_guard.py

Purpose:
Provides safe AWS and local Moto simulator client creation, endpoint validation,
live-mode safety guards, and dry-run remediation execution control.

Why this file is used:
ThreatGuard simulates attacks and remediations against AWS services. Without strict
endpoint validation and live-mode guards, a misconfigured environment variable could
accidentally send destructive API calls to a real AWS account.

Project module:
Backend Infrastructure & Safety Guard Layer (`backend`)

Interactions with other modules:
- `app.py`: Uses `get_aws_client`, `is_live_aws`, `is_dry_run`, `is_simulator_available`,
  `resolve_account_id`, and `safe_setup` on startup.
- `backend/dashboard_api.py`: Uses `safe_execute_remediation`.
- `backend/cost/inventory.py`, `backend/cost/demo_scenario.py`, `backend/cost/remediation.py`:
  Use `get_aws_client`, `is_live_aws`, `is_dry_run`, `is_simulator_available`, and `resolve_account_id`.
"""

# Standard library imports for logging, environment variables, fast TCP probing, typing, and URL parsing.
import logging
import os
import socket
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

# Third-party AWS SDK imports: boto3 creates service clients; botocore provides Config and exceptions.
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError

from backend.security import is_demo_mode

logger = logging.getLogger("threatguard.aws_guard")

# Authorized local emulator hostnames allowed when CG_LIVE_AWS is not enabled.
ALLOWED_SIMULATOR_HOSTS = {
    "127.0.0.1",
    "localhost",
    "::1",
    "0.0.0.0",
}


def is_simulator_available(
    endpoint_url: Optional[str] = None,
    timeout: float = 0.25,
) -> bool:
    """
    Quickly check via a TCP socket whether the local Moto simulator is listening.

    Why this exists:
    Default boto3 HTTP calls wait several seconds and retry when Moto is stopped.
    Probing the TCP port first lets ThreatGuard fall back to offline demo mode
    in milliseconds instead of blocking dashboard requests.

    Args:
        endpoint_url: Optional simulator URL; defaults to AWS_ENDPOINT_URL or http://127.0.0.1:5000.
        timeout: Socket connection timeout in seconds.

    Returns:
        True if a TCP connection succeeds; False if refused or timed out.
    """
    raw_url = endpoint_url or os.getenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
    try:
        parsed = urlparse(raw_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (
            443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else 5000
        )
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def validate_endpoint_url(endpoint_url: str) -> str:
    """
    Ensure the simulator endpoint URL only targets a local loopback or emulator host.

    Why this exists:
    Prevents SSRF or accidental routing of simulator credentials/attacks to real
    `amazonaws.com` or `.aws` public endpoints when Live AWS mode is off.

    Args:
        endpoint_url: Candidate HTTP/HTTPS URL for the AWS emulator.

    Returns:
        The validated endpoint URL string.

    Raises:
        ValueError: If the scheme is invalid or the host points outside local emulators.
    """
    if not endpoint_url:
        return "http://127.0.0.1:5000"

    parsed = urlparse(endpoint_url)
    if not parsed.scheme or parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"[SECURITY GUARD] Invalid endpoint URL scheme '{parsed.scheme}': "
            "must be http or https."
        )

    hostname = (parsed.hostname or "").lower()

    # Explicitly block any connection to real AWS domains in simulator mode.
    if "amazonaws.com" in hostname or hostname.endswith(".aws"):
        raise ValueError(
            f"[SECURITY GUARD] Unsafe AWS endpoint detected in simulator mode: '{endpoint_url}'. "
            "Simulator traffic cannot be routed to public AWS infrastructure without CG_LIVE_AWS=1."
        )

    # In simulator mode, hostname must be a recognized loopback or local emulator.
    if (
        hostname not in ALLOWED_SIMULATOR_HOSTS
        and not hostname.startswith("mock")
        and not hostname.startswith("moto")
    ):
        raise ValueError(
            f"[SECURITY GUARD] Non-local endpoint '{endpoint_url}' rejected in simulator mode. "
            "Must resolve to loopback (127.0.0.1, localhost) or local emulator container."
        )

    return endpoint_url


def is_live_aws() -> bool:
    """Return True if ThreatGuard is explicitly configured for Live AWS (`CG_LIVE_AWS=1`) outside demo mode."""
    if is_demo_mode():
        return False
    return os.getenv("CG_LIVE_AWS") == "1"


def is_dry_run() -> bool:
    """Return True if dry-run mode is enabled (`CG_DRY_RUN=1`), preventing cloud mutations."""
    return os.getenv("CG_DRY_RUN") == "1"


def is_live_setup_allowed() -> bool:
    """Return True if an operator explicitly authorized resource setup in Live AWS mode."""
    return os.getenv("CG_ALLOW_LIVE_SETUP") == "1"


def validate_demo_mode_invariants() -> None:
    """Enforce fail-closed safety invariants when hosted demo mode (CG_DEMO_MODE=1) is active.

    Refuses to start if:
    - Real AWS credentials exist in environment variables,
    - AWS_ENDPOINT_URL points to a non-loopback / non-emulator host, or
    - CG_ALLOW_LIVE_SETUP=1 or CG_LIVE_AWS=1 is set alongside CG_DEMO_MODE=1.
    """
    if not is_demo_mode():
        return

    if os.getenv("CG_ALLOW_LIVE_SETUP") == "1":
        raise RuntimeError(
            "[SECURITY GUARD] Refusing demo startup: CG_ALLOW_LIVE_SETUP=1 is prohibited in demo mode."
        )
    if os.getenv("CG_LIVE_AWS") == "1":
        raise RuntimeError(
            "[SECURITY GUARD] Refusing demo startup: CG_LIVE_AWS=1 is prohibited in demo mode."
        )

    for cred_var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        val = (os.getenv(cred_var) or "").strip()
        if val and val != "test":
            raise RuntimeError(
                f"[SECURITY GUARD] Refusing demo startup: real AWS credential env var '{cred_var}' is set."
            )

    raw_endpoint = os.getenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
    validate_endpoint_url(raw_endpoint)


def get_aws_client(service_name: str, region_name: str = "us-east-1") -> Any:
    """
    Create a boto3 client configured for either Live AWS or the local Moto simulator.

    Why boto3 is configured with short timeouts in simulator mode:
    If Moto goes offline mid-session, `connect_timeout=0.4`, `read_timeout=0.6`, and
    `max_attempts=0` keep the Flask dashboard responsive instead of hanging.

    Args:
        service_name: AWS service identifier ("s3", "ec2", "iam", "cloudtrail", "sts").
        region_name: Target AWS region name (default: "us-east-1").

    Returns:
        Configured `boto3.client` instance.
    """
    if is_live_aws():
        # Live AWS: rely on standard AWS credential chain and region.
        return boto3.client(service_name, region_name=region_name)

    # Simulator / Moto mode: point to local endpoint with dummy test credentials.
    raw_endpoint = os.getenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
    validated_endpoint = validate_endpoint_url(raw_endpoint)

    sim_config = Config(
        connect_timeout=0.4,
        read_timeout=0.6,
        retries={"max_attempts": 0},
    )

    return boto3.client(
        service_name,
        region_name=region_name,
        endpoint_url=validated_endpoint,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        aws_session_token=None,
        config=sim_config,
    )


def resolve_account_id(sts_client: Any) -> str:
    """
    Retrieve the active AWS/Moto account ID and mask the middle digits in Live AWS mode.

    Args:
        sts_client: Boto3 STS client instance.

    Returns:
        Full account ID in simulator mode, masked ID (e.g., "1234****9012") in live mode,
        or "unknown" if STS is unreachable.
    """
    live = is_live_aws()
    try:
        acct = sts_client.get_caller_identity()["Account"]
        if live:
            return acct[:4] + "****" + acct[-4:] if len(acct) >= 8 else "********"
        return acct
    except Exception as exc:
        logger.warning("Could not retrieve caller identity: %s", exc)
        return "unknown"


def safe_setup(
    s3_client: Any,
    ct_client: Any,
    ec2_client: Any,
    iam_client: Any,
    bucket_name: str,
    trail_name: str,
    user_name: str,
    block_config: Dict[str, bool],
    cidr_perm_fn: Callable[[str], list],
) -> Tuple[bool, Dict[str, str], str]:
    """
    Idempotently initialize monitored baseline resources (S3, CloudTrail, EC2 SG, IAM user).

    Safety invariant:
    If Live AWS mode is active (`CG_LIVE_AWS=1`) without explicit opt-in (`CG_ALLOW_LIVE_SETUP=1`),
    setup is aborted immediately so ThreatGuard never creates or modifies real cloud resources.

    Args:
        s3_client: Boto3 S3 client.
        ct_client: Boto3 CloudTrail client.
        ec2_client: Boto3 EC2 client.
        iam_client: Boto3 IAM client.
        bucket_name: Primary S3 bucket name to create and lock down.
        trail_name: CloudTrail trail name to create and start.
        user_name: Demo IAM user name to create with an access key.
        block_config: S3 PublicAccessBlockConfiguration dictionary.
        cidr_perm_fn: Helper returning EC2 IpPermissions for a given CIDR.

    Returns:
        Tuple of `(success: bool, resource_ids: dict, message: str)`.
    """
    if is_live_aws() and not is_live_setup_allowed():
        msg = (
            "[SECURITY ALERT] Running in Live AWS mode (CG_LIVE_AWS=1). "
            "Automatic setup() SKIPPED to protect real AWS resources. "
            "Set CG_ALLOW_LIVE_SETUP=1 only if you explicitly authorize creating demo resources."
        )
        logger.warning(msg)
        return False, {}, msg

    resource_ids: Dict[str, str] = {}
    try:
        # 1. Create primary S3 bucket + CloudTrail delivery bucket and enforce Public Access Block.
        try:
            s3_client.create_bucket(Bucket=bucket_name)
        except Exception as e:
            if "BucketAlready" not in str(e):
                raise
        try:
            s3_client.create_bucket(Bucket=bucket_name + "-trail")
        except Exception as e:
            if "BucketAlready" not in str(e):
                raise
        s3_client.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration=block_config,
        )

        # 2. Create CloudTrail trail and start audit logging.
        try:
            ct_client.create_trail(
                Name=trail_name,
                S3BucketName=bucket_name + "-trail",
            )
        except Exception as e:
            if "TrailAlreadyExists" not in str(e):
                raise
        try:
            ct_client.start_logging(Name=trail_name)
        except Exception:
            pass

        # 3. Create EC2 Security Group restricted to private office CIDR (10.0.0.0/8).
        try:
            sg_resp = ec2_client.create_security_group(
                GroupName="web-sg",
                Description="web",
            )
            sg_id = sg_resp["GroupId"]
            ec2_client.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=cidr_perm_fn("10.0.0.0/8"),
            )
        except Exception as e:
            if "InvalidGroup.Duplicate" in str(e):
                sg_info = ec2_client.describe_security_groups(GroupNames=["web-sg"])
                sg_id = sg_info["SecurityGroups"][0]["GroupId"]
            else:
                raise
        resource_ids["sg"] = sg_id

        # 4. Create monitored IAM User and retrieve or create an Access Key.
        user_created = False
        try:
            iam_client.create_user(UserName=user_name)
            user_created = True
        except Exception as e:
            if "EntityAlreadyExists" not in str(e):
                raise
        if user_created:
            key_resp = iam_client.create_access_key(UserName=user_name)
            resource_ids["key"] = key_resp["AccessKey"]["AccessKeyId"]
        else:
            keys = iam_client.list_access_keys(UserName=user_name).get(
                "AccessKeyMetadata", []
            )
            if keys and isinstance(keys, list):
                resource_ids["key"] = keys[0]["AccessKeyId"]
            else:
                key_resp = iam_client.create_access_key(UserName=user_name)
                resource_ids["key"] = key_resp["AccessKey"]["AccessKeyId"]

        return True, resource_ids, "Setup completed successfully."

    except (EndpointConnectionError, ConnectionRefusedError) as conn_err:
        msg = (
            f"Cannot connect to Moto simulator at "
            f"{os.getenv('AWS_ENDPOINT_URL', 'http://127.0.0.1:5000')}. "
            "Please start moto_server -p 5000 in another terminal."
        )
        logger.error("%s (%s)", msg, conn_err)
        return False, {}, msg
    except Exception as exc:
        msg = f"Setup failed: {exc}"
        logger.error(msg)
        return False, {}, msg


def safe_execute_remediation(
    action_name: str,
    fix_fn: Callable[[], Any],
    dry_run: Optional[bool] = None,
) -> Tuple[bool, str]:
    """
    Execute a remediation callback or simulate it safely when dry-run mode is enabled.

    Args:
        action_name: Human-readable identifier of the remediation action.
        fix_fn: Zero-argument callable that performs the AWS/Moto mutation.
        dry_run: Optional explicit override; defaults to `is_dry_run()`.

    Returns:
        Tuple of `(success: bool, status_message: str)`.
    """
    use_dry_run = is_dry_run() if dry_run is None else dry_run

    if use_dry_run:
        msg = f"[DRY-RUN] Remediation '{action_name}' simulated without modifying cloud state."
        logger.info(msg)
        return True, msg

    try:
        fix_fn()
        return True, f"Remediation '{action_name}' executed."
    except Exception as exc:
        err_msg = f"Failed to execute remediation '{action_name}': {exc}"
        logger.error(err_msg)
        return False, err_msg
