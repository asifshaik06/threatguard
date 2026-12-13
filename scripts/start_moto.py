"""Start local Moto server restricted strictly to ThreatGuard's required AWS services."""

import argparse
import os
import signal
import sys
from typing import Any, FrozenSet

from flask import jsonify
from moto.moto_server.werkzeug_app import (
    DomainDispatcherApplication,
    MotoRequestHandler,
    create_backend_app,
)
from werkzeug.serving import run_simple

ALLOWED_SERVICES: FrozenSet[str] = frozenset({"s3", "ec2", "iam", "sts", "cloudtrail"})


def _create_scoped_backend_app(service: str) -> Any:
    """Create a Moto backend Flask app only for explicitly allowlisted AWS services."""
    if service not in ALLOWED_SERVICES:
        from flask import Flask

        blocked = Flask(f"moto-blocked-{service}")

        @blocked.route("/", defaults={"_path": ""}, methods=["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"])
        @blocked.route("/<path:_path>", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"])
        def _reject(_path: str) -> Any:
            return jsonify({"error": f"Service '{service}' is disabled in scoped demo Moto."}), 404

        return blocked
    return create_backend_app(service)


def main() -> int:
    ap = argparse.ArgumentParser(description="Scoped local Moto server for ThreatGuard.")
    ap.add_argument("-H", "--host", default="127.0.0.1")
    ap.add_argument("-p", "--port", type=int, default=5000)
    args = ap.parse_args()

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"Refusing non-loopback Moto host '{args.host}'", file=sys.stderr)
        return 1

    os.environ.setdefault("MOTO_PORT", str(args.port))
    try:
        signal.signal(signal.SIGINT, lambda *_a: sys.exit(0))
        signal.signal(signal.SIGTERM, lambda *_a: sys.exit(0))
    except Exception:
        pass

    app = DomainDispatcherApplication(_create_scoped_backend_app)
    run_simple(
        args.host,
        args.port,
        app,
        threaded=True,
        use_reloader=False,
        request_handler=MotoRequestHandler,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
