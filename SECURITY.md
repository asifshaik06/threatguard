# Security Policy

## Supported Usage & Scope

ThreatGuard is an educational cloud security monitoring, IAM attack-path modeling, and ML anomaly detection simulator designed to operate strictly against a local **Moto** AWS emulator (`http://127.0.0.1:5000`).

- **No Real Cloud Resources or Credentials:** Public deployments (`CG_DEMO_MODE=1`) use dummy local emulator credentials (`test`/`test`), enforce read-only demo posture unless an operator `CG_API_KEY` is supplied via environment secrets, and refuse startup if real AWS credentials, non-loopback `AWS_ENDPOINT_URL` targets, or `CG_ALLOW_LIVE_SETUP=1` are detected.
- **No Sensitive Telemetry Shipped:** Replay fixtures under `data/fixtures/splunk/` are redacted Apache-2.0 datasets with placeholder `*EXAMPLE` AWS access key IDs and synthetic emails.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue containing exploit payloads or sensitive details:

- Open a private **GitHub Security Advisory** (`Security` -> `Advisories` -> `Report a vulnerability`) on the repository, or contact the repository maintainer directly.
- Include steps to reproduce, the affected route or module, and any minimal proof-of-concept.
- We aim to acknowledge reports within 5 business days and coordinate a fix before public disclosure.
