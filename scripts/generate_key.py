"""Generate a fresh cryptographically random operator API key for CG_API_KEY."""

import secrets
import sys


def generate_api_key() -> str:
    """Return a URL-safe 256-bit random token suitable for CG_API_KEY."""
    return secrets.token_urlsafe(32)


def main() -> int:
    print(generate_api_key())
    return 0


if __name__ == "__main__":
    sys.exit(main())
