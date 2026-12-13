"""Show the active ThreatGuard operator API key without creating a new key file."""

import os
from pathlib import Path
import re
import sys
from typing import Optional, Tuple

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

MAX_KEY_FILE_BYTES = 1024
RE_VALID_KEY_FORMAT = re.compile(r"^[A-Za-z0-9_\-]{16,256}$")


def resolve_existing_key(project_root: Optional[Path] = None) -> Tuple[str, str]:
    """Return (key, source_description) from CG_API_KEY env/.env or .cg_key without side effects."""
    root = project_root or Path(__file__).resolve().parent.parent
    if load_dotenv is not None:
        env_path = root / ".env"
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=False)

    env_key = os.getenv("CG_API_KEY", "").strip()
    if env_key and RE_VALID_KEY_FORMAT.match(env_key):
        return env_key, "environment (CG_API_KEY)"

    key_file = root / ".cg_key"
    if key_file.is_file():
        size = key_file.stat().st_size
        if 0 < size <= MAX_KEY_FILE_BYTES:
            file_key = key_file.read_text(encoding="utf-8").strip()
            if file_key and RE_VALID_KEY_FORMAT.match(file_key):
                return file_key, str(key_file)

    return "", ""


def main() -> int:
    key, _source = resolve_existing_key()
    if not key:
        print(
            "No valid CG_API_KEY environment variable or .cg_key file found. "
            "Start ThreatGuard locally (`python app.py`) to auto-generate .cg_key, "
            "or run `python scripts/generate_key.py` to create a key for CG_API_KEY.",
            file=sys.stderr,
        )
        return 1
    print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
