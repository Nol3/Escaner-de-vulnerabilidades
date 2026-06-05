"""Generate bcrypt hash for ADMIN_PASSWORD_HASH env var.

Usage:
    uv run python -m app.cli.hash_password <password>
"""
from __future__ import annotations

import sys

from app.core.security import hash_password


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python -m app.cli.hash_password <password>", file=sys.stderr)
        return 1
    print(hash_password(sys.argv[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
