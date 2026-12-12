#!/usr/bin/env python3
"""PreToolUse guard for Claude Code's Write and Edit tools.

Blocks writing environment files and writing content that looks like a secret.
Exit 2 blocks with the reason on stderr; exit 0 lets permissions decide.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from guard_bash import SECRET_PATTERNS, load_config  # noqa: E402

ALLOWED_ENV_SUFFIXES = (".example", ".sample", ".template")


def block(reason):
    print(f"Blocked by guardrails: {reason}", file=sys.stderr)
    sys.exit(2)


def main():
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        sys.exit(0)
    tool_input = data.get("tool_input") or {}
    path = tool_input.get("file_path") or ""
    base = os.path.basename(path.replace("\\", "/"))
    if base == ".env" or (base.startswith(".env.") and not base.endswith(ALLOWED_ENV_SUFFIXES)):
        block(f"writing an environment file ({base}). Ask the user to set secrets themselves.")
    content = "\n".join(
        str(tool_input.get(k) or "") for k in ("content", "new_string")
    )
    if not content:
        sys.exit(0)
    cfg = load_config()
    for p in SECRET_PATTERNS + list(cfg["secret_patterns"]):
        if re.search(p, content):
            block("the new content contains what looks like a secret. Use an environment variable.")
    sys.exit(0)


if __name__ == "__main__":
    main()
