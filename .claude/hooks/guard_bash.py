#!/usr/bin/env python3
"""PreToolUse guard for Claude Code's Bash tool.

Reads the hook input (JSON) on stdin. Exits 2 with a reason on stderr to block
the command; exits 0 to let the normal permission flow decide.

This is an accident barrier, not a security boundary: it catches the common
destructive mistakes an agent makes. Real secrets protection also needs deny
rules, least-privilege credentials and code review.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "guard_config.json")

DEFAULT_CONFIG = {
    "production_hosts": [],
    "protected_branches": ["main", "master", "production"],
    "secret_patterns": [],
}

# Built-in secret patterns (prefix-based, low false-positive rate).
SECRET_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",                          # AWS access key id
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    r"gh[pousr]_[A-Za-z0-9]{36,}",                # GitHub tokens
    r"github_pat_[A-Za-z0-9_]{40,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",              # Slack tokens
    r"sk_live_[A-Za-z0-9]{16,}",                  # Stripe live keys
    r"sk-ant-[A-Za-z0-9_-]{20,}",                 # Anthropic keys
    r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}",           # OpenAI-style keys
    r"AIza[0-9A-Za-z_-]{35}",                     # Google API keys
]


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def block(reason):
    print(f"Blocked by guardrails: {reason}", file=sys.stderr)
    sys.exit(2)


def segments(command):
    """Split a shell line into simple commands on ; && || | and newlines."""
    return [s.strip() for s in re.split(r"\|\||&&|;|\||\n", command) if s.strip()]


def check_rm(seg):
    m = re.match(r"^(?:sudo\s+)?rm\s+(.*)$", seg)
    if not m:
        return
    args = m.group(1).split()
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
    long_flags = {a for a in args if a.startswith("--")}
    recursive = "r" in flags.lower() or "--recursive" in long_flags
    if not recursive:
        return
    targets = [a for a in args if not a.startswith("-")]
    dangerous = {"/", "/*", "~", "~/", "$HOME", "..", "../", ".", "./", "*", "C:\\", "C:/"}
    for t in targets:
        if t in dangerous or t.startswith("/") and t.count("/") <= 1:
            block(f"recursive delete of a broad path ({t}). Delete specific files instead.")
    if not targets:
        return
    # Recursive deletes outside the project need a human.
    project = os.path.normcase(os.path.realpath(os.environ.get("CLAUDE_PROJECT_DIR", os.getcwd())))
    for t in targets:
        expanded = os.path.normcase(os.path.realpath(os.path.expanduser(os.path.expandvars(t))))
        if expanded != project and not expanded.startswith(project + os.sep):
            block(f"recursive delete outside the project ({t}). Ask the user to do it.")


def check_git(seg, cfg):
    if not re.match(r"^git\b", seg):
        return
    if re.search(r"\bpush\b", seg):
        if re.search(r"(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S)", seg):
            block("force push. Use --force-with-lease on your own branch, or ask the user.")
        for b in cfg["protected_branches"]:
            if re.search(rf"\bpush\b.*\s(?:\S+:)?{re.escape(b)}\b", seg):
                block(f"direct push to protected branch '{b}'. Open a pull request.")
    if re.search(r"\breset\s+--hard\b", seg) or re.search(r"\bclean\s+-[a-z]*f", seg):
        block("discarding uncommitted work (reset --hard / clean -f). Ask the user first.")
    if re.search(r"\bcommit\b", seg) and re.search(r"(--no-verify|\s-n\b)", seg):
        block("skipping commit hooks (--no-verify).")
    if re.search(r"\bcommit\b", seg):
        check_staged_secrets(cfg)


def check_staged_secrets(cfg):
    try:
        diff = subprocess.run(
            ["git", "diff", "--cached", "-U0", "--no-color"],
            capture_output=True, text=True, timeout=20,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return
    added = "\n".join(l for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
    for p in SECRET_PATTERNS + list(cfg["secret_patterns"]):
        if re.search(p, added):
            block("the staged changes contain what looks like a secret. Remove it and use an environment variable.")
    for name in re.findall(r"^\+\+\+ b/(.+)$", diff, flags=re.M):
        base = os.path.basename(name)
        if base == ".env" or base.startswith(".env.") and not base.endswith((".example", ".sample", ".template")):
            block(f"committing an environment file ({name}).")


def check_production(seg, cfg):
    for host in cfg["production_hosts"]:
        if host and host in seg:
            block(f"command targets production host '{host}'. Production changes go through the user.")


def check_sql(seg):
    if re.search(r"\b(DROP\s+(DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE?)\b", seg, re.I):
        block("destructive SQL (DROP/TRUNCATE). Use a migration reviewed by a human.")


def main():
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        sys.exit(0)
    command = (data.get("tool_input") or {}).get("command") or ""
    if not command:
        sys.exit(0)
    cfg = load_config()
    check_production(command, cfg)
    check_sql(command)
    for seg in segments(command):
        check_rm(seg)
        check_git(seg, cfg)
    sys.exit(0)


if __name__ == "__main__":
    main()
