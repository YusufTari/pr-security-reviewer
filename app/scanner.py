import re
from dataclasses import dataclass

# Words that suggest a value is a placeholder, not a real secret
PLACEHOLDER_HINTS = (
    "example", "placeholder", "changeme", "change-me", "your-", "your_",
    "xxxx", "****", "${", "{{", "<", "dummy", "sample",
)

IGNORE_MARKER = "pr-guard:ignore"

# Matches the key name, then captures the quoted value so we can inspect it
GENERIC_SECRET = re.compile(
    r"""(?i)(?:api[_-]?key|secret|password|passwd|token)\w*\s*[=:]\s*['"]([^'"]{8,})['"]"""
)

# (name, severity, regex). Specific patterns come first, the generic one last.
PATTERNS = [
    ("AWS access key ID", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Private key block", "high", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("GitHub token", "high", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Slack token", "high", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live secret key", "high", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", "medium", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Hardcoded password/secret", "medium", GENERIC_SECRET),
]

SEVERITY_ORDER = {"high": 0, "medium": 1}
SEVERITY_ICON = {"high": "🔴", "medium": "🟡"}

# Matches lines like "@@ -10,6 +12,8 @@" and captures the new starting line (12)
HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


@dataclass
class Finding:
    filename: str
    line: int
    kind: str
    severity: str


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def check_line(text: str) -> tuple[str, str] | None:
    """Return (kind, severity) for the first secret found in a line, or None."""
    if IGNORE_MARKER in text:
        return None
    for name, severity, pattern in PATTERNS:
        match = pattern.search(text)
        if not match:
            continue
        # Only the generic rule is checked for placeholders. A real-looking
        # AWS key is always worth flagging.
        if pattern is GENERIC_SECRET and looks_like_placeholder(match.group(1)):
            continue
        return name, severity  # one finding per line is enough
    return None


def scan_patch(filename: str, patch: str) -> list[Finding]:
    """Scan the added lines of one file's diff."""
    findings = []
    new_line = 0  # line number in the NEW version of the file
    for text in patch.splitlines():
        if text.startswith("@@"):
            match = HUNK_HEADER.match(text)
            if match:
                new_line = int(match.group(1))
        elif text.startswith("+"):
            result = check_line(text[1:])
            if result:
                findings.append(Finding(filename, new_line, result[0], result[1]))
            new_line += 1
        elif text.startswith("-") or text.startswith("\\"):
            pass  # removed lines don't exist in the new file
        else:
            new_line += 1  # unchanged context line
    return findings


def build_report(findings: list[Finding]) -> str:
    """Turn findings into the comment text, most severe first."""
    if not findings:
        return "✅ **PR Guard:** no secrets found in the lines added by this PR."
    ordered = sorted(
        findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.filename, f.line)
    )
    lines = [f"⚠️ **PR Guard found {len(findings)} possible secret(s):**", ""]
    for f in ordered:
        icon = SEVERITY_ICON[f.severity]
        lines.append(
            f"- {icon} **{f.severity.upper()}** `{f.filename}` line {f.line}: {f.kind}"
        )
    lines.append("")
    lines.append(
        "If any of these are real, remove them, **rotate the credential** "
        "(deleting it from Git history isn't enough), and load it from an "
        "environment variable instead. For a false positive, add "
        "`pr-guard:ignore` to that line."
    )
    return "\n".join(lines)