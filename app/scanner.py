import re
from dataclasses import dataclass

# Each pattern is (name, regular expression)
PATTERNS = [
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    (
        "Hardcoded password/secret",
        re.compile(r"""(?i)(?:api[_-]?key|secret|password|token)\s*[=:]\s*['"][^'"]{8,}['"]"""),
    ),
]

# Matches lines like "@@ -10,6 +12,8 @@" and captures the new starting line (12)
HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


@dataclass
class Finding:
    filename: str
    line: int
    kind: str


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
            for name, pattern in PATTERNS:
                if pattern.search(text[1:]):
                    findings.append(Finding(filename, new_line, name))
            new_line += 1
        elif text.startswith("-") or text.startswith("\\"):
            pass  # removed lines don't exist in the new file
        else:
            new_line += 1  # unchanged context line
    return findings


def build_report(findings: list[Finding]) -> str:
    """Turn findings into the comment text."""
    if not findings:
        return "✅ **PR Guard:** no secrets found in the lines added by this PR."
    lines = [f"⚠️ **PR Guard found {len(findings)} possible secret(s):**", ""]
    for f in findings:
        lines.append(f"- `{f.filename}` line {f.line}: {f.kind}")
    lines.append("")
    lines.append(
        "If any of these are real, remove them, **rotate the credential** "
        "(deleting it from Git history isn't enough), and load it from an "
        "environment variable instead."
    )
    return "\n".join(lines)