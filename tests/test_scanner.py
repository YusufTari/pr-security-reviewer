from app.scanner import build_report, scan_patch

# Split in two so this test file doesn't contain a literal key and get flagged itself
FAKE_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def make_patch(*added_lines):
    """Build a fake diff where every line is newly added."""
    header = f"@@ -0,0 +1,{len(added_lines)} @@"
    return "\n".join([header] + ["+" + line for line in added_lines])


def test_finds_aws_key_on_the_right_line():
    findings = scan_patch("a.py", make_patch("x = 1", f'key = "{FAKE_KEY}"'))
    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].kind == "AWS access key ID"
    assert findings[0].severity == "high"


def test_flags_hardcoded_password():
    findings = scan_patch("a.py", make_patch('password = "hunter2hunter2"'))  # pr-guard:ignore
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_skips_placeholder_passwords():
    assert scan_patch("a.py", make_patch('password = "your-password-here"')) == []


def test_ignore_marker_silences_a_line():
    patch = make_patch(f'key = "{FAKE_KEY}"  # pr-guard:ignore')
    assert scan_patch("a.py", patch) == []


def test_removed_lines_are_not_flagged():
    patch = "\n".join(["@@ -1,2 +1,1 @@", f'-key = "{FAKE_KEY}"', " y = 2"])
    assert scan_patch("a.py", patch) == []


def test_clean_report_message():
    assert "no secrets" in build_report([])