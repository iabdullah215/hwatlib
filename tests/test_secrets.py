from __future__ import annotations

from pathlib import Path

from hwatlib.secrets import _is_placeholder, _shannon_entropy, scan_paths, summarize


def test_secrets_scan_and_summarize(tmp_path: Path):
    p = tmp_path / ".env"
    p.write_text("AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\nPASSWORD=supersecret\n", encoding="utf-8")

    findings = scan_paths([str(tmp_path)])
    s = summarize(findings)

    assert s.count >= 1
    assert s.max_risk >= 6
    assert any(f["preview"] for f in s.findings)


def test_secrets_detects_structured_tokens(tmp_path: Path):
    # Build token-shaped values at runtime so no secret-shaped literal sits in
    # the source (which would trip GitHub push protection / secret scanners),
    # while still exercising the detection regexes.
    google_key = "AIza" + "a" * 35  # 35 chars after the AIza prefix
    slack_token = "xox" + "b-123456789012-abcdefghijklmn"
    stripe_key = "sk_" + "live_" + "0123456789abcdef0123"
    p = tmp_path / "config.yaml"
    p.write_text(
        f"slack: {slack_token}\n"
        f"google: {google_key}\n"
        f"stripe: {stripe_key}\n",
        encoding="utf-8",
    )
    kinds = {f.kind for f in scan_paths([str(tmp_path)])}
    assert {"slack_token", "google_api_key", "stripe_secret_key"} <= kinds


def test_secrets_detects_private_key_in_pem(tmp_path: Path):
    # Header only, with a clearly-fake body, so no real key material is embedded.
    header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    p = tmp_path / "id_rsa.pem"
    p.write_text(f"{header}\nNOT-A-REAL-KEY-BODY\n", encoding="utf-8")
    findings = scan_paths([str(tmp_path)])
    assert any(f.kind == "private_key" and f.risk == 10 for f in findings)


def test_secrets_scans_source_files(tmp_path: Path):
    # Hardcoded secret in a .py source file is now in scope.
    p = tmp_path / "app.py"
    p.write_text('API_KEY = "A1b2C3d4E5f6G7h8"\n', encoding="utf-8")
    assert scan_paths([str(tmp_path)])


def test_secrets_placeholder_values_suppressed(tmp_path: Path):
    p = tmp_path / ".env"
    p.write_text(
        "PASSWORD=changeme\n"
        "API_KEY=your_api_key_here\n"
        "SECRET=<your-secret>\n"
        "TOKEN=${ENV_TOKEN}\n",
        encoding="utf-8",
    )
    assert scan_paths([str(tmp_path)]) == []


def test_secrets_entropy_opt_in(tmp_path: Path):
    p = tmp_path / "notes.txt"
    # A bare high-entropy token with no key= prefix: only found with entropy on.
    p.write_text("value G7x2Qf9ZpL4mWn8Rt1Vb6 Keep going\n", encoding="utf-8")
    assert scan_paths([str(tmp_path)]) == []
    hits = scan_paths([str(tmp_path)], entropy=True)
    assert any(f.kind == "high_entropy_string" for f in hits)


def test_shannon_entropy_and_placeholder_helpers():
    assert _shannon_entropy("") == 0.0
    assert _shannon_entropy("aaaa") == 0.0
    assert _shannon_entropy("G7x2Qf9ZpL4mWn8Rt1Vb6") > 4.0
    assert _is_placeholder("changeme")
    assert _is_placeholder("${TOKEN}")
    assert not _is_placeholder("A1b2C3d4E5f6G7h8")
