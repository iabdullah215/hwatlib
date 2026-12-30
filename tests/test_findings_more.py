from __future__ import annotations

from hwatlib.findings import (
    _score_privesc,
    _score_recon_tls,
    _score_secrets,
    _score_tls,
    _score_web_active,
    _score_web_cookies,
    _score_web_forms,
    _score_web_headers,
    _score_web_tech,
    score_report,
)
from hwatlib.report import HwatReport


def _report(**sections) -> HwatReport:
    return HwatReport(**sections)


def test_score_secrets_high():
    pts, findings = _score_secrets({"max_risk": 9, "count": 3})
    assert pts == 35
    assert findings[0].severity == "high"


def test_score_secrets_medium():
    pts, findings = _score_secrets({"max_risk": 7, "count": 1})
    assert pts == 20
    assert findings[0].severity == "medium"


def test_score_secrets_none():
    assert _score_secrets({"max_risk": 2}) == (0, [])
    assert _score_secrets("not a dict") == (0, [])


def test_score_web_headers_flags_missing():
    pts, findings = _score_web_headers(
        {"url": "http://site.test", "headers": {"Server": "nginx"}}
    )
    assert pts == 5
    missing = findings[0].evidence["missing"]
    assert "X-Frame-Options" in missing
    assert "Content-Security-Policy" in missing
    # HSTS must NOT be demanded on an http:// origin.
    assert "Strict-Transport-Security" not in missing


def test_score_web_headers_hsts_only_on_https():
    _, findings = _score_web_headers(
        {
            "url": "https://site.test",
            "headers": {
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        }
    )
    assert findings[0].evidence["missing"] == ["Strict-Transport-Security"]


def test_score_web_headers_all_present_no_finding():
    assert _score_web_headers(
        {
            "url": "http://site.test",
            "headers": {
                "Content-Security-Policy": "x",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        }
    ) == (0, [])


def test_score_web_headers_no_headers_no_finding():
    assert _score_web_headers({"url": "http://site.test"}) == (0, [])
    assert _score_web_headers("not a dict") == (0, [])


def test_score_web_cookies_flags_missing_flags():
    pts, findings = _score_web_cookies(
        {"url": "https://site.test", "headers": {"Set-Cookie": "sid=abc; Path=/"}}
    )
    assert pts == 5
    missing = findings[0].evidence["missing_attributes"]
    assert missing == ["HttpOnly", "Secure", "SameSite"]


def test_score_web_cookies_secure_not_required_on_http():
    _, findings = _score_web_cookies(
        {"url": "http://site.test", "headers": {"Set-Cookie": "sid=abc; HttpOnly; SameSite=Lax"}}
    )
    # Fully hardened for an http origin -> no finding.
    assert findings == []


def test_score_web_cookies_hardened_no_finding():
    assert _score_web_cookies(
        {
            "url": "https://site.test",
            "headers": {"Set-Cookie": "sid=abc; HttpOnly; Secure; SameSite=Strict"},
        }
    ) == (0, [])


def test_score_web_cookies_no_cookie_no_finding():
    assert _score_web_cookies({"url": "https://site.test", "headers": {}}) == (0, [])


def test_score_web_active_indicators_are_low():
    pts, findings = _score_web_active(
        {
            "active": [
                {"type": "reflected_xss", "param": "q", "url": "http://x?q=...", "detail": "d"},
                {"type": "sqli_error", "param": "id", "url": "http://x?id=...", "detail": "d"},
            ]
        }
    )
    assert pts == 5
    assert {f.severity for f in findings} == {"low"}
    assert all("indicator" in f.recommendation.lower() for f in findings)


def test_score_web_forms_password_over_http():
    pts, findings = _score_web_forms(
        {
            "url": "http://site.test/login",
            "forms": [{"action": "/auth", "method": "post", "inputs": [{"name": "pw", "type": "password"}]}],
        }
    )
    assert pts == 10
    assert findings[0].severity == "medium"


def test_score_web_forms_password_over_https_ok():
    assert _score_web_forms(
        {
            "url": "https://site.test/login",
            "forms": [{"inputs": [{"type": "password"}]}],
        }
    ) == (0, [])


def test_score_web_forms_no_password_no_finding():
    assert _score_web_forms(
        {"url": "http://site.test", "forms": [{"inputs": [{"type": "text"}]}]}
    ) == (0, [])


def test_score_web_active_empty_no_finding():
    assert _score_web_active({"active": []}) == (0, [])
    assert _score_web_active({}) == (0, [])


def test_score_tls_not_ok_no_finding():
    assert _score_tls({"ok": False}) == (0, [])
    assert _score_tls("nope") == (0, [])


def test_score_tls_expired_high():
    pts, findings = _score_tls(
        {"ok": True, "host": "site.test", "port": 443, "expired": True, "not_after": "2020-01-01"}
    )
    assert pts == 25
    assert findings[0].severity == "high"
    assert findings[0].category == "tls"


def test_score_tls_expiring_soon_low():
    pts, findings = _score_tls(
        {"ok": True, "host": "site.test", "port": 443, "expired": False, "days_until_expiry": 7}
    )
    assert pts == 5
    assert findings[0].title == "TLS certificate expiring soon"


def test_score_tls_weak_protocol_and_cipher():
    pts, findings = _score_tls(
        {
            "ok": True,
            "host": "site.test",
            "port": 443,
            "days_until_expiry": 200,
            "weak_protocol": True,
            "protocol": "TLSv1",
            "supports_weak_ciphers": True,
        }
    )
    titles = {f.title for f in findings}
    assert "Weak TLS protocol negotiated" in titles
    assert "Weak TLS cipher supported" in titles
    assert pts == 30


def test_score_tls_healthy_no_finding():
    assert _score_tls(
        {
            "ok": True,
            "host": "site.test",
            "port": 443,
            "expired": False,
            "days_until_expiry": 200,
            "weak_protocol": False,
            "weak_cipher": False,
            "supports_weak_ciphers": False,
            "self_signed": False,
        }
    ) == (0, [])


def test_score_report_includes_tls_findings():
    report = _report(tls={"ok": True, "host": "site.test", "port": 443, "expired": True})
    summary = score_report(report)
    assert any(f.category == "tls" and f.severity == "high" for f in summary.findings)


def test_score_privesc_levels():
    assert _score_privesc({"score": {"score": 65, "level": "high", "reasons": []}})[0] == 25
    assert _score_privesc({"score": {"score": 40, "level": "medium", "reasons": []}})[0] == 15
    assert _score_privesc({"score": {"score": 10}})[0] == 0
    assert _score_privesc({}) == (0, [])


def test_score_recon_tls_flags_failures():
    fp = {"fingerprint": {"443": {"notes": ["tls_cert_verification_failed"]}, "80": {"notes": []}}}
    pts, findings = _score_recon_tls(fp)
    assert pts == 10
    assert findings[0].evidence["ports"] == ["443"]


def test_score_recon_tls_no_failures():
    assert _score_recon_tls({"fingerprint": {"80": {"notes": []}}}) == (0, [])
    assert _score_recon_tls({}) == (0, [])


def test_score_web_tech_lists_hints():
    findings = _score_web_tech({"tech": {"ok": True, "hints": ["nginx", "php"]}})
    assert findings[0].category == "web"
    assert findings[0].evidence["hints"] == ["nginx", "php"]


def test_score_web_tech_requires_ok_and_hints():
    assert _score_web_tech({"tech": {"ok": False, "hints": ["x"]}}) == []
    assert _score_web_tech({"tech": {"ok": True, "hints": []}}) == []


def test_score_report_end_to_end_and_clamped():
    report = _report(
        secrets={"max_risk": 9, "count": 2},
        privesc={"score": {"score": 65, "level": "high", "reasons": ["sudo"]}},
        recon={"fingerprint": {"443": {"notes": ["tls_cert_verification_failed"]}}},
        web={"tech": {"ok": True, "hints": ["nginx"]}},
        plugins={
            "p": {
                "findings": [
                    {"category": "c", "title": "t", "severity": "critical"},
                    {"category": "c", "title": "t", "severity": "critical"},  # dup
                ]
            }
        },
    )
    summary = score_report(report)
    assert 0 <= summary.score <= 100
    # secrets(35)+privesc(25)+tls(10)+plugins(30 capped) clamps at 100.
    assert summary.score == 100
    assert summary.level == "high"
    categories = {f.category for f in summary.findings}
    assert {"secrets", "privesc", "recon", "web", "c"} <= categories


def test_plugin_severity_points_exact():
    from hwatlib.findings import _plugin_severity_points

    assert _plugin_severity_points("critical") == 30
    assert _plugin_severity_points("high") == 20
    assert _plugin_severity_points("medium") == 10
    assert _plugin_severity_points("low") == 5
    assert _plugin_severity_points("info") == 0
    assert _plugin_severity_points("bogus") == 0


def test_score_plugins_caps_at_30():
    from hwatlib.findings import _score_plugins

    payload = {
        "p": {
            "findings": [
                {"category": "c", "title": f"t{i}", "severity": "critical"}
                for i in range(5)
            ]
        }
    }
    points, findings = _score_plugins(payload)
    assert points == 30  # capped even though 5*30 = 150
    assert len(findings) == 5


def test_score_level_exact_boundaries():
    from hwatlib.findings import _score_level

    assert _score_level(70) == "high"
    assert _score_level(69) == "medium"
    assert _score_level(40) == "medium"
    assert _score_level(39) == "low"
    assert _score_level(15) == "low"
    assert _score_level(14) == "info"


def test_score_report_empty_is_info():
    summary = score_report(_report())
    assert summary.score == 0
    assert summary.level == "info"
