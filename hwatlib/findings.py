from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .models import to_dict as _to_dict
from .report import HwatReport

Severity = str  # "info" | "low" | "medium" | "high" | "critical"


@dataclass
class Finding:
    category: str
    title: str
    severity: Severity
    evidence: Optional[Dict[str, Any]] = None
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RiskSummary:
    score: int
    level: Severity
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "findings": [f.to_dict() for f in self.findings],
        }


def score_report(report: HwatReport) -> RiskSummary:
    """Best-effort scoring across recon/web/secrets/privesc.

    Heuristics are intentionally conservative and read-only.
    """

    score = 0
    findings: List[Finding] = []

    s_score, s_findings = _score_secrets(_to_dict(report.secrets))
    score += s_score
    findings.extend(s_findings)

    p_score, p_findings = _score_privesc(_to_dict(report.privesc))
    score += p_score
    findings.extend(p_findings)

    r_score, r_findings = _score_recon_tls(_to_dict(report.recon))
    score += r_score
    findings.extend(r_findings)

    web_dict = _to_dict(report.web)
    w_findings = _score_web_tech(web_dict)
    findings.extend(w_findings)

    h_score, h_findings = _score_web_headers(web_dict)
    score += h_score
    findings.extend(h_findings)

    c_score, c_findings = _score_web_cookies(web_dict)
    score += c_score
    findings.extend(c_findings)

    a_score, a_findings = _score_web_active(web_dict)
    score += a_score
    findings.extend(a_findings)

    f_score, f_findings = _score_web_forms(web_dict)
    score += f_score
    findings.extend(f_findings)

    t_score, t_findings = _score_tls(_to_dict(report.tls))
    score += t_score
    findings.extend(t_findings)

    pl_score, pl_findings = _score_plugins(_to_dict(report.plugins))
    score += pl_score
    findings.extend(pl_findings)

    score = max(0, min(100, score))
    return RiskSummary(score=score, level=_score_level(score), findings=findings)


def _score_plugins(plugins_obj: Any) -> tuple[int, List[Finding]]:
    plugins = plugins_obj if isinstance(plugins_obj, dict) else {}

    extracted: List[Finding] = []
    for plugin_name, payload in plugins.items():
        if not isinstance(payload, dict):
            continue
        raw_findings = payload.get("findings")
        if not isinstance(raw_findings, list):
            continue

        for raw in raw_findings:
            if not isinstance(raw, dict):
                continue
            category = raw.get("category")
            title = raw.get("title")
            severity = raw.get("severity")
            if not (isinstance(category, str) and isinstance(title, str) and isinstance(severity, str)):
                continue
            evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else None
            if evidence is None:
                evidence = {}
            # Preserve evidence while also noting the plugin name.
            evidence = dict(evidence)
            evidence.setdefault("plugin", str(plugin_name))

            recommendation = raw.get("recommendation")
            extracted.append(
                Finding(
                    category=category,
                    title=title,
                    severity=severity,
                    evidence=evidence,
                    recommendation=recommendation if isinstance(recommendation, str) else "",
                )
            )

    extracted = _dedupe_finding_objs(extracted)

    points = 0
    for f in extracted:
        points += _plugin_severity_points(f.severity)

    # Conservative cap so plugins can't dominate the overall score.
    points = min(points, 30)
    return points, extracted


def _plugin_severity_points(severity: Severity) -> int:
    sev = str(severity).strip().lower()
    if sev == "critical":
        return 30
    if sev == "high":
        return 20
    if sev == "medium":
        return 10
    if sev == "low":
        return 5
    return 0


def _dedupe_finding_objs(findings: List[Finding]) -> List[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: List[Finding] = []
    for f in findings:
        key = (str(f.category or ""), str(f.title or ""), str(f.severity or ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _score_level(score: int) -> Severity:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def _score_secrets(secrets_obj: Any) -> tuple[int, List[Finding]]:
    secrets = secrets_obj if isinstance(secrets_obj, dict) else {}
    max_risk = int(secrets.get("max_risk") or 0)
    if max_risk >= 9:
        return (
            35,
            [
                Finding(
                    category="secrets",
                    title="High-confidence secret patterns found",
                    severity="high",
                    evidence={"max_risk": max_risk, "count": secrets.get("count")},
                    recommendation="Rotate exposed credentials and remove secrets from disk/history.",
                )
            ],
        )
    if max_risk >= 7:
        return (
            20,
            [
                Finding(
                    category="secrets",
                    title="Potential secrets found",
                    severity="medium",
                    evidence={"max_risk": max_risk, "count": secrets.get("count")},
                    recommendation="Review findings and rotate/lock down any real secrets.",
                )
            ],
        )
    return 0, []


def _score_privesc(privesc_obj: Any) -> tuple[int, List[Finding]]:
    pr = privesc_obj if isinstance(privesc_obj, dict) else {}
    score_dict = pr.get("score") if isinstance(pr, dict) else None
    if not isinstance(score_dict, dict):
        return 0, []

    pr_score = int(score_dict.get("score") or 0)
    pr_level: Severity = str(score_dict.get("level") or "info")
    reasons = score_dict.get("reasons")

    if pr_score >= 60:
        return (
            25,
            [
                Finding(
                    category="privesc",
                    title="High privesc opportunity indicators",
                    severity="high",
                    evidence={"score": pr_score, "level": pr_level, "reasons": reasons},
                    recommendation="Validate sudo/SUID vectors and harden system permissions.",
                )
            ],
        )
    if pr_score >= 30:
        return (
            15,
            [
                Finding(
                    category="privesc",
                    title="Some privesc opportunity indicators",
                    severity="medium",
                    evidence={"score": pr_score, "level": pr_level, "reasons": reasons},
                    recommendation="Investigate listed privesc hints and harden accordingly.",
                )
            ],
        )

    return 0, []


def _score_recon_tls(recon_obj: Any) -> tuple[int, List[Finding]]:
    recon = recon_obj if isinstance(recon_obj, dict) else {}
    fp = recon.get("fingerprint") if isinstance(recon, dict) else None
    if not isinstance(fp, dict):
        return 0, []

    failures: List[str] = []
    for port, info in fp.items():
        if not isinstance(info, dict):
            continue
        notes = info.get("notes") or []
        if "tls_cert_verification_failed" in notes:
            failures.append(str(port))

    if not failures:
        return 0, []

    return (
        10,
        [
            Finding(
                category="recon",
                title="TLS certificate verification failures observed",
                severity="low",
                evidence={"ports": failures},
                recommendation="Verify certificates/hostnames; misconfig may enable MITM in some contexts.",
            )
        ],
    )


def _score_web_tech(web_obj: Any) -> List[Finding]:
    web = web_obj if isinstance(web_obj, dict) else {}
    tech = web.get("tech") if isinstance(web, dict) else None
    if not (isinstance(tech, dict) and tech.get("ok") is True):
        return []

    hints = tech.get("hints")
    if not (isinstance(hints, list) and hints):
        return []

    return [
        Finding(
            category="web",
            title="Technology hints detected",
            severity="info",
            evidence={"hints": hints, "server": tech.get("server"), "x_powered_by": tech.get("x_powered_by")},
            recommendation="Use these hints to guide further targeted testing.",
        )
    ]


# Response headers checked on every scanned origin. HSTS is handled separately
# because it is only meaningful over HTTPS (flagging it on an http:// target
# would be a false positive).
_SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}


def _web_headers(web: Dict[str, Any]) -> Dict[str, str]:
    headers = web.get("headers")
    if not isinstance(headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _score_web_headers(web_obj: Any) -> tuple[int, List[Finding]]:
    """Flag standard security response headers that are absent.

    Deterministic and confirmable from a single response: each header is either
    present or not. HSTS is only checked when the scanned URL is HTTPS.
    """
    web = web_obj if isinstance(web_obj, dict) else {}
    headers = _web_headers(web)
    if not headers:
        return 0, []

    missing = [label for key, label in _SECURITY_HEADERS.items() if key not in headers]

    url = str(web.get("url") or "")
    if url.lower().startswith("https://") and "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security")

    if not missing:
        return 0, []

    return (
        5,
        [
            Finding(
                category="web",
                title="Missing security response headers",
                severity="low",
                evidence={"missing": sorted(missing)},
                recommendation=(
                    "Set the listed headers, e.g. X-Frame-Options: DENY, "
                    "X-Content-Type-Options: nosniff, a Content-Security-Policy, "
                    "and HSTS on HTTPS origins."
                ),
            )
        ],
    )


def _score_web_cookies(web_obj: Any) -> tuple[int, List[Finding]]:
    """Flag a Set-Cookie that is missing the Secure or HttpOnly attribute.

    Best-effort: ``requests`` merges multiple Set-Cookie headers into one
    comma-joined value, so for several cookies this reports that *some* cookie
    lacks a flag rather than naming each. For the common single-cookie case it
    is exact. Secure is only expected on HTTPS origins.
    """
    web = web_obj if isinstance(web_obj, dict) else {}
    headers = _web_headers(web)
    set_cookie = headers.get("set-cookie")
    if not set_cookie:
        return 0, []

    value = set_cookie.lower()
    url = str(web.get("url") or "")
    is_https = url.lower().startswith("https://")

    missing: List[str] = []
    if "httponly" not in value:
        missing.append("HttpOnly")
    if is_https and "secure" not in value:
        missing.append("Secure")
    if "samesite" not in value:
        missing.append("SameSite")

    if not missing:
        return 0, []

    return (
        5,
        [
            Finding(
                category="web",
                title="Cookie set without recommended security attributes",
                severity="low",
                evidence={"missing_attributes": missing},
                recommendation=(
                    "Set HttpOnly (and Secure on HTTPS) on session cookies and an "
                    "explicit SameSite policy."
                ),
            )
        ],
    )


def _score_web_forms(web_obj: Any) -> tuple[int, List[Finding]]:
    """Flag a password form served over cleartext HTTP.

    Deterministic: if the scanned URL is http:// and a form contains an
    ``<input type="password">``, credentials would transit in cleartext.
    """
    web = web_obj if isinstance(web_obj, dict) else {}
    url = str(web.get("url") or "")
    if not url.lower().startswith("http://"):
        return 0, []

    forms = web.get("forms")
    if not isinstance(forms, list):
        return 0, []

    for form in forms:
        if not isinstance(form, dict):
            continue
        inputs = form.get("inputs")
        if not isinstance(inputs, list):
            continue
        if any(isinstance(i, dict) and str(i.get("type") or "").lower() == "password" for i in inputs):
            return (
                10,
                [
                    Finding(
                        category="web",
                        title="Password form served over cleartext HTTP",
                        severity="medium",
                        evidence={"url": url, "action": form.get("action")},
                        recommendation="Serve the form over HTTPS and submit to an HTTPS action.",
                    )
                ],
            )
    return 0, []


_ACTIVE_TITLES = {
    "reflected_xss": "Reflected input indicator (unescaped)",
    "sqli_error": "SQL error indicator (payload-triggered)",
    "lfi": "Local file inclusion indicator",
}


def _score_web_active(web_obj: Any) -> tuple[int, List[Finding]]:
    """Turn opt-in active-probe hits into *indicator* findings.

    These come from sending test payloads and are unconfirmed by design, so
    they are reported at ``low`` with explicit "indicator" wording — never as
    confirmed high/critical findings. Present only when the caller ran
    ``web.scan(active=True)``; absent from the safe-by-default report.
    """
    web = web_obj if isinstance(web_obj, dict) else {}
    active = web.get("active")
    if not isinstance(active, list) or not active:
        return 0, []

    findings: List[Finding] = []
    for item in active:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "")
        title = _ACTIVE_TITLES.get(kind, "Active probe indicator")
        findings.append(
            Finding(
                category="web",
                title=title,
                severity="low",
                evidence={
                    "param": item.get("param"),
                    "url": item.get("url"),
                    "detail": item.get("detail"),
                },
                recommendation="Indicator from an active probe; confirm manually before reporting.",
            )
        )
    return (5 if findings else 0), findings


# Certificate is treated as expiring soon within this many days.
_TLS_EXPIRY_WARN_DAYS = 14


def _score_tls(tls_obj: Any) -> tuple[int, List[Finding]]:
    """Turn TLS inspection output into findings.

    Each condition is directly observed from the negotiated connection and
    certificate (expired, weak protocol/cipher, self-signed, near expiry), so
    the findings are confirmable. A failed/absent TLS service (``ok`` false)
    yields nothing.
    """
    tls = tls_obj if isinstance(tls_obj, dict) else {}
    if tls.get("ok") is not True:
        return 0, []

    host = tls.get("host")
    port = tls.get("port")

    def _where() -> Dict[str, Any]:
        return {"host": host, "port": port}

    score = 0
    findings: List[Finding] = []

    if tls.get("expired") is True:
        score += 25
        findings.append(
            Finding(
                category="tls",
                title="TLS certificate expired",
                severity="high",
                evidence={**_where(), "not_after": tls.get("not_after")},
                recommendation="Renew the certificate.",
            )
        )
    else:
        days = tls.get("days_until_expiry")
        if isinstance(days, int) and 0 <= days <= _TLS_EXPIRY_WARN_DAYS:
            score += 5
            findings.append(
                Finding(
                    category="tls",
                    title="TLS certificate expiring soon",
                    severity="low",
                    evidence={**_where(), "days_until_expiry": days, "not_after": tls.get("not_after")},
                    recommendation="Renew the certificate before it expires.",
                )
            )

    if tls.get("weak_protocol") is True:
        score += 15
        findings.append(
            Finding(
                category="tls",
                title="Weak TLS protocol negotiated",
                severity="medium",
                evidence={**_where(), "protocol": tls.get("protocol")},
                recommendation="Disable SSLv3/TLS 1.0/1.1; require TLS 1.2+.",
            )
        )

    if tls.get("weak_cipher") is True or tls.get("supports_weak_ciphers") is True:
        score += 15
        findings.append(
            Finding(
                category="tls",
                title="Weak TLS cipher supported",
                severity="medium",
                evidence={
                    **_where(),
                    "cipher": tls.get("cipher"),
                    "supports_weak_ciphers": tls.get("supports_weak_ciphers"),
                },
                recommendation="Disable export/NULL/RC4/3DES and other weak ciphers.",
            )
        )

    if tls.get("self_signed") is True:
        score += 5
        findings.append(
            Finding(
                category="tls",
                title="Self-signed TLS certificate",
                severity="low",
                evidence={**_where(), "subject": tls.get("subject")},
                recommendation="Use a certificate from a trusted CA.",
            )
        )

    return score, findings
