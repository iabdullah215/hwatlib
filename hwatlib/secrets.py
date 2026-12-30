from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple

from .models import SecretsSummary

DEFAULT_EXTS = {
    # Config / data files.
    ".env", ".ini", ".conf", ".cfg", ".yaml", ".yml", ".json", ".txt",
    ".toml", ".xml", ".properties",
    # Key material.
    ".pem", ".key",
    # Source files (secrets are often hardcoded here).
    ".py", ".js", ".ts", ".rb", ".go", ".java", ".php", ".sh",
}
DEFAULT_NAMES = {".env", "config", "settings", "secrets", "credentials"}


SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    # High-confidence, structured tokens (low false-positive rate).
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), 10),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 9),
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"), 9),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), 8),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 8),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 8),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"), 8),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 7),
    ("basic_auth_url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^:@/\s]+:[^@/\s]+@", re.I), 7),
    # Lower-confidence, keyword-anchored assignments (placeholder-filtered).
    ("generic_api_key", re.compile(r"(?i)\b(api[_-]?key|token|secret)\b\s*[:=]\s*['\"]?([a-z0-9_-]{12,})"), 6),
    ("password_assignment", re.compile(r"(?i)\b(pass(word)?|pwd)\b\s*[:=]\s*['\"]?([^'\"\s]{6,})"), 7),
]

# Obvious non-secrets: placeholders, templating markers and sample values. A
# matched value equal to one of these is dropped, which is where keyword-anchored
# patterns (password=/api_key=) otherwise generate their false positives.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:"
    r"x+|changeme|change[_-]?me|your[_-]?\w+|example\w*|sample\w*|test\w*|"
    r"placeholder|dummy|none|null|redacted|secret|password|token|"
    r"\.{3,}|<[^>]+>|\$\{[^}]+\}|\$\([^)]+\)|%\([^)]+\)s|\{\{[^}]+\}\}"
    r")$"
)

# Token shape considered for the opt-in entropy scan.
_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_ENTROPY_THRESHOLD = 4.0


def _shannon_entropy(value: str) -> float:
    """Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value.strip().strip("'\"")))


@dataclass
class SecretFinding:
    path: str
    line: int
    kind: str
    risk: int
    preview: str


def _redact(value: str) -> str:
    if value is None:
        return ""
    v = str(value)
    if len(v) <= 6:
        return "***"
    return v[:3] + "..." + v[-2:]


def _candidate_file(path: str, *, exts=DEFAULT_EXTS) -> bool:
    base = os.path.basename(path).lower()
    _root, ext = os.path.splitext(base)
    if base in DEFAULT_NAMES:
        return True
    if ext in exts:
        return True
    return False


def _iter_dir_files(dir_path: str) -> Iterable[str]:
    for root, _dirs, files in os.walk(dir_path):
        for name in files:
            yield os.path.join(root, name)


def _iter_candidate_files(paths: Iterable[str], *, max_files: int) -> Iterable[str]:
    scanned = 0
    for p in paths:
        if scanned >= max_files:
            return

        file_iter = _iter_dir_files(p) if os.path.isdir(p) else [p]
        for file_path in file_iter:
            if scanned >= max_files:
                return
            if not (os.path.isfile(file_path) and _candidate_file(file_path)):
                continue
            yield file_path
            scanned += 1


def scan_paths(
    paths: Iterable[str],
    *,
    max_files: int = 500,
    max_file_size_bytes: int = 2_000_000,
    entropy: bool = False,
) -> List[SecretFinding]:
    """Scan candidate files for secrets.

    With ``entropy=True``, additionally flags long high-entropy tokens that no
    named pattern matched. It is opt-in because entropy scanning is noisier
    (hashes, UUIDs and minified code can trip it).
    """
    findings: List[SecretFinding] = []

    for file_path in _iter_candidate_files(paths, max_files=max_files):
        _scan_file(file_path, findings, max_file_size_bytes=max_file_size_bytes, entropy=entropy)

    return findings


def _scan_file(
    path: str, findings: List[SecretFinding], *, max_file_size_bytes: int, entropy: bool = False
) -> None:
    try:
        if os.path.getsize(path) > max_file_size_bytes:
            return
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, start=1):
                matched_spans: List[Tuple[int, int]] = []
                for kind, pat, risk in SECRET_PATTERNS:
                    m = pat.search(line)
                    if not m:
                        continue

                    # Pick last capturing group as the likely secret value.
                    value = m.group(m.lastindex) if m.lastindex else m.group(0)
                    if _is_placeholder(value):
                        continue
                    matched_spans.append(m.span())
                    findings.append(
                        SecretFinding(
                            path=path,
                            line=idx,
                            kind=kind,
                            risk=risk,
                            preview=_redact(value),
                        )
                    )

                if entropy:
                    _scan_entropy_line(path, idx, line, matched_spans, findings)
    except Exception:
        return


def _scan_entropy_line(
    path: str,
    idx: int,
    line: str,
    matched_spans: List[Tuple[int, int]],
    findings: List[SecretFinding],
) -> None:
    for m in _ENTROPY_TOKEN.finditer(line):
        token = m.group(0)
        # Skip tokens already reported by a named pattern (avoid duplicates).
        if any(s <= m.start() < e for s, e in matched_spans):
            continue
        if _is_placeholder(token):
            continue
        if _shannon_entropy(token) >= _ENTROPY_THRESHOLD:
            findings.append(
                SecretFinding(
                    path=path,
                    line=idx,
                    kind="high_entropy_string",
                    risk=5,
                    preview=_redact(token),
                )
            )


def summarize(findings: List[SecretFinding]) -> SecretsSummary:
    by_kind: Dict[str, int] = {}
    max_risk = 0
    for f in findings:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
        max_risk = max(max_risk, f.risk)

    return SecretsSummary(
        count=len(findings),
        by_kind=by_kind,
        max_risk=max_risk,
        findings=[
            {"path": f.path, "line": f.line, "kind": f.kind, "risk": f.risk, "preview": f.preview}
            for f in findings[:200]
        ],
    )


def summarize_dict(findings: List[SecretFinding]) -> Dict[str, object]:
    return summarize(findings).to_dict()
