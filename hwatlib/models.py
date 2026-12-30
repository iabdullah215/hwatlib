from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

# -----------------
# Common helpers
# -----------------


def to_dict(obj: Any) -> Any:
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return obj.to_dict()
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    return obj


# -----------------
# Recon
# -----------------


@dataclass
class NmapResult:
    ok: bool
    output: str = ""
    open_tcp: List[int] = field(default_factory=list)
    open_udp: List[int] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PortScanResult:
    host: str
    open_ports: List[int] = field(default_factory=list)
    scanned: int = 0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReconResult:
    target: str
    ok: bool = True
    ip: Optional[str] = None
    nmap: Optional[NmapResult] = None
    banners: Dict[int, Optional[str]] = field(default_factory=dict)
    fingerprint: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        # normalize int keys for JSON
        d["banners"] = {str(k): v for k, v in (self.banners or {}).items()}
        return d


@dataclass
class TlsCertInfo:
    ok: bool
    host: str
    port: int
    subject: Optional[str] = None
    issuer: Optional[str] = None
    sans: List[str] = field(default_factory=list)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    expired: bool = False
    self_signed: bool = False
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    cipher_bits: Optional[int] = None
    weak_protocol: bool = False
    weak_cipher: bool = False
    supports_weak_ciphers: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# -----------------
# DNS
# -----------------


@dataclass
class ZoneTransferResult:
    ok: bool
    nameservers: List[str] = field(default_factory=list)
    results: Dict[str, Any] = field(default_factory=dict)
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DnsResultTyped:
    ok: bool = True
    subdomains: Dict[str, str] = field(default_factory=dict)
    reverse: Dict[str, str] = field(default_factory=dict)
    zone_transfer: Optional[ZoneTransferResult] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.zone_transfer is not None:
            d["zone_transfer"] = self.zone_transfer.to_dict()
        return d


# -----------------
# Web
# -----------------


@dataclass
class WebFormField:
    name: Optional[str]
    type: Optional[str]
    value: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WebForm:
    action: Optional[str]
    method: str
    inputs: List[WebFormField] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "method": self.method,
            "inputs": [i.to_dict() for i in self.inputs],
        }


@dataclass
class WebFetchResult:
    headers: Dict[str, str] = field(default_factory=dict)
    forms: List[WebForm] = field(default_factory=list)
    js: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "headers": dict(self.headers),
            "forms": [f.to_dict() for f in self.forms],
            "js": list(self.js),
        }


@dataclass
class TechFingerprint:
    ok: bool
    server: Optional[str] = None
    x_powered_by: Optional[str] = None
    cookies: List[str] = field(default_factory=list)
    hints: List[str] = field(default_factory=list)
    technologies: List[Dict[str, str]] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SitemapDiscovery:
    robots_url: str
    sitemap_xml_url: str
    robots_sitemaps: List[str] = field(default_factory=list)
    sitemap_xml_locs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CrawlResult:
    base: str
    count: int
    links: List[str] = field(default_factory=list)
    sitemaps: Optional[SitemapDiscovery] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.sitemaps is not None:
            d["sitemaps"] = self.sitemaps.to_dict()
        return d


@dataclass
class OpenApiEndpoint:
    path: str
    methods: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class OpenApiDiscovery:
    ok: bool = False
    spec_url: Optional[str] = None
    spec_type: Optional[str] = None  # "openapi" | "swagger"
    version: Optional[str] = None
    title: Optional[str] = None
    endpoint_count: int = 0
    endpoints: List[OpenApiEndpoint] = field(default_factory=list)
    checked: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DirEntry:
    url: str
    status: int
    length: int = 0
    redirect: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DirBruteResult:
    base: str
    tested: int = 0
    found: List[DirEntry] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["found"] = [e.to_dict() for e in self.found]
        return d


@dataclass
class WebResult:
    ok: bool = True
    url: Optional[str] = None
    fetch: Optional[WebFetchResult] = None
    tech: Optional[TechFingerprint] = None
    sitemap: Optional[CrawlResult] = None
    openapi: Optional[OpenApiDiscovery] = None
    active: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "url": self.url,
            "error": self.error,
            "headers": {} if self.fetch is None else self.fetch.headers,
            "forms": [] if self.fetch is None else [f.to_dict() for f in self.fetch.forms],
            "js": [] if self.fetch is None else list(self.fetch.js),
            "tech": None if self.tech is None else self.tech.to_dict(),
            "sitemap": None if self.sitemap is None else self.sitemap.to_dict(),
            "openapi": None if self.openapi is None else self.openapi.to_dict(),
            "active": list(self.active),
        }


# -----------------
# Secrets
# -----------------


@dataclass
class SecretsSummary:
    count: int
    by_kind: Dict[str, int] = field(default_factory=dict)
    max_risk: int = 0
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# -----------------
# Privesc
# -----------------


@dataclass
class PrivescScore:
    score: int
    level: str
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PrivescResult:
    ok: bool = True
    raw: Dict[str, Any] = field(default_factory=dict)
    score: Optional[PrivescScore] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "error": self.error,
            "raw": dict(self.raw),
            "score": None if self.score is None else self.score.to_dict(),
        }
