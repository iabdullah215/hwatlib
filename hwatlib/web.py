import argparse
import asyncio
import csv
import json
import re
import urllib.parse
import warnings
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import defusedxml.ElementTree as ET
import requests
from bs4 import BeautifulSoup

from . import techrules
from .async_http import AsyncHttpClient
from .http import HttpClient
from .models import (
    CrawlResult,
    DirBruteResult,
    DirEntry,
    OpenApiDiscovery,
    OpenApiEndpoint,
    SitemapDiscovery,
    TechFingerprint,
    WebFetchResult,
    WebForm,
    WebFormField,
    WebResult,
)
from .utils import authorized_use_banner, get_logger, setup_logger

HTML_PARSER = "html.parser"


logger = get_logger()


def _normalize_target(target: str) -> str:
    return target if target.startswith("http://") or target.startswith("https://") else "http://" + target


def _attr_str(value: Any) -> Optional[str]:
    """Coerce a BeautifulSoup attribute value to Optional[str].

    Multi-valued attributes (e.g. ``class``) are returned by bs4 as a list;
    join them so callers always get a plain string or None.
    """
    if value is None or isinstance(value, str):
        return value
    return " ".join(str(v) for v in value)


def _parse_forms_from_html(html: str) -> List[WebForm]:
    soup = BeautifulSoup(html or "", HTML_PARSER)
    forms: List[WebForm] = []
    for form in soup.find_all("form"):
        action = _attr_str(form.get("action"))
        method = (_attr_str(form.get("method")) or "GET").upper()
        inputs: List[WebFormField] = []
        for i in form.find_all(["input", "textarea", "select"]):
            inputs.append(
                WebFormField(
                    name=_attr_str(i.get("name")),
                    type=_attr_str(i.get("type")),
                    value=_attr_str(i.get("value")),
                )
            )
        forms.append(WebForm(action=action, method=method, inputs=inputs))
    return forms


def _extract_script_urls(base: str, html: str) -> List[str]:
    soup = BeautifulSoup(html or "", HTML_PARSER)
    scripts: List[str] = []
    for tag in soup.find_all("script"):
        src = _attr_str(tag.get("src"))
        if src:
            scripts.append(urllib.parse.urljoin(base, src))
    return scripts


def _build_web_fetch_result(base: str, headers: Mapping[str, Any], html: str) -> WebFetchResult:
    return WebFetchResult(
        headers={str(k): str(v) for k, v in (headers or {}).items()},
        forms=_parse_forms_from_html(html),
        js=_extract_script_urls(base, html),
    )


def canonicalize_url(url: str) -> str:
    """Canonicalize a URL for dedupe purposes (best-effort)."""

    try:
        u = urllib.parse.urlsplit(url)
        scheme = (u.scheme or "http").lower()
        netloc = u.netloc.lower()
        path = u.path or "/"
        query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
        # drop fragments
        return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    except ValueError as e:
        logger.debug("URL canonicalization failed url=%s error=%s", url, e)
        return url


def _same_host(base: str, url: str) -> bool:
    """True only when ``url`` has the exact same host as ``base``.

    Uses parsed hostnames, not substring/prefix matching, so lookalike hosts
    such as ``example.com.evil.com`` (substring) or ``example.com`` as a prefix
    of ``example.community`` are correctly treated as out of scope. Keeping the
    crawler on-host matters for offensive tooling: following an off-scope link
    can mean touching an asset you have no authorization to test.
    """

    try:
        base_host = urllib.parse.urlsplit(base).hostname
        url_host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return False
    return base_host is not None and base_host == url_host


# Signatures of actual database error messages. Deliberately narrow: matching
# bare words like "database" or "syntax" against a response body flags any page
# that merely mentions them, which is exactly the kind of unconfirmable
# false-positive a triager rejects. These strings only appear in real backend
# errors.
_SQL_ERROR_SIGNATURES = re.compile(
    r"(you have an error in your sql syntax"
    r"|warning:\s*\w*_?(?:mysqli?|pg|sqlite|mssql|oci)"
    r"|unclosed quotation mark after the character string"
    r"|quoted string not properly terminated"
    r"|sqlstate\["
    r"|ora-\d{5}"
    r"|psql:|pg_query|pg::"
    r"|sqlite3?\.(?:operational|programming)error"
    r"|odbc\s+sql\s+server\s+driver"
    r"|microsoft ole db provider for sql server"
    r"|supplied argument is not a valid mysql)",
    re.I,
)


class WebScanner:
    """Legacy convenience scanner.

    .. deprecated::
        ``WebScanner`` predates the rate-limited, client-driven functional API
        (:func:`scan`, :func:`crawl`, :func:`dir_bruteforce`, :func:`fetch_all`
        and their async variants) and lacks its rate limiting, concurrency,
        timeout/proxy configuration and typed results. Prefer those functions,
        passing an :class:`hwatlib.http.HttpClient`. This class is kept for one
        release for backwards compatibility and will be removed.
    """

    def __init__(self, target, wordlist=None):
        warnings.warn(
            "WebScanner is deprecated; use the functional web API "
            "(web.scan/crawl/dir_bruteforce with an HttpClient) instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        self.target = _normalize_target(target)
        self.wordlist = wordlist
        self.visited = set()
        self.found_links = []
        self.session = requests.Session()

    # ---------------- CRAWLER ----------------
    def crawl(self, depth=2):
        logger.info("Crawling %s (depth=%s)", self.target, depth)
        self._crawl(self.target, depth)

    def _crawl(self, url, depth):
        if depth == 0 or url in self.visited:
            return
        try:
            resp = self.session.get(url, timeout=5)
            self.visited.add(url)
            soup = BeautifulSoup(resp.text, HTML_PARSER)
            for link in soup.find_all("a", href=True):
                href = _attr_str(link.get("href"))
                if href is None:
                    continue
                abs_url = urllib.parse.urljoin(url, href)
                if _same_host(self.target, abs_url) and abs_url not in self.visited:
                    self.found_links.append(abs_url)
                    logger.info("[link] %s", abs_url)
                    self._crawl(abs_url, depth - 1)
        except requests.RequestException as e:
            logger.warning("Crawl error: %s", e)

    # ---------------- DIRECTORY BRUTEFORCE ----------------
    def dir_bruteforce(self):
        if not self.wordlist:
            logger.warning("No wordlist provided for directory brute force")
            return
        logger.info("Directory brute force on %s", self.target)
        with open(self.wordlist, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                path = line.strip()
                url = urllib.parse.urljoin(self.target, path)
                try:
                    r = self.session.get(url, timeout=3)
                    if r.status_code == 200:
                        logger.info("[dir] %s (%s)", url, r.status_code)
                except requests.RequestException as e:
                    logger.debug("Dir bruteforce request failed url=%s error=%s", url, e)

    # ---------------- PARAMETER DISCOVERY ----------------
    def param_discovery(self, params: Optional[List[str]] = None):
        logger.info("Parameter discovery on %s", self.target)
        scan_params = params if params is not None else ["id", "page", "q", "file"]
        for p in scan_params:
            url = f"{self.target}?{p}=test"
            try:
                r = self.session.get(url, timeout=3)
                if r.status_code == 200:
                    logger.info("[param] %s -> %s bytes", url, len(r.text))
            except requests.RequestException as e:
                logger.debug("Param discovery request failed url=%s error=%s", url, e)

    # ---------------- HEADER ANALYSIS ----------------
    def analyze_headers(self):
        logger.info("Analyzing headers for %s", self.target)
        try:
            r = self.session.get(self.target, timeout=5)
            for h, v in r.headers.items():
                logger.info("%s: %s", h, v)
            missing = []
            for sec in [
                "Content-Security-Policy",
                "X-Frame-Options",
                "X-XSS-Protection",
                "Strict-Transport-Security",
            ]:
                if sec not in r.headers:
                    missing.append(sec)
            if missing:
                logger.warning("Missing security headers: %s", ", ".join(missing))
        except requests.RequestException as e:
            logger.warning("Header analysis failed: %s", e)

    # ---------------- BASIC VULN INDICATORS ----------------
    # These are *indicators*, not confirmed findings. Each reports a single
    # observable fact (payload reflected unescaped; a DB error appeared only
    # with the payload; a known file's contents leaked). None of them prove
    # exploitability on its own — the execution context, injection point and
    # real impact still need manual confirmation before anything is reported.
    def check_xss(self, param="q") -> bool:
        """Return True if an injected script payload is reflected *unescaped*.

        This means only that the raw ``<script>`` tag survives into the
        response body. Whether it executes depends on where it lands (HTML body
        vs. attribute vs. JS string) and on CSP — confirm manually.
        """
        logger.info("Testing XSS reflection on param %s", param)
        payload = "<script>alert(1)</script>"
        url = f"{self.target}?{param}={payload}"
        try:
            r = self.session.get(url, timeout=5)
        except requests.RequestException as e:
            logger.debug("XSS check request failed url=%s error=%s", url, e)
            return False
        if payload in r.text:
            logger.warning(
                "[indicator] payload reflected unescaped at %s "
                "(confirm execution context before reporting)",
                url,
            )
            return True
        return False

    def check_sqli(self, param="id") -> bool:
        """Return True if a DB error appears only when the payload is injected.

        A baseline request with a benign value is compared against the payload
        request: an error signature is reported only when it is *absent* from
        the baseline and *present* with the payload, so a page that merely
        contains SQL-like words in its normal output is not flagged.
        """
        logger.info("Testing SQLi error signatures on param %s", param)
        baseline_url = f"{self.target}?{param}=1"
        try:
            baseline = self.session.get(baseline_url, timeout=5)
            baseline_has_error = bool(_SQL_ERROR_SIGNATURES.search(baseline.text))
        except requests.RequestException as e:
            logger.debug("SQLi baseline request failed url=%s error=%s", baseline_url, e)
            baseline_has_error = False

        found = False
        for p in ["'", "' OR '1'='1", '" OR "1"="1']:
            url = f"{self.target}?{param}={p}"
            try:
                r = self.session.get(url, timeout=5)
            except requests.RequestException as e:
                logger.debug("SQLi check request failed url=%s error=%s", url, e)
                continue
            if _SQL_ERROR_SIGNATURES.search(r.text) and not baseline_has_error:
                logger.warning(
                    "[indicator] DB error triggered only by payload at %s "
                    "(confirm injection before reporting)",
                    url,
                )
                found = True
        return found

    def check_lfi(self, param="file") -> bool:
        """Return True if a traversal payload leaks a known system file."""
        logger.info("Testing LFI traversal on param %s", param)
        found = False
        for p in ["../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini"]:
            url = f"{self.target}?{param}={p}"
            try:
                r = self.session.get(url, timeout=5)
            except requests.RequestException as e:
                logger.debug("LFI check request failed url=%s error=%s", url, e)
                continue
            if re.search(r"root:.*:0:0:", r.text) or "[extensions]" in r.text:
                logger.warning("[indicator] system file contents leaked at %s", url)
                found = True
        return found


# ----------------
# README-compatible functional API
# ----------------

def fetch_headers(url: str, *, timeout: float = 5, session: Optional[requests.Session] = None) -> Dict[str, str]:
    """Fetch and return response headers (README: web.fetch_headers())."""

    s = session or requests.Session()
    r = s.get(_normalize_target(url), timeout=timeout)
    return dict(r.headers)


def fetch_headers_http(url: str, *, client: HttpClient, timeout: float = 5) -> Dict[str, str]:
    r = client.get(_normalize_target(url), timeout=timeout)
    return dict(r.headers)


def fetch_forms(url: str, *, timeout: float = 5, session: Optional[requests.Session] = None) -> List[WebForm]:
    """Fetch a page and extract HTML forms (README: web.fetch_forms())."""

    s = session or requests.Session()
    r = s.get(_normalize_target(url), timeout=timeout)
    return _parse_forms_from_html(r.text)


def fetch_forms_http(url: str, *, client: HttpClient, timeout: float = 5) -> List[WebForm]:
    r = client.get(_normalize_target(url), timeout=timeout)
    return _parse_forms_from_html(r.text)


def fetch_js(url: str, *, timeout: float = 5, session: Optional[requests.Session] = None) -> List[str]:
    """Fetch a page and return referenced JS URLs (README: web.fetch_js())."""

    s = session or requests.Session()
    base = _normalize_target(url)
    r = s.get(base, timeout=timeout)
    return _extract_script_urls(base, r.text)


def fetch_js_http(url: str, *, client: HttpClient, timeout: float = 5) -> List[str]:
    base = _normalize_target(url)
    r = client.get(base, timeout=timeout)
    return _extract_script_urls(base, r.text)


def fetch_all(url: str, *, timeout: float = 5, client: Optional[HttpClient] = None) -> WebFetchResult:
    """Convenience wrapper used in README (web.fetch_all()).

    If client is provided, uses the shared HttpClient options (timeout, verify, proxies, retries).
    """

    base = _normalize_target(url)
    if client is not None:
        r = client.get(base, timeout=timeout)
        return _build_web_fetch_result(base, r.headers, r.text)

    s = requests.Session()
    r = s.get(base, timeout=timeout)
    return _build_web_fetch_result(base, r.headers, r.text)


def fetch_all_dict(url: str, *, timeout: float = 5, client: Optional[HttpClient] = None) -> Dict[str, Any]:
    return fetch_all(url, timeout=timeout, client=client).to_dict()


async def fetch_all_async(url: str, *, client: Optional[AsyncHttpClient] = None) -> WebFetchResult:
    """Async version of fetch_all() using AsyncHttpClient (aiohttp)."""

    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await fetch_all_async(base, client=c)

    r = await client.get(base)
    return _build_web_fetch_result(base, r.headers, r.text)


async def fetch_all_async_dict(url: str, *, client: Optional[AsyncHttpClient] = None) -> Dict[str, Any]:
    return (await fetch_all_async(url, client=client)).to_dict()


def crawl(url: str, *, depth: int = 2, client: Optional[HttpClient] = None, timeout: float = 5) -> CrawlResult:
    """Best-effort crawler returning a simple sitemap-like output."""

    base = _normalize_target(url)

    def fetch_text(u: str) -> str:
        if client is not None:
            return client.get(u, timeout=timeout).text
        return requests.get(u, timeout=timeout).text

    found = _crawl_collect(base, depth, fetch_text)
    sitemaps = discover_sitemaps(base, client=client, timeout=timeout)
    return CrawlResult(base=base, count=len(found), links=found, sitemaps=sitemaps)


def crawl_dict(url: str, *, depth: int = 2, client: Optional[HttpClient] = None, timeout: float = 5) -> Dict[str, Any]:
    return crawl(url, depth=depth, client=client, timeout=timeout).to_dict()


async def crawl_async(
    url: str,
    *,
    depth: int = 2,
    client: Optional[AsyncHttpClient] = None,
) -> CrawlResult:
    """Async crawler returning sitemap-like output."""

    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await crawl_async(base, depth=depth, client=c)

    async def fetch_text(u: str) -> str:
        r = await client.get(u)
        return r.text

    max_conc = int(getattr(client.options, "max_concurrency", 20)) if client is not None else 20
    found = await _crawl_collect_async(base, depth, fetch_text, max_concurrency=max_conc)
    sitemaps = await discover_sitemaps_async(base, client=client)
    return CrawlResult(base=base, count=len(found), links=found, sitemaps=sitemaps)


async def crawl_async_dict(
    url: str,
    *,
    depth: int = 2,
    client: Optional[AsyncHttpClient] = None,
) -> Dict[str, Any]:
    return (await crawl_async(url, depth=depth, client=client)).to_dict()


def _take_crawl_batch(
    queue: List[tuple[str, int]],
    visited: set[str],
    *,
    batch_size: int,
) -> List[tuple[str, int]]:
    batch: List[tuple[str, int]] = []
    while queue and len(batch) < batch_size:
        current, d = queue.pop(0)
        if d < 0 or current in visited:
            continue
        visited.add(current)
        batch.append((current, d))
    return batch


async def _fetch_batch(fetcher, urls: List[str]) -> List[tuple[str, Optional[str]]]:
    async def fetch_one(u: str):
        try:
            return u, await fetcher(u)
        except Exception as e:
            logger.debug("Async crawl fetch failed url=%s error=%s", u, e)
            return u, None

    return await asyncio.gather(*(fetch_one(u) for u in urls))


async def _crawl_collect_async(base: str, depth: int, fetcher, *, max_concurrency: int) -> List[str]:
    visited: set[str] = set()
    found: List[str] = []
    queue: List[tuple[str, int]] = [(canonicalize_url(base), depth)]

    batch_size = max(1, int(max_concurrency or 1))

    while queue:
        batch = _take_crawl_batch(queue, visited, batch_size=batch_size)
        if not batch:
            continue

        pages = await _fetch_batch(fetcher, [u for u, _d in batch])
        depth_by_url = dict(batch)

        _process_crawled_pages(base, pages, depth_by_url, visited, found, queue)

    return sorted(set(found))


def _process_crawled_pages(
    base: str,
    pages: List[tuple[str, Optional[str]]],
    depth_by_url: Dict[str, int],
    visited: set[str],
    found: List[str],
    queue: List[tuple[str, int]],
) -> None:
    for page_url, html in pages:
        if not html:
            continue
        d = depth_by_url.get(page_url, 0)
        for link in _extract_links(base, page_url, html):
            if link in visited:
                continue
            found.append(link)
            queue.append((link, d - 1))


def _crawl_collect(base: str, depth: int, fetcher) -> List[str]:
    visited: set[str] = set()
    found: List[str] = []
    queue: List[tuple[str, int]] = [(canonicalize_url(base), depth)]

    while queue:
        current, d = queue.pop(0)
        if d < 0 or current in visited:
            continue
        visited.add(current)

        try:
            html = fetcher(current)
        except requests.RequestException as e:
            logger.debug("Crawl fetch failed url=%s error=%s", current, e)
            continue
        except Exception as e:
            logger.debug("Crawl fetcher failed url=%s error=%s", current, e)
            continue

        for link in _extract_links(base, current, html):
            if link in visited:
                continue
            found.append(link)
            queue.append((link, d - 1))

    return sorted(set(found))


def _extract_links(base: str, page_url: str, html: str) -> List[str]:
    soup = BeautifulSoup(html, HTML_PARSER)
    out: List[str] = []
    for a in soup.find_all("a", href=True):
        href = _attr_str(a.get("href"))
        if href is None:
            continue
        abs_url = urllib.parse.urljoin(page_url, href)
        abs_url = canonicalize_url(abs_url)
        if abs_url.startswith(canonicalize_url(base)):
            out.append(abs_url)
    return out


def discover_sitemaps(url: str, *, client: Optional[HttpClient] = None, timeout: float = 5) -> SitemapDiscovery:
    """Discover sitemap URLs via robots.txt and /sitemap.xml (read-only)."""

    base = _normalize_target(url)
    robots_url = urllib.parse.urljoin(base, "/robots.txt")
    sitemap_url = urllib.parse.urljoin(base, "/sitemap.xml")

    robots_text = _fetch_text(robots_url, client=client, timeout=timeout)
    robots_sitemaps = _parse_robots_sitemaps(robots_text, base) if robots_text else []

    sitemap_text = _fetch_text(sitemap_url, client=client, timeout=timeout)
    sitemap_locs = _parse_sitemap_xml_locs(sitemap_text) if sitemap_text else []

    return SitemapDiscovery(
        robots_url=robots_url,
        sitemap_xml_url=sitemap_url,
        robots_sitemaps=sorted(set(robots_sitemaps)),
        sitemap_xml_locs=sorted(set(sitemap_locs)),
    )


def discover_sitemaps_dict(url: str, *, client: Optional[HttpClient] = None, timeout: float = 5) -> Dict[str, Any]:
    return discover_sitemaps(url, client=client, timeout=timeout).to_dict()


async def discover_sitemaps_async(url: str, *, client: Optional[AsyncHttpClient] = None) -> SitemapDiscovery:
    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await discover_sitemaps_async(base, client=c)

    robots_url = urllib.parse.urljoin(base, "/robots.txt")
    sitemap_url = urllib.parse.urljoin(base, "/sitemap.xml")

    robots_text = await _fetch_text_async(robots_url, client=client)
    robots_sitemaps = _parse_robots_sitemaps(robots_text, base) if robots_text else []

    sitemap_text = await _fetch_text_async(sitemap_url, client=client)
    sitemap_locs = _parse_sitemap_xml_locs(sitemap_text) if sitemap_text else []

    return SitemapDiscovery(
        robots_url=robots_url,
        sitemap_xml_url=sitemap_url,
        robots_sitemaps=sorted(set(robots_sitemaps)),
        sitemap_xml_locs=sorted(set(sitemap_locs)),
    )


async def discover_sitemaps_async_dict(url: str, *, client: Optional[AsyncHttpClient] = None) -> Dict[str, Any]:
    return (await discover_sitemaps_async(url, client=client)).to_dict()


def export_sitemap_json(base: str, links: List[str], path: str) -> None:
    Path(path).write_text(json.dumps({"base": base, "count": len(links), "links": links}, indent=2), encoding="utf-8")


def export_sitemap_csv(base: str, links: List[str], path: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["base", base])
        w.writerow(["url"])
        for u in links:
            w.writerow([u])


def _fetch_text(url: str, *, client: Optional[HttpClient], timeout: float) -> Optional[str]:
    try:
        if client is not None:
            return client.get(url, timeout=timeout).text
        return requests.get(url, timeout=timeout).text
    except requests.RequestException as e:
        logger.debug("Failed fetching text url=%s error=%s", url, e)
        return None
    except Exception as e:
        logger.debug("Unexpected fetch_text error url=%s error=%s", url, e)
        return None


async def _fetch_text_async(url: str, *, client: AsyncHttpClient) -> Optional[str]:
    try:
        r = await client.get(url)
        return r.text
    except Exception as e:
        logger.debug("Failed fetching async text url=%s error=%s", url, e)
        return None


def _parse_robots_sitemaps(text: str, base: str) -> List[str]:
    out: List[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("sitemap:"):
            val = line.split(":", 1)[1].strip()
            out.append(canonicalize_url(urllib.parse.urljoin(base, val)))
    return out


def _parse_sitemap_xml_locs(text: str) -> List[str]:
    try:
        root = ET.fromstring(text)
        out: List[str] = []
        for el in root.iter():
            if el.tag.lower().endswith("loc") and el.text:
                out.append(canonicalize_url(el.text.strip()))
        return out
    except ET.ParseError as e:
        logger.debug("Sitemap XML parse failed error=%s", e)
        return []
    except Exception as e:
        logger.debug("Unexpected sitemap parsing error=%s", e)
        return []


# ----------------
# OpenAPI / Swagger discovery
# ----------------

# Common locations where an OpenAPI/Swagger document is exposed. Probed in order;
# discovery stops at the first valid spec.
_OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
)

_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def _parse_openapi_document(text: str) -> Optional[Dict[str, Any]]:
    """Parse an OpenAPI document from JSON, falling back to YAML if available."""
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except (json.JSONDecodeError, TypeError):
        pass
    try:
        import yaml  # type: ignore[import-untyped]  # optional; YAML-served specs

        obj = yaml.safe_load(text)
        return obj if isinstance(obj, dict) else None
    except Exception as e:
        logger.debug("OpenAPI document parse failed error=%s", e)
        return None


def _extract_openapi_endpoints(paths: Any) -> List[OpenApiEndpoint]:
    endpoints: List[OpenApiEndpoint] = []
    if not isinstance(paths, dict):
        return endpoints
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        methods = sorted(
            m.upper() for m in item.keys() if isinstance(m, str) and m.lower() in _HTTP_METHODS
        )
        if methods:
            endpoints.append(OpenApiEndpoint(path=str(path), methods=methods))
    return endpoints


def _build_openapi_discovery(
    spec_url: str, spec: Dict[str, Any], checked: List[str]
) -> Optional[OpenApiDiscovery]:
    if isinstance(spec.get("openapi"), str):
        spec_type, version = "openapi", spec["openapi"]
    elif isinstance(spec.get("swagger"), str):
        spec_type, version = "swagger", spec["swagger"]
    else:
        return None  # present and parseable, but not an OpenAPI/Swagger doc

    info_raw = spec.get("info")
    info = info_raw if isinstance(info_raw, dict) else {}
    title_raw = info.get("title")
    title = title_raw if isinstance(title_raw, str) else None
    endpoints = _extract_openapi_endpoints(spec.get("paths"))

    return OpenApiDiscovery(
        ok=True,
        spec_url=spec_url,
        spec_type=spec_type,
        version=version,
        title=title,
        endpoint_count=len(endpoints),
        endpoints=endpoints,
        checked=list(checked),
    )


def discover_openapi(
    url: str, *, client: Optional[HttpClient] = None, timeout: float = 5
) -> OpenApiDiscovery:
    """Detect and parse an OpenAPI/Swagger spec, enumerating its endpoints.

    Probes common spec locations (read-only GETs) and returns the first valid
    document found, including the declared version, title, and the list of
    ``path`` + HTTP methods it exposes.
    """
    base = _normalize_target(url)
    checked: List[str] = []
    for candidate in _OPENAPI_CANDIDATE_PATHS:
        spec_url = urllib.parse.urljoin(base, candidate)
        checked.append(spec_url)
        text = _fetch_text(spec_url, client=client, timeout=timeout)
        if not text:
            continue
        spec = _parse_openapi_document(text)
        if spec is None:
            continue
        discovery = _build_openapi_discovery(spec_url, spec, checked)
        if discovery is not None:
            return discovery
    return OpenApiDiscovery(ok=False, checked=checked, error="No OpenAPI/Swagger spec found")


def discover_openapi_dict(
    url: str, *, client: Optional[HttpClient] = None, timeout: float = 5
) -> Dict[str, Any]:
    return discover_openapi(url, client=client, timeout=timeout).to_dict()


async def discover_openapi_async(
    url: str, *, client: Optional[AsyncHttpClient] = None
) -> OpenApiDiscovery:
    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await discover_openapi_async(base, client=c)

    checked: List[str] = []
    for candidate in _OPENAPI_CANDIDATE_PATHS:
        spec_url = urllib.parse.urljoin(base, candidate)
        checked.append(spec_url)
        text = await _fetch_text_async(spec_url, client=client)
        if not text:
            continue
        spec = _parse_openapi_document(text)
        if spec is None:
            continue
        discovery = _build_openapi_discovery(spec_url, spec, checked)
        if discovery is not None:
            return discovery
    return OpenApiDiscovery(ok=False, checked=checked, error="No OpenAPI/Swagger spec found")


def fingerprint_tech(url: str, *, client: Optional[HttpClient] = None, timeout: float = 5) -> TechFingerprint:
    """Very lightweight tech hints from headers/body markers."""

    base = _normalize_target(url)

    try:
        r = client.get(base, timeout=timeout) if client is not None else requests.get(base, timeout=timeout)
    except requests.RequestException as e:
        logger.exception("Technology fingerprint request failed url=%s: %s", base, e)
        return TechFingerprint(ok=False, error=str(e))

    headers = {k.lower(): v for k, v in r.headers.items()}
    body = (r.text or "").lower()

    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    set_cookie = headers.get("set-cookie", "")

    cookies = _cookie_names(set_cookie)
    matches = _detect_tech(headers, cookies, body)

    return TechFingerprint(
        ok=True,
        server=server,
        x_powered_by=powered_by,
        cookies=cookies,
        hints=[m.name for m in matches],
        technologies=[m.to_dict() for m in matches],
    )


def fingerprint_tech_dict(url: str, *, client: Optional[HttpClient] = None, timeout: float = 5) -> Dict[str, Any]:
    return fingerprint_tech(url, client=client, timeout=timeout).to_dict()


async def fingerprint_tech_async(url: str, *, client: Optional[AsyncHttpClient] = None) -> TechFingerprint:
    """Async version of fingerprint_tech() using AsyncHttpClient."""

    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await fingerprint_tech_async(base, client=c)

    try:
        r = await client.get(base)
    except Exception as e:
        logger.exception("Async technology fingerprint request failed url=%s: %s", base, e)
        return TechFingerprint(ok=False, error=str(e))

    headers = {k.lower(): v for k, v in (r.headers or {}).items()}
    body = (r.text or "").lower()

    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    set_cookie = headers.get("set-cookie", "")

    cookies = _cookie_names(set_cookie)
    matches = _detect_tech(headers, cookies, body)

    return TechFingerprint(
        ok=True,
        server=server,
        x_powered_by=powered_by,
        cookies=cookies,
        hints=[m.name for m in matches],
        technologies=[m.to_dict() for m in matches],
    )


async def fingerprint_tech_async_dict(url: str, *, client: Optional[AsyncHttpClient] = None) -> Dict[str, Any]:
    return (await fingerprint_tech_async(url, client=client)).to_dict()


# ----------------
# Active parameter probes (opt-in, state-free GET requests)
# ----------------
# These send crafted values to query parameters, so they are OFF by default and
# never run as part of the safe-by-default `hwat report`. Each returns a
# structured *indicator*, not a confirmed finding: the caller/triager still has
# to confirm execution context, injection point and impact before reporting.

_ACTIVE_DEFAULT_PARAMS = ["id", "q", "page", "file", "search"]
_XSS_PROBE = "<script>alert(1)</script>"
_SQLI_PROBES = ["'", "' OR '1'='1", '" OR "1"="1']
_LFI_PROBES = ["../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini"]


def _with_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query[param] = value
    new_query = urllib.parse.urlencode(query)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", new_query, ""))


def _active_get(url: str, *, client: Optional[HttpClient], timeout: float) -> Optional[str]:
    try:
        r = client.get(url, timeout=timeout) if client is not None else requests.get(url, timeout=timeout)
    except requests.RequestException as e:
        logger.debug("Active probe request failed url=%s error=%s", url, e)
        return None
    return r.text or ""


def check_reflected_xss(
    url: str, param: str, *, client: Optional[HttpClient] = None, timeout: float = 5
) -> Optional[Dict[str, Any]]:
    """Indicator: a script payload on ``param`` is reflected unescaped."""
    probe = _with_param(_normalize_target(url), param, _XSS_PROBE)
    body = _active_get(probe, client=client, timeout=timeout)
    if body is not None and _XSS_PROBE in body:
        return {
            "type": "reflected_xss",
            "param": param,
            "url": probe,
            "detail": "payload reflected unescaped; confirm execution context",
        }
    return None


def check_sqli_error(
    url: str, param: str, *, client: Optional[HttpClient] = None, timeout: float = 5
) -> Optional[Dict[str, Any]]:
    """Indicator: a DB error appears on ``param`` only with an injected quote."""
    base = _normalize_target(url)
    baseline = _active_get(_with_param(base, param, "1"), client=client, timeout=timeout)
    baseline_has_error = bool(baseline and _SQL_ERROR_SIGNATURES.search(baseline))
    if baseline_has_error:
        return None
    for probe_value in _SQLI_PROBES:
        probe = _with_param(base, param, probe_value)
        body = _active_get(probe, client=client, timeout=timeout)
        if body and _SQL_ERROR_SIGNATURES.search(body):
            return {
                "type": "sqli_error",
                "param": param,
                "url": probe,
                "detail": "DB error triggered only by payload; confirm injection",
            }
    return None


def check_lfi(
    url: str, param: str, *, client: Optional[HttpClient] = None, timeout: float = 5
) -> Optional[Dict[str, Any]]:
    """Indicator: a traversal payload on ``param`` leaks a known system file."""
    base = _normalize_target(url)
    for probe_value in _LFI_PROBES:
        probe = _with_param(base, param, probe_value)
        body = _active_get(probe, client=client, timeout=timeout)
        if body and (re.search(r"root:.*:0:0:", body) or "[extensions]" in body):
            return {
                "type": "lfi",
                "param": param,
                "url": probe,
                "detail": "system file contents leaked",
            }
    return None


def active_checks(
    url: str,
    *,
    params: Optional[List[str]] = None,
    client: Optional[HttpClient] = None,
    timeout: float = 5,
) -> List[Dict[str, Any]]:
    """Run the active parameter probes and return any indicators found.

    Opt-in and intrusive: sends test payloads to the given query parameters.
    Use only against authorized targets. Each result is an indicator requiring
    manual confirmation, never a confirmed finding.
    """
    base = _normalize_target(url)
    names = params if params is not None else _ACTIVE_DEFAULT_PARAMS
    indicators: List[Dict[str, Any]] = []
    for name in names:
        for probe in (check_reflected_xss, check_sqli_error, check_lfi):
            hit = probe(base, name, client=client, timeout=timeout)
            if hit is not None:
                indicators.append(hit)
    return indicators


def scan(
    url: str,
    *,
    client: Optional[HttpClient] = None,
    timeout: float = 5,
    depth: int = 2,
    active: bool = False,
    active_params: Optional[List[str]] = None,
) -> WebResult:
    base = _normalize_target(url)
    try:
        fetch = fetch_all(base, timeout=timeout, client=client)
        tech = fingerprint_tech(base, timeout=timeout, client=client)
        sitemap = crawl(base, depth=depth, client=client, timeout=timeout)
        openapi = discover_openapi(base, client=client, timeout=timeout)
        indicators = (
            active_checks(base, params=active_params, client=client, timeout=timeout) if active else []
        )
        return WebResult(
            ok=True, url=base, fetch=fetch, tech=tech, sitemap=sitemap, openapi=openapi, active=indicators
        )
    except Exception as e:
        logger.exception("Web scan failed url=%s depth=%s: %s", base, depth, e)
        return WebResult(ok=False, url=base, error=str(e))


async def check_reflected_xss_async(
    url: str, param: str, *, client: AsyncHttpClient
) -> Optional[Dict[str, Any]]:
    """Async indicator: a script payload on ``param`` is reflected unescaped."""
    probe = _with_param(_normalize_target(url), param, _XSS_PROBE)
    body = await _fetch_text_async(probe, client=client)
    if body is not None and _XSS_PROBE in body:
        return {
            "type": "reflected_xss",
            "param": param,
            "url": probe,
            "detail": "payload reflected unescaped; confirm execution context",
        }
    return None


async def check_sqli_error_async(
    url: str, param: str, *, client: AsyncHttpClient
) -> Optional[Dict[str, Any]]:
    """Async indicator: a DB error appears on ``param`` only with an injected quote."""
    base = _normalize_target(url)
    baseline = await _fetch_text_async(_with_param(base, param, "1"), client=client)
    if baseline and _SQL_ERROR_SIGNATURES.search(baseline):
        return None
    for probe_value in _SQLI_PROBES:
        probe = _with_param(base, param, probe_value)
        body = await _fetch_text_async(probe, client=client)
        if body and _SQL_ERROR_SIGNATURES.search(body):
            return {
                "type": "sqli_error",
                "param": param,
                "url": probe,
                "detail": "DB error triggered only by payload; confirm injection",
            }
    return None


async def check_lfi_async(
    url: str, param: str, *, client: AsyncHttpClient
) -> Optional[Dict[str, Any]]:
    """Async indicator: a traversal payload on ``param`` leaks a known system file."""
    base = _normalize_target(url)
    for probe_value in _LFI_PROBES:
        probe = _with_param(base, param, probe_value)
        body = await _fetch_text_async(probe, client=client)
        if body and (re.search(r"root:.*:0:0:", body) or "[extensions]" in body):
            return {"type": "lfi", "param": param, "url": probe, "detail": "system file contents leaked"}
    return None


async def active_checks_async(
    url: str,
    *,
    params: Optional[List[str]] = None,
    client: AsyncHttpClient,
) -> List[Dict[str, Any]]:
    """Async counterpart to :func:`active_checks`. Opt-in and intrusive."""
    base = _normalize_target(url)
    names = params if params is not None else _ACTIVE_DEFAULT_PARAMS
    tasks = []
    for name in names:
        tasks.append(check_reflected_xss_async(base, name, client=client))
        tasks.append(check_sqli_error_async(base, name, client=client))
        tasks.append(check_lfi_async(base, name, client=client))
    results = await asyncio.gather(*tasks)
    return [hit for hit in results if hit is not None]


async def scan_async(
    url: str,
    *,
    client: Optional[AsyncHttpClient] = None,
    depth: int = 2,
    active: bool = False,
    active_params: Optional[List[str]] = None,
) -> WebResult:
    base = _normalize_target(url)
    if client is None:
        async with AsyncHttpClient() as c:
            return await scan_async(base, client=c, depth=depth, active=active, active_params=active_params)
    try:
        fetch, tech, sitemap, openapi = await asyncio.gather(
            fetch_all_async(base, client=client),
            fingerprint_tech_async(base, client=client),
            crawl_async(base, depth=depth, client=client),
            discover_openapi_async(base, client=client),
        )
        indicators = (
            await active_checks_async(base, params=active_params, client=client) if active else []
        )
        return WebResult(
            ok=True, url=base, fetch=fetch, tech=tech, sitemap=sitemap, openapi=openapi, active=indicators
        )
    except Exception as e:
        logger.exception("Async web scan failed url=%s depth=%s: %s", base, depth, e)
        return WebResult(ok=False, url=base, error=str(e))


def _cookie_names(set_cookie: str) -> List[str]:
    if not set_cookie:
        return []
    out: List[str] = []
    for part in set_cookie.split(","):
        c = part.strip().split(";", 1)[0]
        if "=" in c:
            out.append(c.split("=", 1)[0].strip())
    return sorted(set(out))


def _detect_tech(headers: Dict[str, str], cookies: List[str], body: str) -> List[techrules.TechMatch]:
    """Run the Wappalyzer-style rule engine over a response."""
    return techrules.detect(headers, cookies, body)


def _tech_hints(*, headers: Dict[str, str], body: str) -> List[str]:
    """Return detected technology names (backwards-compatible hint list)."""
    return [m.name for m in _detect_tech(headers, [], body)]


def _tech_from_headers(headers: Dict[str, str]) -> List[str]:
    """Technology names inferred from response headers alone."""
    return [m.name for m in _detect_tech(headers, [], "")]


# ----------------
# Directory / content brute-forcing
# ----------------

# Status codes that usually indicate a resource worth reporting.
_DIR_INTERESTING = frozenset({200, 201, 202, 203, 204, 301, 302, 307, 308, 401, 403, 405, 500})


def _iter_wordlist(wordlist: Any):
    """Yield stripped words from a file path (str/Path) or an iterable of words."""
    if isinstance(wordlist, (str, Path)):
        with open(wordlist, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                yield line.strip()
    else:
        for word in wordlist:
            yield str(word).strip()


def _candidate_paths(word: str, extensions: Optional[List[str]]) -> List[str]:
    word = word.strip().lstrip("/")
    if not word or word.startswith("#"):
        return []
    paths = [word]
    for ext in extensions or []:
        dotted = ext if ext.startswith(".") else "." + ext
        paths.append(word + dotted)
    return paths


def dir_bruteforce(
    base_url: str,
    wordlist: Any,
    *,
    client: Optional[HttpClient] = None,
    timeout: float = 5,
    extensions: Optional[List[str]] = None,
    status_include: Optional[List[int]] = None,
) -> DirBruteResult:
    """Directory/content brute-force over a wordlist.

    ``wordlist`` may be a file path (str/Path) or an iterable of words. Pass a
    configured ``HttpClient`` (e.g. ``HttpClient(options=HttpOptions(
    rate_limit_per_sec=5))``) to apply rate limiting and retries. Redirects are
    not followed so 30x locations are reported. Returns a typed result.
    """
    base = _normalize_target(base_url).rstrip("/") + "/"
    interesting = frozenset(status_include) if status_include else _DIR_INTERESTING
    http = client if client is not None else HttpClient()

    found: List[DirEntry] = []
    tested = 0
    try:
        for word in _iter_wordlist(wordlist):
            for path in _candidate_paths(word, extensions):
                url = urllib.parse.urljoin(base, path)
                tested += 1
                try:
                    r = http.get(url, timeout=timeout, allow_redirects=False)
                except requests.RequestException as e:
                    logger.debug("Dir brute request failed url=%s error=%s", url, e)
                    continue
                if r.status_code in interesting:
                    found.append(
                        DirEntry(
                            url=url,
                            status=r.status_code,
                            length=len(r.text or ""),
                            redirect=r.headers.get("Location"),
                        )
                    )
        return DirBruteResult(base=base, tested=tested, found=found)
    except OSError as e:
        logger.warning("Dir brute wordlist read failed error=%s", e)
        return DirBruteResult(base=base, tested=tested, found=found, error=str(e))


async def dir_bruteforce_async(
    base_url: str,
    wordlist: Any,
    *,
    client: Optional[AsyncHttpClient] = None,
    extensions: Optional[List[str]] = None,
    status_include: Optional[List[int]] = None,
    max_concurrency: int = 20,
) -> DirBruteResult:
    """Async directory/content brute-force (concurrency via AsyncHttpClient)."""
    base = _normalize_target(base_url).rstrip("/") + "/"
    if client is None:
        async with AsyncHttpClient() as c:
            return await dir_bruteforce_async(
                base, wordlist, client=c, extensions=extensions,
                status_include=status_include, max_concurrency=max_concurrency,
            )

    interesting = frozenset(status_include) if status_include else _DIR_INTERESTING
    try:
        candidates = [
            urllib.parse.urljoin(base, path)
            for word in _iter_wordlist(wordlist)
            for path in _candidate_paths(word, extensions)
        ]
    except OSError as e:
        return DirBruteResult(base=base, tested=0, found=[], error=str(e))

    sem = asyncio.Semaphore(max(1, int(max_concurrency or 1)))

    async def probe(url: str) -> Optional[DirEntry]:
        async with sem:
            try:
                r = await client.get(url)
            except Exception as e:
                logger.debug("Async dir brute request failed url=%s error=%s", url, e)
                return None
            if r.status in interesting:
                return DirEntry(
                    url=url,
                    status=r.status,
                    length=len(r.text or ""),
                    redirect=r.headers.get("location"),
                )
            return None

    results = await asyncio.gather(*(probe(u) for u in candidates))
    found = [e for e in results if e is not None]
    return DirBruteResult(base=base, tested=len(candidates), found=found)


def main(argv: Optional[List[str]] = None) -> int:
    setup_logger()
    authorized_use_banner()
    parser = argparse.ArgumentParser(prog="hwat-web", description="hwatlib web enumeration helpers")
    parser.add_argument("url", help="Target URL")
    args = parser.parse_args(argv)

    result = fetch_all(args.url)
    print("[headers]")
    for k, v in result.headers.items():
        print(f"{k}: {v}")

    print("\n[forms]")
    for form in result.forms:
        print(form.to_dict())

    print("\n[js]")
    for js in result.js:
        print(js)

    return 0
