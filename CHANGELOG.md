# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Deeper secret detection** (`secrets.py`): added high-confidence structured
  patterns (private keys, Slack/Google/Stripe/SendGrid keys, JWTs, basic-auth
  URLs); source files (`.py`/`.js`/`.ts`/…) and key material (`.pem`/`.key`) are
  now scanned, not just config files; a placeholder allowlist suppresses obvious
  non-secrets (`changeme`, `your_api_key_here`, `${VAR}`, …); and an opt-in
  Shannon-entropy pass (`scan_paths(entropy=True)`) flags long high-entropy
  tokens no named pattern caught.
- **TLS run-over-run diffing** (`diff.py`): `hwat report --compare` now reports
  changed TLS posture fields (expired, weak protocol/cipher, self-signed,
  issuer, expiry) under `metadata.diff.tls`, rendered in Markdown and HTML.
- **Active web probing in `--async` mode** (`web.scan_async(active=True)` /
  `web.active_checks_async`): the opt-in XSS/SQLi/LFI indicator probes now have
  full async parity, so `hwat report --active-web --async` works (previously a
  no-op under `--async`).
- **Deterministic web findings in the report pipeline** (`findings.py`): the
  previously tech-hints-only web phase now also emits confirmable findings from
  data already collected — **missing security response headers** (CSP,
  X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and HSTS on HTTPS),
  **cookies missing Secure/HttpOnly/SameSite**, and a **password form served
  over cleartext HTTP**. `WebResult` now records the scanned `url` so
  scheme-dependent checks (HSTS, Secure, cleartext form) are accurate.
- **TLS posture in `hwat report`** (`workflows._add_tls` + `findings._score_tls`):
  `tls.inspect_tls` is now wired into the report (new top-level `tls` section)
  and scored — expired certificate (high), weak protocol/cipher (medium),
  expiring-soon and self-signed (low). Previously the TLS module existed but was
  never invoked by the report pipeline.
- **Opt-in active web probing** (`web.scan(active=True)` / `hwat report
  --active-web`): functional `check_reflected_xss`, `check_sqli_error` (baseline
  differential) and `check_lfi` probes, aggregated by `web.active_checks`. Off by
  default and excluded from the safe-by-default report; results are reported as
  **indicators** (`low`, "confirm manually") rather than confirmed findings. Not
  available in `--async` mode.
- **Async plugin hooks** (`plugins.run_checks_async`): checks may now be
  `async def`; async checks are awaited and sync checks run in a worker thread,
  executed concurrently in the `--async` workflow. Sync `run_checks` also
  transparently runs async checks.
- **Entry-point plugin discovery** (`plugins.discover_plugins`): third-party
  packages register checks via a `hwatlib.plugins` entry point and a
  `@plugin_check(...)` metadata decorator, runnable by short name without
  `--plugin module:function`. New `hwat report --discover-plugins` flag.
- **HTML report output** (`HwatReport.to_html` / `hwat report --out-html`): a
  self-contained, styled report with findings grouped by severity (critical→info)
  and a risk badge; untrusted content is HTML-escaped.
- **Run-over-run diffing as a first-class workflow** (`hwat report --compare
  prev.json`): diffs the current run against a previous report and attaches the
  result under `metadata.diff` (risk delta, findings added/removed, tech/ports
  changes), rendered in the Markdown and HTML reports.
- **Machine-readable findings export** (`hwatlib.export`): render findings as
  **SARIF 2.1.0** (GitHub code scanning) or **JSON Lines**, from a scored report
  or any list of findings. New `hwat report --out-sarif` / `--out-jsonl` flags.
- **OpenAPI/Swagger discovery** (`web.discover_openapi`): probes common spec
  locations, detects the version/title, and enumerates endpoints (path + HTTP
  methods). Runs automatically in `web.scan()` and appears under `web.openapi`
  in reports. JSON parsed out of the box; YAML needs `pyyaml`.
- **Async TCP connect port scanner** (`recon.scan_ports` / `recon.async_scan_ports`):
  a dependency-free, concurrent alternative to nmap, with `recon.parse_ports`
  for `"1-1024,3306"`-style specs and a typed `PortScanResult`.
- **Subdomain enumeration** in the `dns` module: passive discovery via
  Certificate Transparency logs (`dns.discover_subdomains_passive`, crt.sh) and
  `dns.enumerate_subdomains` combining passive + active wordlist brute.
- **TLS/certificate inspection** (`hwatlib.tls.inspect_tls`): certificate
  subject/issuer, SANs, validity window and days-until-expiry, negotiated
  protocol/cipher, and weak-protocol/weak-cipher/self-signed/expired flags.
  Works on invalid certs (verification is disabled for inspection).
- **Directory/content brute-forcing** (`web.dir_bruteforce` / `dir_bruteforce_async`):
  wordlist-driven, with extension expansion and status filtering; uses the shared
  `HttpClient` (rate limiting/retries) or `AsyncHttpClient` concurrency. Typed
  `DirBruteResult`/`DirEntry`.
- **Wappalyzer-style tech fingerprinting** (`hwatlib.techrules`): a data-driven
  rule engine over headers/cookies/body/meta with `implies`, wired into
  `web.fingerprint_tech` (now also returns a `technologies` list of
  name/category).
- **Auth/session handling** on `HwatSession`: `set_headers`, `set_cookies`,
  `set_bearer_token`, `set_basic_auth`, and `login_form` (cookies persist on the
  shared client), so `web.scan(client=session.ensure_http())` runs authenticated.
- **Typed exception hierarchy** (`hwatlib.exceptions`): all library errors now
  derive from `HwatlibError`, with `ConfigError`, `PluginError`,
  `DependencyError`, `ScanError`, and `NetworkError` → (`TargetUnreachable`,
  `RequestError`). Several also subclass the built-in they replaced
  (`ValueError`/`RuntimeError`) so existing `except` code keeps working.
- **Structured logging** (`hwatlib.logging_ext`): opt-in JSON log output and a
  context-local **run id** stamped onto every log record and into report
  metadata (`report.metadata["run_id"]`) for end-to-end correlation. New
  `hwat report --log-format {text,json}` flag and `HWAT_LOG_FORMAT=json` env.
- **Subprocess timeouts** everywhere external tools run: `recon.run_nmap`
  (default 300s), post-exploitation commands (default 120s, override with
  `HWAT_CMD_TIMEOUT`), and `utils.run_command`/`nslookup`/`sudo` probes, so a
  hung tool can never block the caller.
- Property-based tests (Hypothesis) for parsers/scoring and opt-in mutation
  testing (mutmut) for the scoring logic (`make mutants`).
- **Automated release pipeline** (`release.yml`): PyPI **Trusted Publishing**
  (OIDC, no stored tokens), CycloneDX **SBOM**, SLSA **build-provenance
  attestation**, and **Sigstore** signing; documented in `RELEASING.md`.
- **API docs published to GitHub Pages** on each release (`docs.yml`).
- **Governance & security docs**: `THREAT_MODEL.md` (the tool's own security
  posture), `GOVERNANCE.md` (branch protection, required checks, signed
  commits) with a `scripts/setup-branch-protection.sh` helper, and
  `.github/CODEOWNERS`.

### Changed
- Raised the global coverage floor from 50% to 80%.
- Grouped GitHub Actions Dependabot updates into a single PR.
- `WebScanner`'s basic vulnerability checks (`check_xss`, `check_sqli`,
  `check_lfi`) now return a `bool` and report **indicators** rather than
  `[VULN]` findings. `check_sqli` compares against a benign baseline and only
  flags a database-error signature that the payload introduces (narrow,
  real-error regex instead of matching bare words like "database"); `check_xss`
  flags only payloads reflected unescaped. This stops the checks from emitting
  unconfirmable results that a triager would reject.
- mypy now type-checks against Python 3.10 (the lowest version it still
  supports) instead of 3.11, keeping static analysis closer to the project's
  3.9 floor; the 3.9 runtime remains covered by the CI test matrix.
- Tests now treat `DeprecationWarning`/`PendingDeprecationWarning` as errors
  (via `filterwarnings`), so an upstream removal surfaces in CI instead of in
  production; known un-fixable third-party deprecations are ignored explicitly.
- Removed a dead, duplicated async dispatch path in the report CLI: `main()` now
  routes both sync and async through a single `_run_report`, so the two modes
  can no longer drift.

### Deprecated
- `web.WebScanner` now emits a `DeprecationWarning`. It predates the
  rate-limited, client-driven functional API (`web.scan` / `crawl` /
  `dir_bruteforce` / `fetch_all` and their async variants) and will be removed
  in a future release; use those functions with an `HttpClient` instead.

### Fixed
- `AsyncHttpClient` now sends configured HTTP basic credentials as a self-built
  `Authorization` header instead of aiohttp's deprecated `BasicAuth` helper,
  removing a `DeprecationWarning` (and the test suppression that hid it). An
  explicitly-passed `auth=` object is still forwarded to aiohttp unchanged, and
  a caller-supplied `Authorization` header is never overridden.
- `WebScanner` crawl scope now compares parsed hostnames instead of a substring
  match, so lookalike hosts (e.g. `site.test.evil.com`) and prefix collisions
  are correctly treated as out of scope — preventing the crawler from following
  links off the authorized target.
- Python 3.9 compatibility: `AsyncHttpClient` now creates its `asyncio.Semaphore`
  lazily inside a running loop instead of at construction time.
- Python 3.9/3.10 compatibility: `recon.banner_grab_async` uses `asyncio.wait_for`
  instead of the 3.11+ `asyncio.timeout`, which previously returned no banners on
  older interpreters.

## [0.3.0] - 2026-07-13

### Changed
- **CLI (breaking):** replaced the ambiguous `hwat-post` console script with
  `hwat-privesc` (privesc + post-exploitation actions, formerly `hwat-post`) and
  added `hwat-postex` for the post-exploitation recon report, so each command
  name matches its module.
- Package version is now single-sourced from `hwatlib.__version__` via setuptools
  dynamic metadata (no longer duplicated in `pyproject.toml`).
- Library logging no longer configures handlers on import; a `NullHandler` is
  attached instead and the CLIs opt into visible output.
- `utils.resolve_host` now prefers the dnspython library (optional `dns` extra)
  over shelling out to `nslookup`, which is used only as a last resort.
- `web` module timeout parameters are now `float` for consistency with the
  float timeouts produced by the config layer.
- Raised the global coverage floor from 45% to 50%.

### Added
- Security scanning in CI: `bandit` (SAST), `pip-audit` (dependency CVEs),
  a CodeQL workflow, and a Dependabot config.
- A prominent **authorized-use** notice: printed to stderr by every CLI on run
  (silence with `HWAT_NO_BANNER=1`) and highlighted in the README.
- `.pre-commit-config.yaml` running ruff, mypy, and hygiene hooks locally.
- `examples/` directory with runnable API snippets, and `make docs` targets to
  generate API reference docs from docstrings with `pdoc`.
- `LICENSE` file (MIT) matching the declared license metadata.
- `py.typed` marker so downstream consumers pick up inline type hints (PEP 561).
- `CHANGELOG.md`, `SECURITY.md`, and `CONTRIBUTING.md`, including an
  authorized/responsible-use policy.
- `pyproject.toml`-based packaging and metadata, GitHub Actions CI
  (Ruff lint, mypy, a test matrix with coverage, and packaging checks), and an
  expanded test suite.

### Fixed
- Hardened sitemap XML parsing against XXE/entity-expansion attacks by switching
  to `defusedxml` (sitemaps are attacker-controlled input).
- Allowed `pytest` 9 (which fixes a known dev-only CVE) on Python 3.10+ while
  keeping `pytest` 8 on 3.9, since pytest 9 dropped Python 3.9 support.
- Cross-version TOML config parsing and Python 3.9 import-time annotation
  handling.

### Removed
- Removed an accidentally committed `.venv310/` virtual environment from version
  control and added an ignore rule to prevent recurrence.
- Removed the redundant `requirements.txt` (duplicated `pyproject.toml`
  dependencies) and the empty `setup.py` shim (unnecessary with the PEP 517
  setuptools backend), and deleted the stray `src/` directory left over from an
  abandoned src-layout.

## [0.2.0] - 2026-01-05

### Added
- Unified `hwat report` CLI with JSON/Markdown output and sitemap export.
- Plugin system, findings model, config profiles, async HTTP, DNS, secrets
  scanning, fingerprinting, and workflow helpers.
- Safer defaults: TLS verification on by default; state-changing
  post-exploitation helpers gated behind explicit confirmation.

[Unreleased]: https://github.com/iabdullah215/hwatlib/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/iabdullah215/hwatlib/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/iabdullah215/hwatlib/releases/tag/v0.2.0
