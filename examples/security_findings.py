"""Show the deterministic security findings a report now produces.

Usage:
    python examples/security_findings.py <target>   # authorized host only

`build_report` is safe-by-default and read-only: it scores confirmable findings
from data it already collects — missing security headers, insecure cookie
attributes, a password form over cleartext HTTP, and TLS posture (expired /
weak-protocol / weak-cipher / self-signed / expiring-soon). Those appear under
`report.metadata["findings"]` and in the `tls` section.

Active parameter probing (XSS/SQLi/LFI indicators) is OFF by default. Enabling
it sends test payloads to query parameters, so only do so against targets you
are explicitly authorized to test — pass `--active` below to opt in.
"""

import sys

from hwatlib.workflows import build_report


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--active"]
    active = "--active" in sys.argv
    target = args[0] if args else "example.com"

    report = build_report(target=target, url=f"http://{target}", active_web=active)

    risk = report.metadata.get("risk", {})
    print(f"Risk: {risk.get('level')} ({risk.get('score')})")

    findings = report.metadata.get("findings", [])
    if not findings:
        print("No findings.")
    for f in findings:
        print(f"- [{f.get('severity')}] {f.get('category')}: {f.get('title')}")
        if f.get("evidence"):
            print(f"    evidence: {f['evidence']}")

    tls = report.to_dict().get("tls", {})
    if tls.get("ok"):
        print(
            f"TLS: protocol={tls.get('protocol')} expired={tls.get('expired')} "
            f"weak_protocol={tls.get('weak_protocol')} days_until_expiry={tls.get('days_until_expiry')}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
