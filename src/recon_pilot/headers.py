"""HTTP header analysis — detect server info, security headers."""
from __future__ import annotations

import httpx
from dataclasses import dataclass

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]


@dataclass
class HeaderResult:
    url: str
    status_code: int
    server: str
    headers: dict[str, str]
    missing_security: list[str]
    tech_hints: list[str]


def analyze_headers(url: str, timeout: float = 10.0) -> HeaderResult:
    """Fetch headers from a URL and analyze them."""
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        resp = client.head(url)

    headers = dict(resp.headers)
    server = headers.get("server", "unknown")
    missing = [h for h in SECURITY_HEADERS if h.lower() not in {k.lower() for k in headers}]

    tech_hints = []
    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        tech_hints.append(f"X-Powered-By: {powered_by}")
    if "x-aspnet-version" in {k.lower() for k in headers}:
        tech_hints.append("ASP.NET detected")
    if "x-drupal" in str(headers).lower():
        tech_hints.append("Drupal detected")

    return HeaderResult(
        url=url,
        status_code=resp.status_code,
        server=server,
        headers=headers,
        missing_security=missing,
        tech_hints=tech_hints,
    )
