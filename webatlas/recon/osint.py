"""OSINT recon from public sources: certificate-transparency subdomains and Wayback Machine URLs.

Unlike the rest of recon, these query third-party services (crt.sh, web.archive.org), so they make
outbound requests — but to those services, never to the target. They are opt-in for that reason.

Both functions take an httpx.Client (so tests inject a transport and the caller controls timeouts),
run synchronously (the web layer calls them in a worker thread), and never raise: on any error they
return what they have, with a reason the caller can surface.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from webatlas.recon import ReconItem

CRT_SH_URL = "https://crt.sh/"
WAYBACK_URL = "http://web.archive.org/cdx/search/cdx"
MAX_SUBDOMAINS = 2000
MAX_WAYBACK = 5000
DEFAULT_TIMEOUT = 30.0

_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,62}\.)+[a-z]{2,}$")


@dataclass
class OsintResult:
    items: list[ReconItem]
    error: str = ""


def _registrable(domain: str) -> str:
    """Normalise a domain or URL to a bare hostname, lowercased, no port or leading www."""
    domain = domain.strip().lower()
    if "://" in domain:
        domain = urlsplit(domain).netloc
    domain = domain.split("@")[-1].split(":")[0]
    return domain[4:] if domain.startswith("www.") else domain


def fetch_subdomains(domain: str, client: httpx.Client, limit: int = MAX_SUBDOMAINS) -> OsintResult:
    base = _registrable(domain)
    if not base:
        return OsintResult([], "no domain")
    try:
        resp = client.get(CRT_SH_URL, params={"q": f"%.{base}", "output": "json"},
                          timeout=DEFAULT_TIMEOUT)
    except httpx.HTTPError as exc:
        return OsintResult([], f"crt.sh unreachable: {exc}")
    if resp.status_code != 200:
        return OsintResult([], f"crt.sh returned HTTP {resp.status_code}")
    try:
        rows = resp.json()
    except (ValueError, json.JSONDecodeError):
        return OsintResult([], "crt.sh returned invalid JSON")

    suffix = f".{base}"
    seen: set[str] = set()
    items: list[ReconItem] = []
    for row in rows if isinstance(rows, list) else []:
        names = str(row.get("name_value", "")) if isinstance(row, dict) else ""
        for name in names.splitlines():
            name = name.strip().lower().lstrip("*.")
            if not name or name in seen:
                continue
            if (name == base or name.endswith(suffix)) and _HOSTNAME.match(name):
                seen.add(name)
                items.append(ReconItem("subdomain", name, "certificate", "crt.sh", base))
                if len(items) >= limit:
                    return OsintResult(items)
    return OsintResult(items)


def fetch_wayback(domain: str, client: httpx.Client, limit: int = MAX_WAYBACK) -> OsintResult:
    base = _registrable(domain)
    if not base:
        return OsintResult([], "no domain")
    params = {"url": f"{base}/*", "output": "json", "fl": "original",
              "collapse": "urlkey", "limit": str(limit)}
    try:
        resp = client.get(WAYBACK_URL, params=params, timeout=DEFAULT_TIMEOUT)
    except httpx.HTTPError as exc:
        return OsintResult([], f"Wayback unreachable: {exc}")
    if resp.status_code != 200:
        return OsintResult([], f"Wayback returned HTTP {resp.status_code}")
    try:
        rows = resp.json()
    except (ValueError, json.JSONDecodeError):
        return OsintResult([], "Wayback returned invalid JSON")

    seen: set[str] = set()
    items: list[ReconItem] = []
    # The CDX JSON is a list whose first row is the header ["original"].
    for row in (rows[1:] if isinstance(rows, list) and rows else []):
        url = row[0] if isinstance(row, list) and row else ""
        url = str(url).strip()
        if not url or url in seen:
            continue
        seen.add(url)
        host = urlsplit(url).netloc or base
        items.append(ReconItem("wayback", url, "archive", "web.archive.org", host))
        if len(items) >= limit:
            break
    return OsintResult(items)
