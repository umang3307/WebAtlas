"""Passive reconnaissance: signals read from content WebAtlas already fetched.

Like passive security scanning, nothing here sends a request of its own (the OSINT sources that do
live in their own module and are opt-in). Recon items are deduplicated per (kind, name, host) with
a count, so "WordPress seen on 240 pages" is one item.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReconItem:
    kind: str       # "tech" | "endpoint" | "subdomain" | "wayback"
    name: str       # the technology name, endpoint path, subdomain, etc.
    category: str = ""   # for tech: server/language/framework/cms/js-library/analytics/cdn/ecommerce
    detail: str = ""
    host: str = ""
    url: str = ""


@dataclass
class _Rec:
    kind: str
    name: str
    category: str
    detail: str
    host: str
    example_url: str
    count: int = 1
