"""Active checks: probing for sensitive files a site does not link to.

This is the one part of WebAtlas that sends requests a crawl wouldn't — it asks for well-known
risky paths (exposed .git, .env, backups, status pages) directly. That is intrusive, so it is
strictly opt-in and gated on an explicit "I own this target" confirmation by the caller; nothing
here runs unless that confirmation is passed in.

False positives are controlled with a soft-404 baseline (many sites answer 200 for everything): a
path counts as a real hit only when its response is clearly different from the site's not-found
response, and — where we have one — matches a content signature for that file.

Requests go through the crawler's Fetcher, so the size caps, politeness delay and SSRF guard all
still apply.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from webatlas.fetcher import Fetcher, FetchError
from webatlas.passive import SecFinding
from webatlas.safety import UnsafeTargetError

PROBE_MAX_BYTES = 65_536       # we only need the first chunk to confirm a file
MAX_PROBES = 60


@dataclass(frozen=True)
class _Probe:
    path: str
    rule: str
    severity: str
    title: str
    signature: re.Pattern | None   # body must match to count; None = any response unlike the soft-404


def _p(rx: str) -> re.Pattern:
    return re.compile(rx)


# Curated, high-signal paths. Signatures keep false positives down.
PROBES: tuple[_Probe, ...] = (
    _Probe("/.git/config", "exposed-git", "critical", "Exposed Git repository (.git/config)", _p(r"\[core\]")),
    _Probe("/.git/HEAD", "exposed-git", "critical", "Exposed Git repository (.git/HEAD)", _p(r"(?i)ref:\s*refs/")),
    _Probe("/.env", "exposed-env", "critical", "Exposed environment file (.env)", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.env.local", "exposed-env", "critical", ".env.local exposed", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.env.production", "exposed-env", "critical", ".env.production exposed", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.svn/entries", "exposed-vcs", "high", "Exposed Subversion metadata (.svn)", None),
    _Probe("/.hg/requires", "exposed-vcs", "high", "Exposed Mercurial metadata (.hg)", None),
    _Probe("/.DS_Store", "exposed-dsstore", "low", "Exposed macOS .DS_Store", _p(r"Bud1")),
    _Probe("/.htaccess", "exposed-config", "medium", "Exposed .htaccess", None),
    _Probe("/.htpasswd", "exposed-credentials", "critical", "Exposed .htpasswd", _p(r":\$")),
    _Probe("/wp-config.php.bak", "exposed-backup", "critical", "wp-config backup", _p(r"(?i)DB_PASSWORD|<\?php")),
    _Probe("/config.php.bak", "exposed-backup", "critical", "Exposed PHP config backup", _p(r"(?i)password|<\?php")),
    _Probe("/config.php~", "exposed-backup", "critical", "Exposed PHP config backup", _p(r"(?i)password|<\?php")),
    _Probe("/backup.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/database.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/dump.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/backup.zip", "exposed-backup", "high", "Exposed backup archive", _p(r"^PK\x03\x04")),
    _Probe("/backup.tar.gz", "exposed-backup", "high", "Exposed backup archive", None),
    _Probe("/.aws/credentials", "exposed-credentials", "critical", "AWS credentials", _p(r"(?i)aws_access_key_id")),
    _Probe("/id_rsa", "exposed-key", "critical", "Exposed private SSH key", _p(r"PRIVATE KEY")),
    _Probe("/server-status", "exposed-status", "medium", "server-status exposed", _p(r"(?i)Apache Server Status")),
    _Probe("/phpinfo.php", "exposed-phpinfo", "high", "phpinfo() exposed", _p(r"(?i)phpinfo\(\)|PHP Version")),
    _Probe("/.well-known/security.txt", "security-txt", "info", "security.txt present", _p(r"(?i)contact:")),
    _Probe("/.vscode/settings.json", "exposed-config", "low", "Exposed editor config (.vscode)", None),
    _Probe("/docker-compose.yml", "exposed-config", "medium", "Exposed docker-compose.yml", _p(r"(?i)services:")),
    _Probe("/.npmrc", "exposed-credentials", "high", ".npmrc exposed (tokens?)", _p(r"(?i)_authToken|registry")),
)


@dataclass
class _Baseline:
    status: int = 0
    length: int = 0
    present: bool = False


async def _soft404(base: str, fetcher: Fetcher) -> _Baseline:
    """Fetch an almost-certainly-absent path to learn how the site answers 'not found'."""
    probe_url = urljoin(base, "/webatlas-nonexistent-a9f3c1e7-probe")
    try:
        resp = await fetcher.get(probe_url, max_bytes=PROBE_MAX_BYTES)
    except (FetchError, UnsafeTargetError):
        return _Baseline()
    return _Baseline(status=resp.status, length=len(resp.body or b""), present=True)


def _looks_like_softcopy(resp, base: _Baseline) -> bool:
    """True if the response looks like the site's generic not-found page (so NOT a real hit)."""
    if not base.present:
        return False
    if resp.status != base.status:
        return False
    # Same status as the 404 baseline and a near-identical length → it's the soft-404 page.
    return abs(len(resp.body or b"") - base.length) <= 64


def _is_hit(resp, probe: _Probe, base: _Baseline) -> bool:
    body = resp.body or b""
    if resp.status in (401, 403):
        # Present but protected is still a finding for VCS/backup paths (the file exists).
        return probe.rule in ("exposed-git", "exposed-vcs", "exposed-backup", "exposed-credentials")
    if not (200 <= resp.status < 300) or not body:
        return False
    # A content signature is specific enough to confirm a hit on its own — it beats the soft-404
    # heuristic (a real file may happen to be a similar length to the site's not-found page).
    if probe.signature is not None:
        text = body[:PROBE_MAX_BYTES].decode("utf-8", "replace")
        return bool(probe.signature.search(text))
    # No signature: only trust a 2xx body that clearly differs from the soft-404 response.
    return not _looks_like_softcopy(resp, base)


async def probe_target(base_url: str, fetcher: Fetcher, *, owner_confirmed: bool,
                       max_probes: int = MAX_PROBES,
                       should_stop: Callable[[], bool] | None = None,
                       on_hit: Callable[[SecFinding], Awaitable[None]] | None = None) -> list[SecFinding]:
    """Probe `base_url` for sensitive paths. Does nothing unless owner_confirmed is True."""
    if not owner_confirmed:
        return []
    host = urlsplit(base_url).netloc
    base = await _soft404(base_url, fetcher)
    findings: list[SecFinding] = []
    for probe in PROBES[:max_probes]:
        if should_stop and should_stop():
            break
        url = urljoin(base_url, probe.path)
        try:
            resp = await fetcher.get(url, max_bytes=PROBE_MAX_BYTES)
        except (FetchError, UnsafeTargetError):
            continue
        if _is_hit(resp, probe, base):
            detail = f"{probe.path} returned HTTP {resp.status}"
            finding = SecFinding(probe.rule, probe.severity, probe.title, detail, host=host, url=url)
            findings.append(finding)
            if on_hit:
                await on_hit(finding)
    return findings
