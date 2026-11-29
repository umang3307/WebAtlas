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


def _b(rx: bytes) -> re.Pattern:
    """A signature matched against the raw bytes (binary formats: archives, .DS_Store)."""
    return re.compile(rx)


# Body signatures shared by several probes. Each is specific to the real file, so a site's
# generic "not found" or login page (which may well contain the word "password") can't match.
_CONFIG_PHP = _p(r"<\?php|\$(?:db_?)?pass(?:word)?\s*=")
_HTACCESS = _p(r"(?im)^\s*(?:RewriteEngine|RewriteRule|RewriteCond|Options|Require|Order|Deny|Allow|AuthType|"
               r"AuthUserFile|<IfModule|Header|ErrorDocument|DirectoryIndex)\b")

# Curated, high-signal paths. Every probe has a content signature, so a
# catch-all page that answers 200 for any path is never reported as a hit.
PROBES: tuple[_Probe, ...] = (
    _Probe("/.git/config", "exposed-git", "critical", "Exposed Git repository (.git/config)", _p(r"\[core\]")),
    _Probe("/.git/HEAD", "exposed-git", "critical", "Exposed Git repository (.git/HEAD)", _p(r"(?i)ref:\s*refs/")),
    _Probe("/.env", "exposed-env", "critical", "Exposed environment file (.env)", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.env.local", "exposed-env", "critical", ".env.local exposed", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.env.production", "exposed-env", "critical", ".env.production exposed", _p(r"(?m)^[A-Z0-9_]{2,}=")),
    _Probe("/.svn/entries", "exposed-vcs", "high", "Exposed Subversion metadata (.svn)",
           _p(r"\A\s*(?:\d+\s*\n|<\?xml)")),
    _Probe("/.hg/requires", "exposed-vcs", "high", "Exposed Mercurial metadata (.hg)",
           _p(r"\A(?:revlogv1|store|fncache|dotencode|generaldelta)\b")),
    _Probe("/.DS_Store", "exposed-dsstore", "low", "Exposed macOS .DS_Store", _b(rb"\A\x00\x00\x00\x01Bud1")),
    _Probe("/.htaccess", "exposed-config", "medium", "Exposed .htaccess", _HTACCESS),
    _Probe("/.htpasswd", "exposed-credentials", "critical", "Exposed .htpasswd",
           _p(r"(?m)^[^:\s]+:(?:\$(?:apr1|2[aby]?|1|5|6)\$|\{SHA\})")),
    _Probe("/wp-config.php.bak", "exposed-backup", "critical", "wp-config backup",
           _p(r"<\?php|define\(\s*['\"]DB_PASSWORD")),
    _Probe("/config.php.bak", "exposed-backup", "critical", "Exposed PHP config backup", _CONFIG_PHP),
    _Probe("/config.php~", "exposed-backup", "critical", "Exposed PHP config backup", _CONFIG_PHP),
    _Probe("/backup.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/database.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/dump.sql", "exposed-backup", "critical", "Exposed SQL dump", _p(r"(?i)INSERT INTO|CREATE TABLE")),
    _Probe("/backup.zip", "exposed-backup", "high", "Exposed backup archive", _b(rb"\APK\x03\x04")),
    _Probe("/backup.tar.gz", "exposed-backup", "high", "Exposed backup archive", _b(rb"\A\x1f\x8b")),
    _Probe("/.aws/credentials", "exposed-credentials", "critical", "AWS credentials", _p(r"(?i)aws_access_key_id")),
    _Probe("/id_rsa", "exposed-key", "critical", "Exposed private SSH key", _p(r"PRIVATE KEY")),
    _Probe("/server-status", "exposed-status", "medium", "server-status exposed", _p(r"(?i)Apache Server Status")),
    _Probe("/phpinfo.php", "exposed-phpinfo", "high", "phpinfo() exposed", _p(r"(?i)phpinfo\(\)|PHP Version")),
    _Probe("/.well-known/security.txt", "security-txt", "info", "security.txt present", _p(r"(?i)contact:")),
    _Probe("/.vscode/settings.json", "exposed-config", "low", "Exposed editor config (.vscode)",
           _p(r"\A\s*\{\s*(?:\"|//|\})")),
    _Probe("/docker-compose.yml", "exposed-config", "medium", "Exposed docker-compose.yml", _p(r"(?m)^services:\s*$")),
    _Probe("/.npmrc", "exposed-credentials", "high", ".npmrc exposed (tokens?)",
           _p(r"(?m)^\s*(?:registry\s*=|//\S+:_authToken\s*=|_auth(?:Token)?\s*=)")),
)


@dataclass
class _Baseline:
    status: int = 0
    length: int = 0
    present: bool = False


# Many servers and WAFs answer "403" for whole families of paths (anything starting with a dot,
# any .sql/.zip download) whether or not the file exists. So "not found" is learnt per family,
# and a 401/403 only counts as "present but protected" when that family's baseline was not 401/403.
_DOTFILE, _ARCHIVE, _PLAIN = "dotfile", "archive", "plain"
_BASELINE_PATHS = {
    _PLAIN: "/webatlas-nonexistent-a9f3c1e7-probe",
    _DOTFILE: "/.webatlas-nonexistent-a9f3c1e7",
    _ARCHIVE: "/webatlas-nonexistent-a9f3c1e7.sql",
}
_ARCHIVE_SUFFIXES = (".sql", ".zip", ".tar.gz", ".bak", "~")


def _family(path: str) -> str:
    if any(seg.startswith(".") for seg in path.split("/") if seg):
        return _DOTFILE
    if path.endswith(_ARCHIVE_SUFFIXES):
        return _ARCHIVE
    return _PLAIN


async def _soft404(base: str, fetcher: Fetcher, path: str) -> _Baseline:
    """Fetch an almost-certainly-absent path to learn how the site answers 'not found'."""
    try:
        resp = await fetcher.get(urljoin(base, path), max_bytes=PROBE_MAX_BYTES, same_host=True)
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


def _redirected_away(resp, url: str) -> bool:
    """True if the answer came from somewhere other than the probed URL (another host, or a
    same-host redirect to e.g. /login) — that page says nothing about whether the file exists."""
    if 300 <= resp.status < 400:
        return True
    final = urlsplit(resp.final_url or url)
    asked = urlsplit(url)
    return final.netloc.lower() != asked.netloc.lower() or final.path != asked.path


def _is_hit(resp, probe: _Probe, base: _Baseline, url: str = "") -> bool:
    body = resp.body or b""
    if url and _redirected_away(resp, url):
        return False
    if resp.status in (401, 403):
        # Present but protected is still a finding for VCS/backup paths (the file exists) —
        # unless the site answers 401/403 for this kind of path whether it exists or not.
        if base.present and base.status in (401, 403):
            return False
        return probe.rule in ("exposed-git", "exposed-vcs", "exposed-backup", "exposed-credentials")
    if not (200 <= resp.status < 300) or not body:
        return False
    # A content signature is specific enough to confirm a hit on its own — it beats the soft-404
    # heuristic (a real file may happen to be a similar length to the site's not-found page).
    if probe.signature is not None:
        if isinstance(probe.signature.pattern, bytes):
            return bool(probe.signature.search(body[:PROBE_MAX_BYTES]))
        text = body[:PROBE_MAX_BYTES].decode("utf-8", "replace")
        return bool(probe.signature.search(text))
    # No signature: only trust a 2xx body that clearly differs from the soft-404 response.
    return not _looks_like_softcopy(resp, base)


async def probe_target(base_url: str, fetcher: Fetcher, *, owner_confirmed: bool,
                       max_probes: int = MAX_PROBES,
                       should_stop: Callable[[], bool] | None = None,
                       on_hit: Callable[[SecFinding], Awaitable[None]] | None = None) -> list[SecFinding]:
    """Probe `base_url` for sensitive paths. Does nothing unless owner_confirmed is True.

    Requests never leave the target host: redirects to another host are not followed.
    """
    if not owner_confirmed:
        return []
    host = urlsplit(base_url).netloc
    probes = PROBES[:max_probes]
    baselines: dict[str, _Baseline] = {}
    for fam in {_family(p.path) for p in probes}:
        if should_stop and should_stop():
            return []
        baselines[fam] = await _soft404(base_url, fetcher, _BASELINE_PATHS[fam])
    findings: list[SecFinding] = []
    for probe in probes:
        if should_stop and should_stop():
            break
        url = urljoin(base_url, probe.path)
        try:
            resp = await fetcher.get(url, max_bytes=PROBE_MAX_BYTES, same_host=True)
        except (FetchError, UnsafeTargetError):
            continue
        if _is_hit(resp, probe, baselines[_family(probe.path)], url):
            detail = f"{probe.path} returned HTTP {resp.status}"
            finding = SecFinding(probe.rule, probe.severity, probe.title, detail, host=host, url=url)
            findings.append(finding)
            if on_hit:
                await on_hit(finding)
    return findings
