"""Phase 7: active probing — opt-in, ownership-gated sensitive-path checks.

No real network: an httpx.MockTransport serves the probe responses.
"""

from __future__ import annotations

import asyncio
import time

import httpx

from webatlas.active import probe_target
from webatlas.config import CrawlConfig
from webatlas.fetcher import Fetcher
from webatlas.web import create_app

GENERIC_404 = "<html><body>Page not found - generic site page</body></html>"


def make_site(files: dict):
    """files: path -> (status, body). Everything else returns a soft-404 (200 + generic body)."""
    def handler(req):
        entry = files.get(req.url.path)
        if entry is None:
            return httpx.Response(200, text=GENERIC_404)
        status, body = entry
        return httpx.Response(status, text=body)
    return httpx.MockTransport(handler)


async def _probe(files, **kw):
    cfg = CrawlConfig(allow_private_networks=True, per_host_delay=0)
    async with Fetcher(cfg, transport=make_site(files)) as f:
        return await probe_target("http://site.test/", f, **kw)


async def _probe_with(handler):
    cfg = CrawlConfig(allow_private_networks=True, per_host_delay=0)
    async with Fetcher(cfg, transport=httpx.MockTransport(handler)) as f:
        return await probe_target("http://site.test/", f, owner_confirmed=True)


def probe(files, **kw):
    return asyncio.run(_probe(files, **kw))


# --------------------------------------------------------------------------- gating

def test_does_nothing_without_confirmation():
    finds = probe({"/.git/config": (200, "[core]")}, owner_confirmed=False)
    assert finds == []


# --------------------------------------------------------------------------- detection

def test_finds_signature_matched_files():
    files = {
        "/.git/config": (200, "[core]\n\trepositoryformatversion = 0"),
        "/.env": (200, "API_KEY=abc123\nDB_PASSWORD=secret"),
        "/phpinfo.php": (200, "<title>phpinfo()</title> PHP Version 8.2"),
    }
    rules = {f.rule for f in probe(files, owner_confirmed=True)}
    assert {"exposed-git", "exposed-env", "exposed-phpinfo"} <= rules

def test_soft_404_not_reported():
    # Site answers 200 + generic page for everything, including the probed paths.
    assert probe({}, owner_confirmed=True) == []

def test_signature_mismatch_not_reported():
    # /.env path returns a 200 page that doesn't look like an env file.
    files = {"/.env": (200, "<html>welcome</html>")}
    assert [f for f in probe(files, owner_confirmed=True) if f.rule == "exposed-env"] == []

def test_protected_but_present_counts_for_vcs_and_backups():
    files = {"/.git/config": (403, "Forbidden"), "/backup.sql": (403, "Forbidden")}
    rules = {f.rule for f in probe(files, owner_confirmed=True)}
    assert "exposed-git" in rules and "exposed-backup" in rules

def test_blanket_403_on_dotfiles_is_not_a_finding():
    # Many servers/WAFs forbid every dot-path whether it exists or not: that's not evidence.
    def handler(req):
        if any(seg.startswith(".") for seg in req.url.path.split("/") if seg):
            return httpx.Response(403, text="Forbidden")
        return httpx.Response(404, text="nope")
    assert asyncio.run(_probe_with(handler)) == []


def test_blanket_403_on_archives_is_not_a_finding():
    def handler(req):
        if req.url.path.endswith((".sql", ".zip", ".gz", ".bak", "~")):
            return httpx.Response(403, text="Forbidden")
        return httpx.Response(404, text="nope")
    assert asyncio.run(_probe_with(handler)) == []


def test_redirect_to_another_host_is_never_followed():
    seen = set()
    def handler(req):
        seen.add(req.url.host)
        if req.url.host == "site.test":
            return httpx.Response(302, headers={"location": "https://elsewhere.test" + req.url.path})
        return httpx.Response(200, text="[core]\nAPI_KEY=x\n-----BEGIN RSA PRIVATE KEY-----")
    assert asyncio.run(_probe_with(handler)) == []
    assert seen == {"site.test"}


def test_same_host_redirect_to_a_login_page_is_not_a_hit():
    def handler(req):
        if req.url.path == "/login":
            return httpx.Response(200, text="<?php // login form: enter your password\nAPI_KEY=1")
        return httpx.Response(302, headers={"location": "/login"})
    assert asyncio.run(_probe_with(handler)) == []


def test_login_page_mentioning_password_is_not_a_config_backup():
    files = {"/config.php.bak": (200, "<html><form>Username <input> Password <input></form></html>")}
    assert probe(files, owner_confirmed=True) == []


def test_binary_signatures_match_real_files_only():
    def handler(req):
        bodies = {"/backup.zip": b"PK\x03\x04rest", "/backup.tar.gz": b"\x1f\x8b\x08\x00",
                  "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00"}
        if req.url.path in bodies:
            return httpx.Response(200, content=bodies[req.url.path])
        return httpx.Response(404)
    finds = asyncio.run(_probe_with(handler))
    assert {f.url.rsplit("/", 1)[1] for f in finds} == {"backup.zip", "backup.tar.gz", ".DS_Store"}
    # The same paths answering with an HTML page are not hits.
    assert probe({"/backup.zip": (200, "<html>download</html>"),
                  "/.DS_Store": (200, "<html>Bud1</html>")}, owner_confirmed=True) == []


def test_404_paths_not_reported():
    files = {"/.git/config": (404, "nope")}
    assert probe(files, owner_confirmed=True) == []

def test_severity_set_on_findings():
    finds = probe({"/id_rsa": (200, "-----BEGIN RSA PRIVATE KEY-----")}, owner_confirmed=True)
    assert finds and finds[0].severity == "critical"

def test_stop_halts_probing():
    finds = probe({"/.git/config": (200, "[core]")}, owner_confirmed=True, should_stop=lambda: True)
    assert finds == []


# --------------------------------------------------------------------------- web job

def _app(tmp_path, files):
    app = create_app(db_path=tmp_path / "a.db", allow_private=True, transport=make_site(files))
    db = app.config["MANAGER"].db
    db.create_scan("s1", "http://site.test/", ["http://site.test/"], {}, "2026-11-29T00:00:00+00:00")
    db.set_status("s1", status="done")
    return app


def _wait(c, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        s = c.get("/api/scans/s1").get_json()["active"]
        if s["status"] in ("done", "error"):
            return s
        time.sleep(0.05)
    raise AssertionError("active probe did not finish")


def test_web_requires_confirmation(tmp_path):
    app = _app(tmp_path, {"/.git/config": (200, "[core]")})
    c = app.test_client()
    assert c.post("/api/scans/s1/active", json={}).status_code == 403
    assert c.post("/api/scans/s1/active", json={"confirm": False}).status_code == 403


def test_web_active_stores_findings_tagged_active(tmp_path):
    app = _app(tmp_path, {"/.git/config": (200, "[core]\n"), "/.env": (200, "API_KEY=secret\nDB_HOST=localhost")})
    c = app.test_client()
    assert c.post("/api/scans/s1/active", json={"confirm": True}).status_code == 200
    assert _wait(c)["status"] == "done"
    snap = c.get("/api/scans/s1").get_json()
    active = [f for f in snap["security"] if f.get("source") == "active"]
    assert {f["rule"] for f in active} >= {"exposed-git", "exposed-env"}


def test_web_active_rerun_replaces(tmp_path):
    app = _app(tmp_path, {"/.git/config": (200, "[core]")})
    c = app.test_client()
    c.post("/api/scans/s1/active", json={"confirm": True})
    _wait(c)
    c.post("/api/scans/s1/active", json={"confirm": True})
    _wait(c)
    snap = c.get("/api/scans/s1").get_json()
    assert len([f for f in snap["security"] if f.get("source") == "active"
                and f["rule"] == "exposed-git"]) == 1


def test_web_active_unknown_scan_404(tmp_path):
    app = _app(tmp_path, {})
    assert app.test_client().post("/api/scans/nope/active", json={"confirm": True}).status_code == 404


def test_web_active_stop_when_none_running_409(tmp_path):
    app = _app(tmp_path, {})
    assert app.test_client().post("/api/scans/s1/active/stop", json={}).status_code == 409
