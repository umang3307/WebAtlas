"""The `webatlas` command line, run in-process against the fake site (no network)."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import webatlas.cli as cli
from tests.fake_site import FakeSite

runner = CliRunner()


@pytest.fixture
def fake(monkeypatch):
    """Point every crawl the CLI starts at the fake site, and record the config it used."""
    site, seen = FakeSite(), {}
    real = cli.Crawler

    def crawler(config, on_event=None):
        seen["config"] = config
        return real(config, transport=site.transport(), on_event=on_event)

    monkeypatch.setattr(cli, "Crawler", crawler)
    return seen


def test_crawl_prints_summary_and_writes_json(fake, tmp_path):
    out = tmp_path / "r.json"
    res = runner.invoke(cli.app, ["crawl", "http://college.test/", "--allow-private", "--delay", "0",
                                  "--out", str(out)])
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text())
    assert data["documents"], "the fake site links to several documents"


def test_every_scan_switch_reaches_the_config(fake):
    res = runner.invoke(cli.app, ["crawl", "http://college.test/", "--allow-private", "--delay", "0",
                                  "--no-robots", "--no-passive", "--no-recon", "--no-diagnose",
                                  "--no-offsite-documents", "--no-sitemap", "--no-subdomains"])
    assert res.exit_code == 0, res.output
    c = fake["config"]
    assert (c.respect_robots, c.passive_scan, c.recon, c.self_heal) == (False, False, False, False)
    assert (c.include_offsite_documents, c.use_sitemaps, c.include_subdomains) == (False, False, False)
    assert "robots.txt" in res.output     # the user is warned when robots.txt is ignored


def test_defaults_match_the_console(fake):
    from webatlas.config import CrawlConfig
    assert runner.invoke(cli.app, ["crawl", "http://college.test/", "--allow-private", "--delay", "0"]).exit_code == 0
    c = fake["config"]
    for name in ("respect_robots", "passive_scan", "recon", "self_heal", "include_offsite_documents"):
        assert getattr(c, name) == getattr(CrawlConfig, name), name


def test_active_and_osint_get_one_url_not_the_seed_list(fake, monkeypatch):
    got = {}
    monkeypatch.setattr(cli, "_osint", lambda url: got.setdefault("osint", url) and [])
    monkeypatch.setattr(cli, "_active", lambda url, config, ok: got.setdefault("active", (url, ok)) and [])
    res = runner.invoke(cli.app, ["crawl", "http://college.test/", "http://college.test/about",
                                  "--allow-private", "--delay", "0", "--osint", "--active", "--i-own-this-target"])
    assert res.exit_code == 0, res.output
    assert got["osint"] == "http://college.test/"
    assert got["active"] == ("http://college.test/", True)


def test_active_refuses_without_ownership_confirmation(fake):
    res = runner.invoke(cli.app, ["crawl", "http://college.test/", "--allow-private", "--delay", "0", "--active"])
    assert res.exit_code == 0
    assert "--i-own-this-target" in res.output


def test_version():
    res = runner.invoke(cli.app, ["version"])
    assert res.exit_code == 0 and res.output.strip()
