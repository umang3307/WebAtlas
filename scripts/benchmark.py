"""Benchmarks: how fast WebAtlas itself is, with the network taken out of the picture.

A generated site is served from memory (no latency, no politeness delay), so the numbers measure
WebAtlas's own work — parsing, link extraction, the passive checks and recon, database writes and
document analysis — not the speed of anyone's internet connection. Real crawls are slower: they
are bound by the per-host delay you choose (0.5 s by default) and by the site's response times.

    python scripts/benchmark.py                 # default sizes, prints a Markdown table
    python scripts/benchmark.py --pages 500 2000 --out docs/benchmarks.md
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import platform
import resource
import sys
import tempfile
import time
from pathlib import Path

import httpx

from webatlas import __version__
from webatlas.analyzer import Analyzer
from webatlas.config import CrawlConfig
from webatlas.crawler import Crawler
from webatlas.db import Database, DbSink
from webatlas.sampledocs import make_docx, make_pdf

HOST = "bench.example"
ROOT = f"https://{HOST}/"
DOCS_PER_PAGE = 3
SECTION_SIZE = 25


class SyntheticSite:
    """`pages` HTML pages in sections of SECTION_SIZE, each linking to its section, the next page
    and DOCS_PER_PAGE unique documents (alternating PDF and DOCX)."""

    def __init__(self, pages: int):
        self.pages = pages
        self._pdf = make_pdf("Annual report\nRevenue and outlook.\nPrepared by j.smith@bench.example",
                             author="J. Smith", producer="Adobe PDF Library 15.0")
        self._docx = make_docx(r"Minutes. Draft saved to C:\Users\jsmith\Documents\minutes.docx",
                               author="J. Smith", username="jsmith")

    def _page(self, i: int) -> bytes:
        section = i // SECTION_SIZE
        links = [f'<a href="/s{section}/p{j}">Page {j}</a>'
                 for j in range(section * SECTION_SIZE, min((section + 1) * SECTION_SIZE, self.pages))]
        links.append(f'<a href="/s{(section + 1) % max(1, self.pages // SECTION_SIZE)}/p'
                     f'{min(self.pages - 1, (section + 1) * SECTION_SIZE)}">Next section</a>')
        docs = [f'<a href="/files/{i}-{k}.{"pdf" if k % 2 == 0 else "docx"}">Doc {k}</a>'
                for k in range(DOCS_PER_PAGE)]
        return (f'<!doctype html><html><head><title>Page {i}</title>'
                '<meta name="generator" content="WordPress 6.2.2">'
                '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script>'
                f"<script>fetch('/api/v1/items?page={i}')</script></head><body>"
                f'<nav>{"".join(links)}</nav><main><p>{"Lorem ipsum dolor sit amet. " * 40}</p>'
                f'{"".join(docs)}</main></body></html>').encode()

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        headers = {"server": "nginx/1.24.0", "content-type": "text/html; charset=utf-8"}
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if path == "/sitemap.xml":
            return httpx.Response(404)
        if path == "/":
            return httpx.Response(200, headers=headers, content=self._page(0))
        if path.startswith("/files/"):
            if path.endswith(".pdf"):
                return httpx.Response(200, headers={"content-type": "application/pdf"}, content=self._pdf)
            return httpx.Response(200, headers={"content-type": "application/vnd.openxmlformats-"
                                                "officedocument.wordprocessingml.document"}, content=self._docx)
        try:
            i = int(path.rsplit("/p", 1)[1])
        except (IndexError, ValueError):
            return httpx.Response(404)
        if not 0 <= i < self.pages:
            return httpx.Response(404)
        return httpx.Response(200, headers=headers, content=self._page(i))

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


async def _resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


def _rss_mb() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def _config(pages: int, **overrides) -> CrawlConfig:
    base = dict(per_host_delay=0, max_pages=pages + 10, max_depth=None, max_doc_checks=None,
                max_duration=None, concurrency=8, use_sitemaps=False)
    base.update(overrides)
    return CrawlConfig(**base)


def bench_crawl(pages: int, *, db_path: Path | None = None, **overrides) -> dict:
    site = SyntheticSite(pages)
    sink = None
    if db_path is not None:
        db = Database(db_path)
        db.create_scan("bench", ROOT, [ROOT], {}, "2026-01-01T00:00:00+00:00")
        sink = DbSink(db, "bench")
    crawler = Crawler(_config(pages, **overrides), transport=site.transport(), resolver=_resolver, sink=sink)
    start = time.perf_counter()
    result = asyncio.run(crawler.crawl([ROOT]))
    if sink is not None:
        sink.flush()
    secs = time.perf_counter() - start
    return {"pages": result.pages_count, "documents": result.documents_count, "requests": result.requests,
            "seconds": secs, "pages_per_s": result.pages_count / secs}


def bench_analysis(pages: int, db_path: Path) -> dict:
    bench_crawl(pages, db_path=db_path)
    db = Database(db_path)
    site = SyntheticSite(pages)
    analyzer = Analyzer(db, "bench", transport=site.transport(), resolver=_resolver)
    analyzer.config = dataclasses.replace(analyzer.config, per_host_delay=0)   # measure WebAtlas, not politeness
    start = time.perf_counter()
    asyncio.run(analyzer.run())
    secs = time.perf_counter() - start
    return {"documents": analyzer.analyzed, "findings": analyzer.findings_count, "seconds": secs,
            "docs_per_s": analyzer.analyzed / secs if secs else 0.0}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pages", type=int, nargs="+", default=[250, 1000, 2500])
    ap.add_argument("--analysis-pages", type=int, default=250,
                    help="Site size for the document-analysis benchmark (3 documents per page).")
    ap.add_argument("--out", type=Path, help="Also write the Markdown report to this file.")
    args = ap.parse_args()

    lines = [f"WebAtlas {__version__} · Python {platform.python_version()} · {platform.system()} "
             f"{platform.machine()} · {time.strftime('%Y-%m-%d')}", "",
             "### Crawl (in-memory results, as the CLI uses)", "",
             "| Pages | Documents | Requests | Time | Pages/s | Passive + recon off |",
             "|---:|---:|---:|---:|---:|---:|"]
    for n in args.pages:
        full = bench_crawl(n)
        lean = bench_crawl(n, passive_scan=False, recon=False)
        lines.append(f"| {full['pages']:,} | {full['documents']:,} | {full['requests']:,} | "
                     f"{full['seconds']:.2f} s | {full['pages_per_s']:,.0f} | {lean['pages_per_s']:,.0f} pages/s |")
        print(lines[-1], file=sys.stderr)

    lines += ["", "### Crawl written to the database (as the scan console uses)", "",
              "| Pages | Documents | Time | Pages/s | Database size |", "|---:|---:|---:|---:|---:|"]
    with tempfile.TemporaryDirectory() as tmp:
        for n in args.pages:
            path = Path(tmp) / f"crawl-{n}.db"
            r = bench_crawl(n, db_path=path)
            size = sum(p.stat().st_size for p in (path, Path(f"{path}-wal")) if p.exists()) / (1024 * 1024)
            lines.append(f"| {r['pages']:,} | {r['documents']:,} | {r['seconds']:.2f} s | "
                         f"{r['pages_per_s']:,.0f} | {size:.1f} MB |")
            print(lines[-1], file=sys.stderr)

        a = bench_analysis(args.analysis_pages, Path(tmp) / "analysis.db")
        lines += ["", "### Document analysis (download, extract, scan for leaks)", "",
                  "| Documents | Findings | Time | Documents/s |", "|---:|---:|---:|---:|",
                  f"| {a['documents']:,} | {a['findings']:,} | {a['seconds']:.2f} s | {a['docs_per_s']:,.0f} |"]
    lines += ["", f"Peak memory (whole run): {_rss_mb():.0f} MB"]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.out:
        args.out.write_text(report)


if __name__ == "__main__":
    main()
