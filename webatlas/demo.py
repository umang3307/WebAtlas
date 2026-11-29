"""A built-in sample website, so WebAtlas can be tried — and shown — with no network at all.

`webatlas demo` opens the scan console wired to this site through an in-memory transport: every
request the crawler, analyser, active probe and OSINT lookup make is answered here, and nothing
ever leaves the machine. The site is a fictional college ("Northfield College", on the reserved
.example domain) built to exercise every feature: sections and sub-pages, a sitemap and robots.txt,
documents that leak metadata and internal paths, weak security headers, fingerprintable
technology, an exposed .git directory for the opt-in active probe, and canned crt.sh / Wayback
answers for OSINT.

All "secrets" in the sample documents are assembled at runtime from fragments and are fake.
"""

from __future__ import annotations

import asyncio
import json
import random
from html import escape
from urllib.parse import urlsplit

import httpx

from webatlas.sampledocs import make_docx, make_pdf, make_xlsx

DEMO_HOST = "www.northfield.example"
DEMO_URL = f"https://{DEMO_HOST}/"
CDN_HOST = "cdn.northfield.example"
_ORG = "Northfield College"

# Fake, runtime-assembled sample secrets (never a literal in the source).
_FAKE_AWS_KEY = "AK" + "IA" + "NF7Q2DMO3XK9P4LW"
_FAKE_DB_PASSWORD = "nf" + "-" + "Summer" + "2026" + "!"

_SECTIONS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    # path: (title, [(sub-path, sub-title)])
    "/admissions/": ("Admissions", [("/admissions/undergraduate", "Undergraduate programmes"),
                                    ("/admissions/postgraduate", "Postgraduate programmes"),
                                    ("/admissions/scholarships", "Scholarships and fee waivers"),
                                    ("/admissions/international", "International applicants")]),
    "/departments/": ("Departments", [("/departments/computer-science", "Computer Science"),
                                      ("/departments/physics", "Physics"),
                                      ("/departments/history", "History"),
                                      ("/departments/business", "Business School")]),
    "/notices/": ("Notices", [("/notices/examinations", "Examination notices"),
                              ("/notices/circulars", "Circulars"),
                              ("/notices/holidays", "Holiday calendar")]),
    "/tenders/": ("Tenders", [("/tenders/open", "Open tenders"),
                              ("/tenders/awarded", "Awarded contracts")]),
    "/research/": ("Research", [("/research/publications", "Publications"),
                                ("/research/grants", "Grants and funding"),
                                ("/research/centres", "Research centres")]),
    "/library/": ("Library", [("/library/e-resources", "E-resources"),
                              ("/library/hours", "Opening hours")]),
    "/about/": ("About", [("/about/leadership", "Leadership"),
                          ("/about/accreditation", "Accreditation"),
                          ("/about/contact", "Contact us")]),
}


def _documents() -> dict[str, tuple[str, bytes, str]]:
    """path -> (content type, bytes, linking page path). Built once per site."""
    pdf = "application/pdf"
    docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    word = "Microsoft Word 2016"
    return {
        "/files/admissions/prospectus-2026.pdf": (pdf, make_pdf(
            f"{_ORG} prospectus 2026\nUndergraduate and postgraduate programmes, campus life,\n"
            "hostel facilities and the admissions calendar.", author="Admissions Office",
            creator=word, producer="Adobe PDF Library 15.0", title="Prospectus 2026"),
            "/admissions/undergraduate"),
        "/files/admissions/fee-structure-2026-27.xlsx": (xlsx, make_xlsx(
            ["Programme", "Tuition (per year)", "B.Tech CSE", "185000", "B.Sc Physics", "92000",
             "Queries: accounts@northfield.example", "Prepared by r.mehta@northfield.example"],
            author="Rakesh Mehta", username="r.mehta", company=_ORG), "/admissions/undergraduate"),
        "/files/admissions/application-form.docx": (docx, make_docx(
            "Application form for admission 2026\nFull name\nDate of birth\nProgramme applied for",
            author="Admissions Office", username="adm_clerk2", company=_ORG, title="Application form"),
            "/admissions/postgraduate"),
        "/files/admissions/international-guide.pdf": (pdf, make_pdf(
            "Guide for international applicants\nVisa letters, English requirements, fees in USD.",
            author="International Office", creator=word, producer="Microsoft: Print To PDF"),
            "/admissions/international"),
        "/files/notices/exam-timetable-dec-2026.pdf": (pdf, make_pdf(
            "End-semester examination timetable, December 2026\nAll programmes, all years.",
            author="Controller of Examinations", creator="Microsoft Excel 2016",
            producer="Microsoft Excel 2016"), "/notices/examinations"),
        "/files/notices/circular-anti-ragging.pdf": (pdf, make_pdf(
            "Circular: anti-ragging committee and helpline\nContact the proctor's office.",
            author="Registrar", creator=word, producer="Adobe PDF Library 15.0"), "/notices/circulars"),
        "/files/notices/holiday-list-2027.pdf": (pdf, make_pdf(
            "List of holidays for the calendar year 2027.", author="Registrar", creator=word,
            producer="Adobe PDF Library 15.0"), "/notices/holidays"),
        "/files/tenders/tender-lab-equipment-2026.pdf": (pdf, make_pdf(
            "Tender notice: supply and installation of physics laboratory equipment\n"
            "Last date for submission: 15 January 2027.", author="Purchase Section",
            creator=word, producer="Nitro Pro 13.70"), "/tenders/open"),
        "/files/tenders/tender-boq.xlsx": (xlsx, make_xlsx(
            ["Bill of quantities", "Item", "Oscilloscope 100 MHz", "Qty 12",
             r"Source file: \\NF-FS01\Purchase\2026\BOQ_final_v3.xlsx",
             "Approved by purchase@northfield.example"],
            author="Suresh Iyer", username="NORTHFIELD\\siyer", company=_ORG), "/tenders/open"),
        "/files/tenders/corrigendum-1.docx": (docx, make_docx(
            "Corrigendum 1 to tender NF/PUR/2026/114\nThe last date is extended by one week.",
            author="Suresh Iyer", username="siyer", company=_ORG, title="Corrigendum"), "/tenders/open"),
        "/files/tenders/award-letter-2025-09.pdf": (pdf, make_pdf(
            "Letter of award: campus Wi-Fi upgrade, September 2025.", author="Purchase Section",
            creator=word, producer="Nitro Pro 13.70"), "/tenders/awarded"),
        "/files/research/annual-report-2025.pdf": (pdf, make_pdf(
            "Research annual report 2025\n142 publications, 18 funded projects, 4 patents filed.",
            author="Dean of Research", creator="Adobe InDesign 18.2", producer="Adobe PDF Library 17.0"),
            "/research/publications"),
        "/files/research/grant-proposal-draft.docx": (docx, make_docx(
            "CONFIDENTIAL - DRAFT - NOT FOR CIRCULATION\nProposal: low-cost seismic sensor network\n"
            r"Working copy: C:\Users\arao\Documents\Grants\2026\seismic_v7.docx" "\n"
            "Budget sheet on http://intranet.northfield.local/grants/budget",
            author="Dr. Ananya Rao", username="arao", company=_ORG, title="Grant proposal (draft)"),
            "/research/grants"),
        "/files/research/publications-2025.xlsx": (xlsx, make_xlsx(
            ["Title", "Authors", "Venue", "Seismic arrays on a budget", "A. Rao, K. Bose", "Sensors"],
            author="Research Office", username="res_office", company=_ORG), "/research/publications"),
        "/files/departments/cs/syllabus-btech-cse.pdf": (pdf, make_pdf(
            "B.Tech Computer Science syllabus\nData structures, operating systems, networks, ML.",
            author="Prof. K. Bose", creator="LaTeX with hyperref", producer="pdfTeX-1.40.25"),
            "/departments/computer-science"),
        "/files/departments/cs/lab-manual-networks.pdf": (pdf, make_pdf(
            "Computer networks lab manual\nExperiment 7: upload results to the lab bucket\n"
            f"aws_access_key_id = {_FAKE_AWS_KEY}\nServer: 10.20.4.15 (lab-gw.northfield.local)",
            author="lab_admin", creator=word, producer="Microsoft: Print To PDF"),
            "/departments/computer-science"),
        "/files/departments/physics/syllabus-bsc-physics.pdf": (pdf, make_pdf(
            "B.Sc Physics syllabus\nMechanics, electromagnetism, quantum mechanics.",
            author="Physics Department", creator=word, producer="Adobe PDF Library 15.0"),
            "/departments/physics"),
        "/files/departments/history/reading-list.docx": (docx, make_docx(
            "History reading list, semester 3\nPrimary sources and secondary literature.",
            author="Dr. Meera Nair", username="mnair", company=_ORG, title="Reading list"),
            "/departments/history"),
        "/files/departments/business/case-study-pack.pdf": (pdf, make_pdf(
            "Case study pack: operations management\nFor enrolled students only.",
            author="Business School", creator="Microsoft PowerPoint 2016",
            producer="Microsoft PowerPoint 2016"), "/departments/business"),
        "/files/library/e-resources-guide.pdf": (pdf, make_pdf(
            "Guide to the library's e-resources\nRemote access via the campus proxy.",
            author="Librarian", creator=word, producer="Adobe PDF Library 15.0"), "/library/e-resources"),
        "/files/about/accreditation-report-2025.pdf": (pdf, make_pdf(
            "Self-study report for accreditation, 2025\nCriteria I-VII with supporting evidence.",
            author="IQAC Coordinator", creator="LibreOffice Writer 7.3", producer="LibreOffice 7.3"),
            "/about/accreditation"),
        "/files/about/organisation-chart.pdf": (pdf, make_pdf(
            "Organisation chart\nGoverning body, academic council, administration.",
            author="Registrar", creator=word, producer="Adobe PDF Library 15.0"), "/about/leadership"),
    }


_EXTRA_PAGES = {
    # Reachable only through the sitemap (no menu links here) — shows the sitemap at work.
    "/alumni/reunion-2026": ("Alumni reunion 2026", '<p>Join us on campus in March. '
                             '<a href="/files/alumni/reunion-brochure.pdf">Brochure</a></p>'),
    # A directory listing left switched on.
    "/files/old/": ("Index of /files/old", '<html><head><title>Index of /files/old</title></head><body>'
                    '<h1>Index of /files/old</h1><pre><a href="../">Parent Directory</a>\n'
                    '<a href="admissions-2019.pdf">admissions-2019.pdf</a></pre></body></html>'),
}

# Links that don't belong to a document list (e.g. to the forgotten directory listing).
_EXTRA_LINKS = {"/notices/circulars": [("/files/old/", "Older circulars")]}

_ACTIVE_FILES = {
    "/.git/config": ("text/plain", b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                     b"[remote \"origin\"]\n\turl = git@git.northfield.local:web/site.git\n"),
    "/.git/HEAD": ("text/plain", b"ref: refs/heads/main\n"),
    "/.well-known/security.txt": ("text/plain", b"Contact: mailto:security@northfield.example\n"),
}


class DemoSite:
    """The sample site as an httpx transport (async, for the crawler) plus an OSINT transport."""

    def __init__(self, latency: tuple[float, float] = (0.02, 0.12), seed: int = 7) -> None:
        self.latency = latency
        self._rng = random.Random(seed)
        self.docs = _documents()
        self.docs["/files/alumni/reunion-brochure.pdf"] = ("application/pdf", make_pdf(
            "Alumni reunion 2026 brochure", author="Alumni Cell", creator="Canva",
            producer="Canva"), "/alumni/reunion-2026")
        self.docs["/files/old/admissions-2019.pdf"] = ("application/pdf", make_pdf(
            "Admissions 2019 (archived)", author="Admissions Office", creator="Microsoft Word 2010",
            producer="Adobe PDF Library 9.0"), "/files/old/")
        self.offsite = {"/brochures/campus-brochure.pdf": make_pdf(
            "Campus brochure", author="Communications", creator="Adobe InDesign 17.0",
            producer="Adobe PDF Library 16.0")}
        self.pages = self._build_pages()
        self.requests = 0

    # ------------------------------------------------------------------ site content

    def _nav(self) -> str:
        items = "".join(f'<li><a href="{p}">{escape(t)}</a></li>' for p, (t, _) in _SECTIONS.items())
        return f'<nav class="main-menu"><ul><li><a href="/">Home</a></li>{items}</ul></nav>'

    def _page(self, title: str, body: str) -> bytes:
        # Deliberately realistic, imperfect markup: a CMS generator tag, a versioned jQuery,
        # analytics, inline JS that calls API endpoints, an http:// image (mixed content) and a
        # login form that posts over http.
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{escape(title)} | {_ORG}</title>
<meta name="generator" content="WordPress 6.2.2">
<link rel="stylesheet" href="/wp-content/themes/northfield/style.css?ver=6.2.2">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-NF2026DEMO"></script>
<script>
  fetch('/wp-json/wp/v2/posts?per_page=5');
  const notices = '/api/v1/notices?limit=20';
  window.portal = {{ login: '/portal/login.php', search: '/api/v1/search' }};
</script></head><body>
<header><a class="logo" href="/"><img src="http://{CDN_HOST}/img/logo.png" alt="{_ORG}"></a>
{self._nav()}
<form class="portal-login" action="http://{DEMO_HOST}/portal/login.php" method="post">
<input name="user"><input name="pass" type="password"><button>Log in</button></form></header>
<main><h1>{escape(title)}</h1>{body}</main>
<footer><a href="/about/contact">Contact</a> · <a href="https://twitter.com/northfield_example">Twitter</a>
 · <a href="mailto:info@northfield.example">info@northfield.example</a></footer>
</body></html>""".encode()

    def _build_pages(self) -> dict[str, bytes]:
        links_by_page: dict[str, list[tuple[str, str]]] = {}
        for path, (_ctype, _data, page) in self.docs.items():
            links_by_page.setdefault(page, []).append((path, path.rsplit("/", 1)[1]))

        def doc_list(page: str) -> str:
            items = links_by_page.get(page, []) + _EXTRA_LINKS.get(page, [])
            if not items:
                return ""
            lis = "".join(f'<li><a href="{escape(h)}">{escape(t)}</a></li>' for h, t in items)
            return f'<h2>Downloads</h2><ul class="downloads">{lis}</ul>'

        pages: dict[str, bytes] = {}
        home = ['<p>Welcome to Northfield College. Explore our programmes, notices and research.</p>',
                '<ul class="quick">',
                '<li><a href="/notices/examinations">December examinations</a></li>',
                '<li><a href="/download.php?id=17">Scholarship guidelines (PDF)</a></li>',
                f'<li><a href="https://{CDN_HOST}/brochures/campus-brochure.pdf">Campus brochure</a></li>',
                '<li><a href="/notices/archive-2019">Notice archive 2019</a></li>',
                '<li><a href="/staff-only/payroll">Staff payroll</a></li>',
                '<li><a href="http://' + DEMO_HOST + '/library/hours">Library hours</a></li>',
                '</ul>']
        pages["/"] = self._page("Home", "".join(home))
        for path, (title, subs) in _SECTIONS.items():
            lis = "".join(f'<li><a href="{p}">{escape(t)}</a></li>' for p, t in subs)
            pages[path] = self._page(title, f"<p>{escape(title)} at {_ORG}.</p><ul>{lis}</ul>")
            for sub, sub_title in subs:
                body = f"<p>Information about {escape(sub_title.lower())}.</p>" + doc_list(sub)
                pages[sub] = self._page(sub_title, body)
        for path, (title, body) in _EXTRA_PAGES.items():
            pages[path] = (body.encode() if path.endswith("/") and path.startswith("/files/")
                           else self._page(title, body + doc_list(path)))
        return pages

    # ------------------------------------------------------------------ transport

    def _headers(self, ctype: str) -> dict[str, str]:
        # Weak headers on purpose: version disclosure, no HSTS/CSP, a cookie without flags.
        return {"content-type": ctype, "server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3",
                "set-cookie": "PHPSESSID=8f3a2c9e1b7d4f60; path=/"}

    def respond(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        url = request.url
        host, path = url.host, url.path
        if host == CDN_HOST:
            if path in self.offsite:
                return httpx.Response(200, headers={"content-type": "application/pdf"},
                                      content=self.offsite[path])
            return httpx.Response(404)
        if host != DEMO_HOST:
            return httpx.Response(404, text="This address isn't part of the WebAtlas demo site.")
        if url.scheme == "http" and not path.startswith("/portal/"):
            # Like most real sites: plain http redirects to https (the login form still posts over
            # http, which the passive scan flags).
            return httpx.Response(301, headers={**self._headers("text/html"),
                                                "location": str(url.copy_with(scheme="https"))})
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /staff-only/\nCrawl-delay: 0\n\n"
                                            f"Sitemap: https://{DEMO_HOST}/sitemap.xml\n")
        if path == "/sitemap.xml":
            locs = "".join(f"<url><loc>https://{DEMO_HOST}{p}</loc></url>"
                           for p in ["/", *_SECTIONS, "/alumni/reunion-2026"])
            return httpx.Response(200, headers={"content-type": "application/xml"},
                                  text=f'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/'
                                       f'schemas/sitemap/0.9">{locs}</urlset>')
        if path == "/download.php" and url.params.get("id") == "17":
            return httpx.Response(200, headers={
                "content-type": "application/octet-stream",
                "content-disposition": 'attachment; filename="scholarship-guidelines-2026.pdf"'},
                content=make_pdf("Scholarship guidelines 2026\nMerit-cum-means scholarships.",
                                 author="Scholarship Cell", creator="Microsoft Word 2016",
                                 producer="Adobe PDF Library 15.0"))
        if path in _ACTIVE_FILES:
            ctype, body = _ACTIVE_FILES[path]
            return httpx.Response(200, headers={"content-type": ctype}, content=body)
        if path in self.docs:
            ctype, body, _ = self.docs[path]
            return httpx.Response(200, headers=self._headers(ctype), content=body)
        page = self.pages.get(path) or (self.pages.get(path + "/") if not path.endswith("/") else None)
        if page is not None:
            return httpx.Response(200, headers=self._headers("text/html; charset=UTF-8"), content=page)
        return httpx.Response(404, headers=self._headers("text/html; charset=UTF-8"),
                              content=self._page("Page not found", "<p>Sorry, that page doesn't exist.</p>"))

    async def _async_respond(self, request: httpx.Request) -> httpx.Response:
        lo, hi = self.latency
        if hi > 0:
            await asyncio.sleep(self._rng.uniform(lo, hi))   # feel like a real (polite) crawl
        return self.respond(request)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._async_respond)

    # ------------------------------------------------------------------ OSINT (crt.sh / Wayback)

    @staticmethod
    def _osint(request: httpx.Request) -> httpx.Response:
        host = urlsplit(str(request.url)).hostname or ""
        if host == "crt.sh":
            names = ["www", "mail", "portal", "lms", "library", "vpn", "dev", "admissions-old", "cdn"]
            rows = [{"name_value": f"{n}.northfield.example"} for n in names]
            return httpx.Response(200, json=rows)
        if host == "web.archive.org":
            old = ["/", "/admissions/2019", "/notices/results-2018.pdf", "/old-portal/login.asp",
                   "/files/tenders/2017/tender-cctv.pdf", "/staff/directory.xls", "/api/v0/notices"]
            return httpx.Response(200, text=json.dumps([["original"]] +
                                                       [[f"http://{DEMO_HOST}{p}"] for p in old]))
        return httpx.Response(404)

    def osint_transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._osint)


async def demo_resolver(host: str) -> list[str]:
    """Every host resolves to one public documentation-style address: no DNS lookups happen, and
    the transport answers in memory, so the demo never touches the network."""
    return ["93.184.216.34"]
