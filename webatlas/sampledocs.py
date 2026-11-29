"""Tiny but real documents, built with the standard library only.

Used by the built-in demo site, the benchmarks and the tests. PDFs are assembled by hand (pypdf,
with strict=False, rebuilds the cross-reference table) and Office files are zips written with
`zipfile`, so nothing here needs a third-party builder.
"""

from __future__ import annotations

import io
import zipfile
from xml.sax.saxutils import escape


def make_pdf(text: str, author: str = "Jane Doe", creator: str = "Microsoft Word 2019",
             producer: str = "Acme PDF 2.1", title: str = "") -> bytes:
    """A one-page PDF with a text object and an Info dictionary (author, creator, producer)."""
    def esc(s: str) -> str:
        return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")

    lines = text.split("\n")
    ops = "BT /F1 11 Tf 72 720 Td 14 TL " + " ".join(f"({esc(line)}) Tj T*" for line in lines) + " ET"
    content = ops.encode("latin-1", "replace")
    info = f"<< /Author ({esc(author)}) /Creator ({esc(creator)}) /Producer ({esc(producer)})"
    if title:
        info += f" /Title ({esc(title)})"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        (info + " >>").encode("latin-1", "replace"),
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n%s\nendobj\n" % (i, body))
    xref_pos = out.tell()
    out.write(b"xref\n0 %d\n" % (len(objs) + 1))
    out.write(b"0000000000 65535 f \n")
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF"
              % (len(objs) + 1, xref_pos))
    return out.getvalue()


CORE_XML = """<?xml version="1.0"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>{author}</dc:creator>
  <cp:lastModifiedBy>{username}</cp:lastModifiedBy>
  <dc:title>{title}</dc:title>
</cp:coreProperties>"""

APP_XML = """<?xml version="1.0"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>{app}</Application><Company>{company}</Company>
</Properties>"""


def _props(author: str, username: str, title: str, app: str, company: str) -> tuple[str, str]:
    e = escape
    return (CORE_XML.format(author=e(author), username=e(username), title=e(title)),
            APP_XML.format(app=e(app), company=e(company)))


def make_docx(text: str, author="Jane Doe", username="jdoe", company="Acme Corp",
              app="Microsoft Office Word", title="Internal Memo") -> bytes:
    paras = "".join(f"<w:p><w:r><w:t>{escape(line)}</w:t></w:r></w:p>" for line in text.split("\n"))
    doc = ('<?xml version="1.0"?><w:document '
           'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f"<w:body>{paras}</w:body></w:document>")
    core, appx = _props(author, username, title, app, company)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", appx)
        z.writestr("word/document.xml", doc)
    return buf.getvalue()


def make_xlsx(strings: list[str], author="Finance Bot", username="svc_finance",
              company="Acme Corp") -> bytes:
    items = "".join(f"<si><t>{escape(s)}</t></si>" for s in strings)
    shared = ('<?xml version="1.0"?><sst '
              'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
              f'count="{len(strings)}">{items}</sst>')
    core, appx = _props(author, username, "Sheet", "Microsoft Excel", company)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", appx)
        z.writestr("xl/sharedStrings.xml", shared)
    return buf.getvalue()
