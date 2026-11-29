"""Tiny real documents for analysis tests.

The builders live in the package (webatlas.sampledocs) so the demo site and benchmarks share
them; the zip-bomb helper is test-only.
"""

from __future__ import annotations

import io
import zipfile

from webatlas.sampledocs import CORE_XML, make_docx, make_pdf, make_xlsx

__all__ = ["make_docx", "make_pdf", "make_xlsx", "make_zip_bomb"]


def make_zip_bomb(member: str = "word/document.xml") -> bytes:
    """A small file that claims a huge part, to test the zip-bomb guard."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("docProps/core.xml", CORE_XML.format(author="x", username="y", title="z"))
        z.writestr(member, b"A" * (40 * 1024 * 1024))   # 40 MB part, compresses tiny
    return buf.getvalue()
