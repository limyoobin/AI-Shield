from io import BytesIO

import pytest
from PIL import Image
from pypdf import PdfReader, PdfWriter

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files import visual_scan
from ai_shield.shared import DEFAULT_POLICY
from ai_shield.tools import sample_generator


def pdf(pages):
    native = PdfReader(BytesIO(sample_generator._pdf())).pages[0]
    raster_bytes = BytesIO()
    Image.new("RGB", (250, 100), "white").save(raster_bytes, "PDF")
    raster = PdfReader(BytesIO(raster_bytes.getvalue())).pages[0]
    writer = PdfWriter()
    for kind in pages:
        page = writer.add_page(raster if kind == "scan" else native)
        if kind == "mixed":
            page.merge_page(raster)
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


@pytest.mark.parametrize("pages, unreadable", [
    (["native"], []), (["mixed"], [1]), (["native", "scan"], [2]), (["scan", "native"], [1]),
])
def test_unreadable_pages_require_their_own_native_text_only_source(monkeypatch, pages, unreadable):
    monkeypatch.setattr(visual_scan, "_inspect_worker", lambda *_: {
        "pages": [{"status": "PASS", "codes": [], "items": []} for _ in pages]})
    report = SecurityPipeline(audit=False).scan_file("reading.pdf", pdf(pages), DEFAULT_POLICY,
                                                    context={"visual_review": True})
    assert report["details"]["visual_review"]["unreadable_pages"] == unreadable
    assert report["verdict"] == ("REVIEW" if unreadable else "ALLOW")
    assert report["can_sanitize"] == (not unreadable)
    assert [f["location"]["page"] for f in report["findings"] if f["rule_id"] == "VISUAL_TEXT_UNREADABLE"] == unreadable


def test_incomplete_page_count_holds_even_if_the_first_page_was_read(monkeypatch):
    monkeypatch.setattr(visual_scan, "_inspect_worker", lambda *_: {
        "pages": [{"status": "PASS", "codes": [], "items": []}]})
    report = SecurityPipeline(audit=False).scan_file("reading.pdf", pdf(["native", "scan"]), DEFAULT_POLICY,
                                                    context={"visual_review": True})
    assert report["verdict"] == "REVIEW" and "VISUAL_WORKER_INCOMPLETE" in report["reason_codes"]
