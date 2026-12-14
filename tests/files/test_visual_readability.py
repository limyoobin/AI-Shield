"""Page-level coverage and contrast recovery, independent of local OCR model availability."""
from io import BytesIO

import pytest
from PIL import Image, ImageDraw

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files import visual_scan
from ai_shield.shared import DEFAULT_POLICY


def line(text, left=10, top=8, right=98, bottom=25):
    return {"text": text, "bbox": [[left, top], [right, top], [right, bottom], [left, bottom]]}


def page(items=(), **details):
    return {"views": [{"status": "PASS", "reason": "test", "items": list(items)}],
            "codes": [], **details}


def summarize(monkeypatch, pages, kind="pdf", digital=()):
    monkeypatch.setattr(visual_scan, "_inspect_worker", lambda data, kind: {"pages": pages})
    return visual_scan.inspect_visual(b"fixture", kind, DEFAULT_POLICY, SecurityPipeline(audit=False)._text,
                                      digital_text_pages=digital)


def test_unreadable_pages_preserve_readable_neighbours_and_qr_findings(monkeypatch):
    qr_only = page([line("123")], codes=["https://example.invalid"], qr_regions=[[0, 0, 120, 80]])
    summary, findings = summarize(monkeypatch, [page([line("Readable text")]), qr_only, page()])
    assert summary["status"] == "ERROR" and summary["reason"] == "VISUAL_TEXT_UNREADABLE"
    assert summary["pages_checked"] == 1 and summary["unreadable_pages"] == [2, 3]
    assert [f["location"] for f in findings if f["rule_id"] == "VISUAL_TEXT_UNREADABLE"] == [
        {"kind": "image_pixels", "page": 2}, {"kind": "image_pixels", "page": 3}]
    assert any(f["rule_id"] == "VISUAL_QR_DESTINATION" for f in findings)


@pytest.mark.parametrize("kind,items,digital,expected", [
    ("png", [line(" . ")], (1,), "ERROR"), ("png", [line("1.")], (), "ERROR"),
    ("jpeg", [], (), "ERROR"), ("webp", [], (), "ERROR"),
    ("pdf", [], (1,), "PASS"), ("pdf", [], (2,), "ERROR"), ("png", [line("금요일")], (), "PASS"),
])
def test_readability_is_page_and_format_specific(monkeypatch, kind, items, digital, expected):
    summary, _ = summarize(monkeypatch, [page(items)], kind, digital)
    assert summary["status"] == expected


def test_text_layer_cannot_override_unread_faint_region_or_engine_failure(monkeypatch):
    partial = {"views": [{"status": "PARTIAL", "reason": "OCR_LOW_CONFIDENCE", "items": [line("제목")]}],
               "codes": []}
    summary, findings = summarize(monkeypatch, [page([line("안내")], unreadable_region=True), partial],
                                  digital=(1, 2))
    assert summary["reason"] == "OCR_LOW_CONFIDENCE" and summary["unreadable_pages"] == [1]
    assert summary["pages_checked"] == 0
    assert [f["rule_id"] for f in findings] == ["VISUAL_TEXT_UNREADABLE"]


def test_missing_worker_pages_cannot_pass(monkeypatch):
    summary, _ = summarize(monkeypatch, [])
    assert summary["status"] == "ERROR"


@pytest.mark.parametrize("paper,faint", [(255, 252), (0, 3), (150, 155)])
def test_retry_detects_faint_ink_beside_readable_text(monkeypatch, paper, faint):
    bitmap = Image.new("RGB", (180, 85), (paper,)*3)
    draw = ImageDraw.Draw(bitmap)
    draw.rectangle((12, 10, 95, 23), fill=(255-paper,)*3)
    for x in range(15, 120, 13):
        draw.rectangle((x, 51, x+6, 63), fill=(faint,)*3)
    data = BytesIO()
    bitmap.save(data, format="PNG")
    header = line("안내")
    reads = []
    def ocr(view):
        reads.append(view)
        return {"status":"PASS", "reason":"test", "engine":"test", "items":[header]}
    monkeypatch.setattr(visual_scan, "_ocr_view", ocr)
    result, = visual_scan._read_pixels(data.getvalue(), "png")
    assert len(reads) == 2 and result["unreadable_region"] and result["recovery_attempted"]
    assert reads[1].getpixel((16, 55)) < 15 and reads[1].getpixel((6, 55)) == 255

    def successful(view):
        items = [header] if view.mode == "RGB" else [header, line("휴관 공지", 12, 49, 122, 65)]
        return {"status":"PASS", "reason":"test", "engine":"test", "items":items}
    monkeypatch.setattr(visual_scan, "_ocr_view", successful)
    recovered, = visual_scan._read_pixels(data.getvalue(), "png")
    assert recovered["recovery_attempted"] and not recovered["unreadable_region"]
    title, faint_line = recovered["views"][-1]["items"]
    assert not title.get("contrast_recovered") and faint_line["contrast_recovered"]


def test_blank_background_and_single_speck_do_not_invent_words():
    display = Image.new("L", (60, 40), 255)
    assert visual_scan._contrast_view(display, []) == (None, None)
    display.putpixel((20, 30), 253)
    assert visual_scan._contrast_view(display, [line("도서관")]) == (None, None)


def test_uneven_lighting_recovers_pale_strokes_outside_the_heading():
    import numpy as np

    ramp = np.broadcast_to(np.linspace(150, 245, 640, dtype="uint8"), (160, 640)).copy()
    ramp[10:25, 20:90] = 0
    for x in range(100, 320, 15):
        ramp[80:94, x:x+5] -= 8
    corrected, mask = visual_scan._contrast_view(Image.fromarray(ramp).convert("RGB"), [line("운영 안내")])
    assert corrected is not None and mask is not None
    assert corrected.getpixel((117, 85)) < 80
    assert corrected.getpixel((125, 85)) > 200
