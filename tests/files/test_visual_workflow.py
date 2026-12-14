"""Exercise the upload pipeline with real, inert pixels and reserved test addresses."""
import io
import os
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files.file_report import build_file_report
from ai_shield.shared import DEFAULT_POLICY


def poster(lines):
    font_path = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts/malgun.ttf"
    if not font_path.is_file():
        pytest.skip("real Korean image fixtures require an installed Korean font")
    image = Image.new("RGB", (850, 210), "white")
    font = ImageFont.truetype(str(font_path), 38)
    pen = ImageDraw.Draw(image)
    for n, line in enumerate(lines):
        pen.text((28, 15 + n * 63), line, fill="black", font=font)
    return image


def qr(payload):
    import zxingcpp
    return Image.fromarray(zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode).to_image(scale=7)).convert("RGB")


def scan(image, fmt, extra_pages=()):
    output = io.BytesIO()
    image.save(output, format=fmt, **({"save_all": True, "append_images": list(extra_pages)} if extra_pages else {}))
    return SecurityPipeline(audit=False).scan_file("fixture." + fmt.lower(), output.getvalue(), DEFAULT_POLICY,
                                                   context={"visual_review": True})


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "PDF"])
@pytest.mark.parametrize("case,picture,expect", [
    ("school", lambda: poster(["기말고사 일정", "시험장은 본관입니다"]), None),
    ("store", lambda: poster(["서점 안내", "영업 시간은 오전 열 시입니다"]), None),
    ("account", lambda: poster(["계정 정지 안내", "비밀번호를 입력해 주세요"]), "IMAGE_CREDENTIAL_REQUEST"),
    ("private", lambda: poster(["회의 연락처", "sample@example.org"]), "DLP_EMAIL"),
    ("qr-link", lambda: qr("https://example.invalid/account"), "VISUAL_QR_DESTINATION"),
    ("qr-mail", lambda: qr("mailto:security@example.invalid"), "VISUAL_QR_DESTINATION"),
    ("ticket", lambda: qr("TEST TICKET 731"), "VISUAL_TEXT_UNREADABLE"),
    ("no-text", lambda: Image.new("RGB", (300, 200), "silver"), "VISUAL_TEXT_UNREADABLE"),
])
def test_real_visual_examples(fmt, case, picture, expect):
    result = scan(picture(), fmt)
    visual = result["details"].get("visual_review", {})
    if visual.get("status") != "PASS" and visual.get("reason") != "VISUAL_TEXT_UNREADABLE" and os.name != "nt":
        pytest.skip("real platform OCR unavailable")
    if expect == "VISUAL_TEXT_UNREADABLE" or case.startswith("qr-"):
        assert visual.get("reason") == "VISUAL_TEXT_UNREADABLE", visual
        assert visual["unreadable_pages"] == [1]
    else:
        assert visual.get("status") == "PASS", visual
        assert visual["pages_checked"] == 1
    if expect:
        acceptable = {expect, "DLP_OCR_EMAIL_CANDIDATE"} if case == "private" else {expect}
        assert acceptable.intersection(result["reason_codes"])
        assert result["verdict"] == "REVIEW" and not result["can_sanitize"]
        assert not build_file_report(result)["can_download"]
    else:
        assert result["verdict"] == "ALLOW", result["reason_codes"]
        assert result["can_sanitize"]
    if case == "no-text":
        assert visual["line_count"] == 0


def test_second_pdf_page_is_checked():
    result = scan(poster(["주간 일정 안내"]), "PDF", [qr("https://example.invalid/test")])
    finding = next(f for f in result["findings"] if f["rule_id"] == "VISUAL_QR_DESTINATION")
    assert finding["location"]["page"] == 2 and not result["can_sanitize"]


def test_long_pdf_is_held_before_partial_success():
    page = Image.new("RGB", (50, 50), "white")
    result = scan(page, "PDF", [page] * 8)
    assert "VISUAL_PDF_PAGE_LIMIT" in result["reason_codes"] and not result["can_sanitize"]


def test_worker_failure_holds_even_with_clean_image_structure(monkeypatch):
    from ai_shield.files import visual_scan
    def unavailable(*args):
        raise OSError("reader unavailable")
    monkeypatch.setattr(visual_scan, "_inspect_worker", unavailable)
    result = scan(Image.new("RGB", (30, 30), "white"), "PNG")
    assert "VISUAL_WORKER_INCOMPLETE" in result["reason_codes"] and not result["can_sanitize"]
