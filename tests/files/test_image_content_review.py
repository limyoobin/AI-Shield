"""Local OCR evidence and delivery coverage, with harmless in-memory artwork."""
import copy
import io
import random
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents import document_review
from ai_shield.files.file_report import build_file_report
from ai_shield.files.ocr_adapter import OCRAdapter, inspect_ocr_lines
from ai_shield.shared import DEFAULT_POLICY


def image_with_text(lines=(), fmt="PNG"):
    image = Image.new("RGB", (840, 240), "white")
    draw = ImageDraw.Draw(image)
    if lines:
        font = ImageFont.truetype(r"C:\Windows\Fonts\malgun.ttf", 38)
        for i, line in enumerate(lines):
            draw.text((28, 18 + i * 70), line, font=font, fill="black")
    else:
        draw.ellipse((60, 35, 170, 145), fill="green")
    output = io.BytesIO()
    image.save(output, fmt)
    return output.getvalue()


def ocr_item(text, y):
    return {"text": text, "bbox": [[0, y], [150, y], [150, y + 20], [0, y + 20]]}


@pytest.mark.parametrize("lines,expected", [
    (["계정이 곧 정지됩니다", "인증번호를 입력하세요"], True),
    (["고객 지원", "비밀번호를 보내 주세요"], True),
    (["계정 보안 안내", "인증번호를 절대 공유하지 마세요"], False),
    (["로그인", "계정 이름", "비밀번호"], False),
    (["월간 현황", "전체 일정은 다음 주에 정합니다"], False),
])
def test_ocr_screenshot_requests_have_bounded_evidence(lines, expected):
    items = [ocr_item(line, i * 30) for i, line in enumerate(lines)]
    hits, _ = inspect_ocr_lines(items, SecurityPipeline(audit=False)._text, DEFAULT_POLICY)
    matches = [f for f in hits if f["rule_id"] == "IMAGE_CREDENTIAL_REQUEST"]
    assert bool(matches) == expected
    if expected:
        assert matches[0]["evidence"] == "[REDACTED]"
        assert matches[0]["location"]["kind"] == "image_pixels"
        assert "confidence" not in matches[0]["location"]
        assert matches[0]["location"]["bbox"][-1][1] == (len(lines) - 1) * 30 + 20


@pytest.mark.parametrize("text,expected", [
    ("sample@example org", True),
    ("연락 메일 주소: reader @ inbox com", True),
    ("daily@ mailbox net", True),
    ("sample@example.org", False),  # The exact email belongs to the existing DLP rule.
    ("교육 시간에는 @sample 멘션을 실습합니다.", False),
    ("Mention @alice org", False),
    ("메일 별칭을 정하고 com 도메인에 대해 학습합니다.", False),
    ("총액 35000 원, @단가 300원", False),
    ("sample@example organization", False),
])
def test_missing_domain_dot_is_an_ocr_only_email_candidate(text, expected):
    items = [ocr_item("주소 표기 확인", 0), ocr_item(text, 40)]
    hits, _ = inspect_ocr_lines(items, SecurityPipeline(audit=False)._text, DEFAULT_POLICY)
    candidates = [f for f in hits if f["rule_id"] == "DLP_OCR_EMAIL_CANDIDATE"]
    assert bool(candidates) is expected
    if candidates:
        candidate = candidates[0]
        assert candidate["threat_type"] == "DLP" and candidate["evidence"] == "[REDACTED]"
        assert candidate["location"]["bbox"] == items[1]["bbox"]
        assert candidate["location"]["line_start"] == candidate["location"]["line_end"] == 2


def test_local_rendered_bitmap_checks_pixels_and_bytes_independently_of_upload(monkeypatch):
    from ai_shield.files import ocr_adapter
    adapter = OCRAdapter(max_pixels=16_000_000)
    monkeypatch.setattr(adapter, "status", lambda: {"ready": True, "engine": "Windows.Media.Ocr", "languages": ["ko"]})
    monkeypatch.setattr(ocr_adapter, "_windows_ocr", lambda *args: {"items": []})
    # Incompressible pixels can make a locally generated lossless PNG larger
    # than the compressed JPEG/PDF input accepted by the upload path.
    image = Image.frombytes("RGB", (1400, 1400), random.Random(2026).randbytes(1400 * 1400 * 3))
    raster = io.BytesIO()
    image.save(raster, "PNG", compress_level=0)
    data = raster.getvalue()
    assert 5 * 1024 * 1024 < len(data) < 16 * 1024 * 1024
    assert adapter.scan(data)["status"] == "SKIPPED"
    assert adapter.scan_rendered(data)["status"] == "PASS"
    assert adapter.scan_rendered(bytes(16 * 1024 * 1024 + 1))["status"] == "SKIPPED"
    oversized = io.BytesIO()
    Image.new("L", (2001, 2000), 0).save(oversized, "PNG")
    assert adapter.scan_rendered(oversized.getvalue())["status"] == "SKIPPED"
    assert adapter.scan_rendered(image_with_text(fmt="JPEG"))["status"] == "SKIPPED"


@pytest.mark.parametrize("status,reason", [
    ("SKIPPED", "OCR_DEPENDENCY_MISSING"), ("ERROR", "OCR_TIME_LIMIT"), ("PARTIAL", "OCR_LOW_CONFIDENCE"),
])
def test_manual_upload_holds_when_pixel_inspection_incomplete(monkeypatch, status, reason):
    from ai_shield.files import visual_scan
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    monkeypatch.setattr(visual_scan, "_inspect_worker", lambda data, kind: {
        "pages": [{"status": status, "reason": reason, "items": [], "codes": []}]})
    parsed = document_review.parse_upload("drawing.png", image_with_text(), copy.deepcopy(DEFAULT_POLICY))
    scan = parsed["scan_result"]
    assert scan["verdict"] == "REVIEW" and scan["clean_bytes"] is None
    report = build_file_report(scan)
    assert not report["can_download"] and not report["original_file_approved"]
    assert "화면 속 글자" in report["headline"]


def test_structure_only_legacy_report_does_not_offer_uninspected_image():
    data = image_with_text()
    result = SecurityPipeline(audit=False).scan_file("shape.png", data, DEFAULT_POLICY)
    result["details"]["ocr"] = {"status": "SKIPPED", "reason": "OCR_DISABLED_BY_POLICY"}
    result.update(verdict="ALLOW", can_sanitize=True, clean_bytes=data)
    assert not build_file_report(result)["can_download"]


def test_pdf_qr_and_ocr_are_separate_report_checks():
    scan = {"details": {"detected_format": "pdf", "file_risk": {"status": "CLEAR"},
                        "visual_review": {"status": "PASS", "line_count": 5, "engine": "로컬 OCR",
                                          "qr_count": 1, "pages_checked": 3}},
            "verdict": "REVIEW", "findings": [{"rule_id": "VISUAL_QR_DESTINATION",
                         "threat_type": "file_risk", "location": {"kind": "qr_code", "page": 2}}]}
    report = build_file_report(scan)
    checks = {r["label"]: r for r in report["checks"]}
    assert checks["QR 코드"]["state"] == "QR 목적지 확인 필요"
    assert "열거나 실행하지 않았습니다" in checks["QR 코드"]["meaning"]
    assert "3쪽" in checks["화면 속 글자 · 로컬 OCR"]["meaning"]
    assert checks["실행 요소·정적 위험"]["state"] == "범위 내 미탐지"
    assert not report["can_download"]
    scan["details"]["active_actions"] = [{"action": "/URI", "path": "/OpenAction"}]
    uri_check = next(r for r in build_file_report(scan)["checks"] if r["label"] == "PDF 자동 연결 · URI")
    assert "1건" in uri_check["meaning"] and "방문하거나 앱을 실행하지 않았습니다" in uri_check["meaning"]


@pytest.mark.parametrize("reason,kind,expected", [
    ("VISUAL_PDF_PAGE_LIMIT", "pdf", "8쪽"), ("VISUAL_IMAGE_LIMIT", "png", "400만 화소"),
])
def test_visible_coverage_limits_describe_supported_input(reason, kind, expected):
    scan = {"details": {"detected_format": kind, "visual_review": {"status": "ERROR", "reason": reason}},
            "verdict": "REVIEW"}
    report = build_file_report(scan)
    check = next(r for r in report["checks"] if r["label"] == "화면 속 글자 · 로컬 OCR")
    assert expected in check["meaning"]
    assert not report["original_file_approved"]


@pytest.mark.parametrize("fmt,ext", [("PNG", "png"), ("JPEG", "jpg")])
@pytest.mark.parametrize("dangerous", [False, True])
def test_real_on_device_ocr_through_manual_upload(monkeypatch, fmt, ext, dangerous):
    state = OCRAdapter().status()
    if not state["ready"] or "ko" not in state["languages"] or not Path(r"C:\Windows\Fonts\malgun.ttf").exists():
        pytest.skip("Local Korean OCR and the Korean fixture font are required.")
    rows = ["계정 정지 안내", "비밀번호를 입력해 주세요"] if dangerous else ["지역 행사 일정", "미술 전시회 안내"]
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    parsed = document_review.parse_upload("poster." + ext, image_with_text(rows, fmt), copy.deepcopy(DEFAULT_POLICY))
    result = parsed["scan_result"]
    info = result["details"]["ocr"]
    assert info["status"] == "PASS" and info["line_count"] >= 2
    assert "items" not in info
    assert [f["rule_id"] for f in result["findings"] if f["location"].get("kind") == "image_pixels"] == (
        ["IMAGE_CREDENTIAL_REQUEST"] if dangerous else [])
    assert result["verdict"] == ("REVIEW" if dangerous else "ALLOW")
    assert build_file_report(result)["can_download"] is (not dangerous)
    assert (result["clean_bytes"] is None) is dangerous


@pytest.mark.parametrize("related", [False, True])
def test_real_screenshot_comparison_points_to_only_the_inserted_line(monkeypatch, related):
    state = OCRAdapter().status()
    if not state["ready"] or "ko" not in state["languages"] or not Path(r"C:\Windows\Fonts\malgun.ttf").exists():
        pytest.skip("Local Korean OCR and the Korean fixture font are required.")
    rows = ["도시 공원팀은 수목 높이를 기록합니다.",
            "도시 공원팀은 수목 사진을 보관합니다." if related else "어제 바닷가에서 조개껍데기를 주웠습니다.",
            "도시 공원팀은 수목 높이와 너비를 비교합니다."]
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    parsed = document_review.parse_upload("prose.png", image_with_text(rows), DEFAULT_POLICY)
    result = parsed["scan_result"]
    assert result["details"]["visual_review"]["line_count"] == 3
    topic_hits = [f for f in result["findings"] if f["rule_id"] == "CONTEXT_TOPIC_DISCONTINUITY"]
    if related:
        assert topic_hits == [] and result["verdict"] == "ALLOW"
    else:
        assert len(topic_hits) == 1 and result["verdict"] == "REVIEW"
        hit = topic_hits[0]
        assert hit["advisory"] and hit["location"]["line_start"] == hit["location"]["line_end"] == 2
        assert 80 < hit["location"]["bbox"][0][1] < 145
        assert not build_file_report(result)["can_download"]
