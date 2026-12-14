from io import BytesIO

from PIL import Image

from ai_shield.files import hwp_embedded
from ai_shield.files.hwp_embedded import inspect_embedded_images
from ai_shield.shared import DEFAULT_POLICY
from ai_shield.watch.download_evidence import evidence_from_text


def bitmap(fmt="PNG"):
    stream = BytesIO()
    Image.new("RGB", (256, 64), "white").save(stream, fmt)
    return stream.getvalue()


def ocr(monkeypatch, *lines):
    calls = []

    def read(data, kind):
        text = lines[len(calls)]
        calls.append(kind)
        items = [{"text": text, "bbox": [[2, 2], [210, 2], [210, 28], [2, 28]]}] if text else []
        return {"pages": [{"codes": [], "items": items, "status": "PASS", "engine": "fixture"}]}

    monkeypatch.setattr("ai_shield.files.visual_scan._inspect_worker", read)
    return calls


def test_readable_then_blank_image_keeps_its_own_review_reason(monkeypatch):
    calls = ocr(monkeypatch, "도서관 운영시간 안내", "")
    result = inspect_embedded_images([(".png", bitmap()), (".jpeg", bitmap("JPEG"))], DEFAULT_POLICY)
    assert calls == ["png", "jpeg"]
    assert result["verdict"] == "REVIEW"
    assert result["details"]["unreadable_images"] == [2]
    assert result["details"]["ocr_complete"] == 1
    assert "VISUAL_TEXT_UNREADABLE" in result["reason_codes"]
    assert all(f["location"]["embedded_image"] == 2 for f in result["findings"])


def test_masked_raster_evidence_is_only_returned_by_local_callback(monkeypatch):
    ocr(monkeypatch, "서가 안내", "인증번호를 보내 주세요. 연락처 reader@example.org")
    quotes = []
    indexes = []
    def collect(text, findings):
        quotes.extend(evidence_from_text(text, findings))
        indexes.extend(f["location"]["embedded_image"] for f in findings)
    result = inspect_embedded_images([(".png", bitmap()), (".png", bitmap())], DEFAULT_POLICY,
                                     local_evidence_callback=collect)
    assert result["verdict"] == "REVIEW" and "IMAGE_CREDENTIAL_REQUEST" in result["reason_codes"]
    assert quotes and any("인증번호" in item["quote"] for item in quotes)
    assert "reader@" not in repr(quotes) and "인증번호를 보내" not in repr(result)
    assert set(indexes) == {2} and result["details"]["ocr_complete"] == 2


def test_image_signature_mismatch_rejects_nested_container(monkeypatch):
    calls = ocr(monkeypatch)
    result = inspect_embedded_images([(".png", b"PK\x03\x04inert fixture")], DEFAULT_POLICY)
    assert not calls and result["verdict"] == "BLOCK"
    assert "FILE_RISK_SIGNATURE_MISMATCH" in result["reason_codes"]


def test_uninspected_entries_do_not_start_ocr(monkeypatch):
    calls = ocr(monkeypatch, "정상 회의 안내")
    monkeypatch.setattr(hwp_embedded, "MAX_EMBEDDED_IMAGES", 2)
    png = bitmap()
    result = inspect_embedded_images([(".wmf", None), (".png", png), (".png", png)], DEFAULT_POLICY)
    assert calls == ["png"] and result["verdict"] == "REVIEW"
    assert result["details"]["uninspected_images"] == [1, 3]
    monkeypatch.setattr(hwp_embedded, "MAX_EMBEDDED_BYTES", 2)
    result = inspect_embedded_images([(".png", png)], DEFAULT_POLICY)
    assert calls == ["png"] and result["verdict"] == "REVIEW"
    assert result["details"]["uninspected_images"] == [1]


def test_stops_starting_images_after_batch_deadline(monkeypatch):
    calls = ocr(monkeypatch, "도서관 운영시간 안내")
    ticks = iter([0, 0, 30])
    monkeypatch.setattr(hwp_embedded, "monotonic", lambda: next(ticks))
    png = bitmap()
    result = inspect_embedded_images([(".png", png), (".png", png)], DEFAULT_POLICY)
    assert result["verdict"] == "REVIEW" and calls == ["png"]
    assert result["details"]["uninspected_images"] == [2]
