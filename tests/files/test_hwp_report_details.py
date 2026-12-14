import pytest

from ai_shield.chat.report_assistant import answer_report_question, prepare_report
from ai_shield.files.file_report import build_file_report, hwp_inspection_checks


def example(rule, *, format="hwp", verdict="REVIEW", extra=()):
    return {"verdict": verdict, "details": {"detected_format": format, "file_risk": {"status": "CLEAR"}},
            "findings": [{"rule_id": code, "threat_type": "document_structure", "location": {"kind": "file"},
                          "severity": "MEDIUM"} for code in (rule, *extra)]}


def test_hwp_reports_body_read_and_embedded_coverage_without_treating_mail_link_as_code():
    scan = example("HWP_MAIL_LINK_REVIEW", extra=("HWP_EMBEDDED_IMAGE_UNREADABLE",))
    details = scan["details"]
    details.update({"mail_links_require_review": True, "extracted_characters": 345,
                    "embedded_media": {"image_count": 2, "images_inspected": 2, "ocr_complete": 1,
                                       "unreadable_images": [2], "uninspected_images": [], "lines": 3, "qr_codes": 0}})
    scan["findings"][1]["location"] = {"kind": "embedded_image", "embedded_image": 2}
    card = build_file_report(scan)
    by_label = {row["label"]: row for row in card["checks"]}
    assert by_label["실행 요소·정적 위험"]["state"] == "범위 내 미탐지"
    assert "345자" in by_label["한글 본문"]["meaning"]
    assert by_label["한글 삽입 그림"]["state"] == "일부 미완료"
    assert "2번 그림 판독 불충분" in by_label["한글 삽입 그림"]["meaning"]
    assert "다른 검사 근거" in card["headline"] and not card["can_download"]
    report = prepare_report(scan)
    categories = {row["category"]: row for row in report["evidence"]}
    assert categories["unreadable_pixels"]["location"] == "한글 삽입 그림 2번"
    mail = categories["hwp_mail_link"]
    assert mail["id"] in answer_report_question(report, mail["id"] + " 왜 보류했어?")["citations"]
    coverage = answer_report_question(report, "어디까지 검사했나요?")["answer"]
    assert "345자" in coverage and "2번 그림 판독 불충분" in coverage and "수신처" in coverage


@pytest.mark.parametrize("format,rule", [("hwp", "HWP_ACTIVE_CONTENT"), ("docx", "WORD_ACTIVE_CONTENT")])
def test_active_content_is_explicitly_blocked_in_card_and_chat(format, rule):
    scan = example(rule, format=format, verdict="BLOCK")
    card = build_file_report(scan)
    assert next(row for row in card["checks"] if row["label"] == "실행 요소·정적 위험")["state"] == "징후 발견"
    assert "차단" in card["headline"] and "보류" not in card["headline"]
    assert any(row["category"] == "active_content" for row in prepare_report(scan)["evidence"])


def test_missing_stats_never_claim_old_hwp_image_was_read():
    assert not hwp_inspection_checks({"detected_format":"hwp", "text_only":True})
    assert not hwp_inspection_checks({"detected_format":"hwp", "embedded_media":{"image_count":2}})
