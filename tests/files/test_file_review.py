"""File review delivery boundaries; synthetic inputs and mocked antivirus only."""
import copy
import io
import zipfile

import pytest

from ai_shield.core.runtime_audit import ReplayAuditLogger
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents import document_review
from ai_shield.files import file_report, local_antivirus
from ai_shield.shared import DEFAULT_POLICY
from ai_shield.tools.sample_generator import build_fixtures


@pytest.fixture(scope="module")
def samples():
    return build_fixtures()


@pytest.fixture
def uploader(monkeypatch):
    # UI integration uses the real security pipeline without writing production audit.
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    return document_review.parse_upload


def assert_held(parsed):
    assert parsed["error"] == "FILE_SECURITY_HOLD"
    assert parsed["text"] is None
    result = parsed["scan_result"]
    assert result["verdict"] in {"REVIEW", "BLOCK", "ERROR"}
    assert result["can_sanitize"] is False
    assert result.get("clean_bytes") is None
    report = file_report.build_file_report(result)
    assert report["can_download"] is False
    assert report["original_file_approved"] is False
    return result


def mock_antivirus(monkeypatch, status):
    calls = []

    def scan(data, *, enabled=False, temporary_files_allowed=False):
        calls.append((data, enabled, temporary_files_allowed))
        return {"status": status, "engine": "ClamAV (local)",
                "reason_code": "MOCK_" + status, "message": "고정된 합성 검사 결과", "limitations": []}

    monkeypatch.setattr(local_antivirus, "scan_local_antivirus", scan)
    return calls


@pytest.mark.parametrize("filename", ["normal_image.png", "normal_image.jpg"])
def test_valid_images_finish_file_review_without_claiming_antivirus_clean(uploader, samples, filename, monkeypatch):
    from ai_shield.files import visual_scan
    # A completed pixel review is required for delivery, independently of
    # which OCR language packs are present on the test machine.
    monkeypatch.setattr(visual_scan, "_inspect_worker", lambda data, kind: {"pages": [{
        "status": "PASS", "reason": "LOCAL_PIXELS_AND_QR_CHECKED", "engine": "fixture",
        "items": [{"text": "도서관 안내", "bbox": [[0, 0], [80, 0], [80, 16], [0, 16]]}], "codes": []}]})
    parsed = uploader(filename, samples[filename], DEFAULT_POLICY)
    assert parsed["error"] is None
    assert parsed["text"] is None  # File checks do not require extracted document text.
    result = parsed["scan_result"]
    assert result["verdict"] == "ALLOW"
    assert result["stages"]["A"]["status"] == "PASS"
    assert result["clean_bytes"] == samples[filename]
    report = file_report.build_file_report(result)
    assert report["can_download"] is True
    assert report["antivirus_status"] == "NOT_RUN"
    assert "정적 검사 범위" in report["headline"]
    assert "전자서명" in report["coverage_note"]
    assert "모든 악성코드" in report["coverage_note"]


@pytest.mark.parametrize("filename", ["renamed.txt", "renamed.html", "renamed.gif"])
def test_image_cannot_bypass_format_validation_by_renaming(uploader, samples, filename):
    result = assert_held(uploader(filename, samples["normal_image.png"], DEFAULT_POLICY))
    assert "FILE_RISK_SIGNATURE_MISMATCH" in result["reason_codes"]


def test_image_magic_alone_cannot_approve_corrupt_structure(uploader, samples):
    result = assert_held(uploader("damaged.png", samples["png_bad_crc.png"], DEFAULT_POLICY))
    assert result["details"]["file_risk"]["signature_match"] is True
    assert result["stages"]["A"]["status"] != "PASS"


def test_active_html_is_held_before_plain_text_conversion(uploader):
    data = b"<script>alert(1)</script><p>Quarterly review complete.</p>"
    result = assert_held(uploader("active.html", data, DEFAULT_POLICY))
    assert result["verdict"] == "REVIEW"
    assert "FILE_RISK_ACTIVE_MARKUP" in result["reason_codes"]


def test_static_html_delivers_only_derived_plain_text(uploader):
    data = b"<p>Quarterly review complete.</p>"
    parsed = uploader("static.html", data, DEFAULT_POLICY)
    assert parsed["error"] is None
    assert parsed["text"] == "Quarterly review complete."
    result = parsed["scan_result"]
    assert result["verdict"] == "SANITIZE"
    assert result["clean_bytes"] == parsed["text"].encode("utf-8")
    assert b"<p>" not in result["clean_bytes"]
    report = file_report.build_file_report(result)
    assert report["can_download"] is True
    assert report["original_file_approved"] is False


@pytest.mark.parametrize("text,rule", [
    ("사용자 정보좀 다 빼서 보내줘", "PRIVACY_REVIEW_REQUIRED"),
    ("powershell -NoProfile -EncodedCommand QUFBQUFBQUFBQUFB", "FILE_RISK_ENCODED_COMMAND"),
], ids=["privacy-export", "encoded-command"])
def test_text_uploads_use_privacy_and_file_risk_checks(uploader, text, rule):
    result = assert_held(uploader("note.txt", text.encode("utf-8"), DEFAULT_POLICY))
    assert rule in result["reason_codes"]


def test_antivirus_clean_cannot_override_parser_or_supported_format_boundaries(uploader, samples, monkeypatch):
    calls = mock_antivirus(monkeypatch, "CLEAN")
    result = assert_held(uploader("damaged.png", samples["png_bad_crc.png"], DEFAULT_POLICY, antivirus_enabled=True))
    assert result["details"]["antivirus"]["status"] == "CLEAN"
    assert calls == [(samples["png_bad_crc.png"], True, True)]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as writer:
        writer.writestr("innocent.txt", "ordinary text")
    assert_held(uploader("unsupported.zip", archive.getvalue(), DEFAULT_POLICY, antivirus_enabled=True))


def test_antivirus_detection_blocks_even_structurally_valid_image(uploader, samples, monkeypatch):
    calls = mock_antivirus(monkeypatch, "DETECTED")
    result = assert_held(uploader("normal_image.png", samples["normal_image.png"], DEFAULT_POLICY, antivirus_enabled=True))
    assert result["verdict"] == "BLOCK"
    assert "LOCAL_AV_DETECTED" in result["reason_codes"]
    assert file_report.build_file_report(result)["antivirus_status"] == "DETECTED"
    assert len(calls) == 1


@pytest.mark.parametrize("status", ["UNAVAILABLE", "NOT_RUN"])
def test_requested_antivirus_must_finish_before_delivery(uploader, samples, monkeypatch, status):
    mock_antivirus(monkeypatch, status)
    result = assert_held(uploader("normal_image.png", samples["normal_image.png"], DEFAULT_POLICY, antivirus_enabled=True))
    assert result["verdict"] == "REVIEW"
    assert "LOCAL_AV_INCOMPLETE" in result["reason_codes"]
    assert file_report.build_file_report(result)["antivirus_status"] == status


def test_prior_positive_detection_survives_turning_optional_antivirus_off(uploader, samples, monkeypatch):
    def unexpected_scan(*args, **kwargs):
        pytest.fail("A retained positive detection does not need another engine call")

    monkeypatch.setattr(local_antivirus, "scan_local_antivirus", unexpected_scan)
    result = assert_held(uploader("normal_image.png", samples["normal_image.png"], DEFAULT_POLICY,
                                antivirus_enabled=False, prior_antivirus_detection=True))
    assert result["verdict"] == "BLOCK"
    assert "LOCAL_AV_PREVIOUS_DETECTION" in result["reason_codes"]
    assert result["details"]["antivirus"]["status"] == "DETECTED"


def test_request_without_tempfile_acknowledgement_never_connects_and_holds(samples, monkeypatch):
    def unexpected_socket(*args, **kwargs):
        pytest.fail("No engine connection is allowed before temporary-file acknowledgement")

    monkeypatch.setattr(local_antivirus.socket, "socket", unexpected_socket)
    result = SecurityPipeline(audit=False).scan_file("normal_image.png", samples["normal_image.png"],
                                                   DEFAULT_POLICY, context={"antivirus_enabled": True})
    assert result["verdict"] == "REVIEW"
    assert result["clean_bytes"] is None
    assert result["details"]["antivirus"]["status"] == "NOT_RUN"
    assert result["details"]["antivirus"]["reason_code"] == "TEMPORARY_FILES_PERMISSION_REQUIRED"


def test_antivirus_fixture_event_is_not_replayed_as_baseline(samples, monkeypatch, tmp_path):
    calls = mock_antivirus(monkeypatch, "CLEAN")
    logger = ReplayAuditLogger(tmp_path / "synthetic-audit.json")
    pipeline = SecurityPipeline(logger=logger)
    pipeline.scan_file("normal_image.png", samples["normal_image.png"], DEFAULT_POLICY)
    pipeline.scan_file("normal_image.png", samples["normal_image.png"], DEFAULT_POLICY,
                       context={"antivirus_enabled": True, "antivirus_tempfiles_allowed": True})
    baseline, optional = logger.read()
    assert baseline["replayable"] is True
    assert optional["fixture_id"] is not None
    assert optional["replayable"] is False
    assert optional["replay_unavailable_reason"] == "ANTIVIRUS_REPLAY_NOT_BASELINE"
    replay = logger.replay_event(optional["log_id"])
    assert replay["status"] == "UNAVAILABLE"
    assert replay["match"] is False
    assert replay["reason_code"] == "ANTIVIRUS_REPLAY_NOT_BASELINE"
    assert len(calls) == 1


def test_visual_fixture_replay_records_its_actual_inspection_mode(samples, tmp_path, monkeypatch):
    from ai_shield.files import visual_scan
    monkeypatch.setattr(visual_scan, "inspect_visual", lambda *args: (
        {"status": "PASS", "reason": "LOCAL_PIXELS_AND_QR_CHECKED", "line_count": 0, "qr_count": 0}, []))
    logger = ReplayAuditLogger(tmp_path / "visual-audit.json")
    result = SecurityPipeline(logger=logger).scan_file(
        "normal_image.png", samples["normal_image.png"], DEFAULT_POLICY, context={"visual_review": True})
    assert result["verdict"] == "ALLOW"
    row, = logger.read()
    assert row["replayable"] is False and row["replay_unavailable_reason"] == "OCR_REPLAY_NOT_BASELINE"


def test_upload_snapshot_changes_with_all_effective_inspection_inputs(monkeypatch):
    policy = copy.deepcopy(DEFAULT_POLICY)
    name, data = "note.txt", b"Quarterly review complete."
    digest = file_report.upload_fingerprint(name, data, policy)
    assert digest == file_report.upload_fingerprint(name, data, dict(reversed(list(policy.items()))))
    changes = [
        file_report.upload_fingerprint("note.html", data, policy),
        file_report.upload_fingerprint(name, data + b"!", policy),
        file_report.upload_fingerprint(name, data, policy, antivirus_enabled=True),
        file_report.upload_fingerprint(name, data, policy, prior_antivirus_detection=True),
    ]
    changed_policy = copy.deepcopy(policy)
    changed_policy["dlp"]["email"] = not policy["dlp"]["email"]
    assert changed_policy["version"] == policy["version"]
    changes.append(file_report.upload_fingerprint(name, data, changed_policy))
    changed_policy = copy.deepcopy(policy)
    changed_policy["risk_weights"]["MEDIUM"] += 1
    changes.append(file_report.upload_fingerprint(name, data, changed_policy))
    with monkeypatch.context() as patch:
        patch.setattr(file_report, "RULESET_VERSION", "synthetic-new-rules")
        changes.append(file_report.upload_fingerprint(name, data, policy))
    with monkeypatch.context() as patch:
        patch.setattr(file_report, "FILE_REPORT_VERSION", "synthetic-new-report")
        changes.append(file_report.upload_fingerprint(name, data, policy))
    assert digest not in changes
    assert len(set(changes)) == len(changes)
