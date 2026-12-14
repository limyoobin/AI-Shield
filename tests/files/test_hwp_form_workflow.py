import struct
import zlib
from threading import Event

import pytest

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents import document_review
from ai_shield.files.document_package import PackageBudget, PackageHold
from ai_shield.files.hwp_security import _inflate
from ai_shield.shared import DEFAULT_POLICY
from ai_shield.watch.download_watch import _scan_completed
from ai_shield.watch.windows_alerts import _payload
from tests.files.hwp_fixtures import make_hwp, paragraph_record
from tests.files.test_hwp_body_records import attachment, hyperlink, mapping


def test_hwp_crc_trailer_optional_but_verified():
    source = b"synthetic document storage"
    packed = zlib.compress(source, wbits=-15)
    trailer = struct.pack("<II", zlib.crc32(source), len(source))
    for tail in (b"", trailer):
        assert _inflate(packed + tail, PackageBudget()) == source
    for tail in (trailer[:-1], trailer + b"0", bytes(8), packed):
        with pytest.raises(PackageHold):
            _inflate(packed + tail, PackageBudget())


def test_form_preview_is_local_and_isolated_from_delivery_and_model(monkeypatch):
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    email = "club@example.org"
    body = paragraph_record("신청 접수 연락처 " + email) + hyperlink("mailto:" + email)
    data = make_hwp(section_bytes=body)
    public = document_review.parse_upload("신청서.hwp", data, DEFAULT_POLICY)
    local = document_review.parse_upload("신청서.hwp", data, DEFAULT_POLICY, include_local_excerpts=True)
    report = local["scan_result"]
    assert local["text"] is None and "신청 접수 연락처" in local["local_body_preview"]
    assert email not in local["local_body_preview"] and "local_body_preview" not in public
    assert report["verdict"] == "REVIEW" and report["clean_bytes"] is None and not report["can_sanitize"]
    assert email not in repr(report) and report["sanitized_text"] is None
    row, model_text = _scan_completed("신청서.hwp", data, DEFAULT_POLICY, Event(), True)
    assert model_text is None and row["alert_kind"] == "mail_link"
    assert email not in repr(_payload(row["alert_kind"], "신청서.hwp", row["evidence"]))


def test_blocked_embedded_part_cannot_gain_preview_through_mail_link(monkeypatch):
    monkeypatch.setattr(document_review, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    data = make_hwp(section_bytes=paragraph_record("신청서 본문") + hyperlink("mailto:club@example.org"),
                    docinfo_bytes=mapping(1) + attachment(mode=2),
                    extra_streams={"BinData/BIN0001.png": b"%PDF-1.4 inert test data"})
    result = document_review.parse_upload("신청서.hwp", data, DEFAULT_POLICY, include_local_excerpts=True)
    assert result["scan_result"]["verdict"] == "BLOCK" and "local_body_preview" not in result
    assert "그림" in result["message"] and "차단" in result["message"]
