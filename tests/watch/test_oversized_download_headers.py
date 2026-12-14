"""Harmless file prefixes exercise the real completed-download handle and size limit."""
import os
import time

import pytest

from ai_shield.shared import DEFAULT_POLICY
from ai_shield.watch import download_watch as watch

PNG = b"\x89PNG\r\n\x1a\n"
PDF = b"%PDF-1.7\n"
GIF = b"GIF89a"


def _large(path, header):
    with path.open("wb") as stream:
        stream.write(header)
        stream.truncate(watch.MAX_FILE_BYTES + 1)


def _wait(callback):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if result := callback():
            return result
        time.sleep(.02)
    pytest.fail("oversized download inspection did not finish")


@pytest.mark.parametrize("filename,header,verdict,rule", [
    ("meeting.pdf", PDF, "REVIEW", None),
    ("scan.png", PNG, "REVIEW", None),
    ("photo.GIF", GIF, "REVIEW", None),
    ("report.docx", b"PK\x03\x04", "REVIEW", None),
    ("memo.txt", b"Notes from a meeting", "REVIEW", None),
    ("weekly.pdf", PNG, "BLOCK", "FILE_RISK_SIGNATURE_MISMATCH"),
    ("photo.jpeg", GIF, "BLOCK", "FILE_RISK_SIGNATURE_MISMATCH"),
    ("image.webp", PDF, "BLOCK", "FILE_RISK_SIGNATURE_MISMATCH"),
    ("document.png", b"Meeting notes", "BLOCK", "FILE_RISK_SIGNATURE_MISMATCH"),
    ("note.txt", PNG, "BLOCK", "FILE_RISK_SIGNATURE_MISMATCH"),
    ("drawing.cmd", PNG, "BLOCK", "FILE_RISK_ACTIVE_EXTENSION"),
])
def test_only_prefix_is_read_and_outcome_is_scoped(tmp_path, filename, header, verdict, rule):
    path = tmp_path / filename
    _large(path, header)
    folder, identity = watch._local_folder(tmp_path)
    data = watch._read_completed(folder, identity, path.name, watch._stamp(path.stat()))
    assert data.startswith(header) and len(data) == watch.MAX_SIGNATURE_BYTES
    row = watch._oversized_row(path.name, data)
    assert row["verdict"] == verdict and row["inspection_scope"] == "header_only"
    assert row["header_bytes"] == 4096 and row["evidence"] == []
    assert "4 KiB" in row["reason"] and "본문은 검사하지 않았습니다" in row["reason"]
    if rule:
        assert rule in row["rule_ids"] and row["alert_kind"] == "blocked"
    else:
        assert row["rule_ids"] == [] and row["alert_kind"] is None


def test_locked_oversized_download_is_retried_without_full_scan_or_ai(tmp_path, monkeypatch):
    monkeypatch.setattr(watch, "POLL_SECONDS", .03)
    received, extra = [], []
    monkeypatch.setattr(watch, "_send_alert", lambda kind, *args: received.append(kind) or "accepted")
    monkeypatch.setattr(watch, "_scan_completed", lambda *args: extra.append("full scan"))
    original_read = watch._read_completed
    locked = True

    def read(*args):
        if locked:
            raise PermissionError
        return original_read(*args)

    monkeypatch.setattr(watch, "_read_completed", read)
    service = watch.DownloadWatcher()
    service.start(tmp_path, DEFAULT_POLICY, explain=extra.append, review_text=extra.append, alerts_enabled=True)
    try:
        partial = tmp_path / "sample.pdf.crdownload"
        _large(partial, PNG)
        partial.rename(tmp_path / "sample.pdf")
        _wait(lambda: any(r.get("waiting") for r in service.snapshot()["results"]))
        assert not extra and not received
        locked = False
        _wait(lambda: any(r.get("alert_status") == "accepted" for r in service.snapshot()["results"]))
        row, = service.snapshot()["results"]
        assert row["inspection_scope"] == "header_only" and row["signature_mismatch"]
        assert received == ["blocked"] and not extra
    finally:
        service.stop()
        _wait(lambda: not service.snapshot()["stopping"])


def test_header_reader_refuses_replaced_or_hardlinked_large_file(tmp_path):
    path = tmp_path / "a.pdf"
    _large(path, PDF)
    folder, identity = watch._local_folder(tmp_path)
    stamp = watch._stamp(path.stat())
    path.rename(tmp_path / "old.pdf")
    _large(path, PNG)
    with pytest.raises(OSError):
        watch._read_completed(folder, identity, path.name, stamp)
    alias = tmp_path / "alias.pdf"
    os.link(path, alias)
    with pytest.raises(OSError):
        watch._read_completed(folder, identity, alias.name, watch._stamp(alias.stat()))


def test_partial_text_is_never_inspected_as_document_content():
    from ai_shield.files.file_risk import inspect_file_risk

    result = inspect_file_risk("notice.html", b"<html><body>sample", header_only=True)
    assert result["details"]["scope"] == "header_only"
    assert not result["details"]["active_content_checked"]
    assert not result["details"]["text_commands_checked"]
