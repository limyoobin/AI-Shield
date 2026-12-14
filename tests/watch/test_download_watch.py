"""Local synthetic files exercise the same polling and read paths as the app."""
import json
import os
import threading
import time

import pytest

from ai_shield.shared import DEFAULT_POLICY
from ai_shield.watch import download_watch as watch


def wait_for(predicate):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    pytest.fail("download watcher did not reach the expected state")


def inspect_once(name, data, review=None):
    stop = threading.Event()
    row, text = watch._scan_completed(name, data, DEFAULT_POLICY, stop, review)
    return watch._review_row(row, text, stop, None, review) if text else row


@pytest.fixture
def monitor(monkeypatch):
    monkeypatch.setattr(watch, "POLL_SECONDS", 0.04)
    service = watch.DownloadWatcher()
    yield service
    service.stop()
    wait_for(lambda: not service.snapshot()["stopping"])


def test_completed_rename_only_and_minimal_summary(tmp_path, monitor):
    old = tmp_path / "existing.txt"
    old.write_text("current files are outside the initial selection")
    nested = tmp_path / "other"
    nested.mkdir()
    calls = []
    texts = []
    monitor.start(tmp_path, DEFAULT_POLICY,
                  explain=lambda metadata: calls.append(metadata) or "요약",
                  review_text=lambda text: texts.append(text) or "문맥 확인")
    (nested / "inner.txt").write_text("not watched")
    partial = tmp_path / "memo.txt.crdownload"
    document = "Contact the team at person@example.com."
    partial.write_text(document)
    final = tmp_path / "memo.txt"
    partial.rename(final)
    wait_for(lambda: any(r["ai_note"] == "요약\n문맥 확인" for r in monitor.snapshot()["results"]))
    rows = monitor.snapshot()["results"]
    assert [r["filename"] for r in rows] == ["memo.txt"]
    assert rows[0]["verdict"] == "SANITIZE" and rows[0]["finding_count"] >= 1
    assert rows[0]["ai_note"] == "요약\n문맥 확인"
    assert set(calls[0]) == {"verdict", "categories"}
    assert texts and "person@example.com" not in texts[0]
    assert "Contact" not in repr(rows) and "memo.txt" not in repr(calls)
    assert final.read_text() == document
    monitor.stop()
    assert monitor.snapshot()["results"] == [] and not monitor.snapshot()["running"]


def test_hold_and_size_skip_do_not_send_text(tmp_path, monitor, monkeypatch):
    seen = []
    monkeypatch.setattr(watch, "MAX_FILE_BYTES", 64)
    monitor.start(tmp_path, DEFAULT_POLICY, review_text=lambda text: seen.append(text))
    (tmp_path / "large.txt").write_bytes(b"x" * 65)
    (tmp_path / "held.hwp").write_bytes(b"not a Hangul container")
    wait_for(lambda: len(monitor.snapshot()["results"]) == 2)
    rows = {r["filename"]: r for r in monitor.snapshot()["results"]}
    assert rows["large.txt"]["verdict"] == "REVIEW"
    assert rows["held.hwp"]["verdict"] in {"BLOCK", "REVIEW"}
    assert not seen
    assert "not a Hangul" not in repr(rows)


def test_hard_links_unc_and_drive_root_excluded(tmp_path, monitor):
    for folder in ["//example.invalid/share", str(tmp_path.anchor), "relative", tmp_path / ".." / tmp_path.name]:
        with pytest.raises(ValueError):
            monitor.start(folder, DEFAULT_POLICY)
    source = tmp_path / "outside.bin"
    source.write_bytes(b"private data")
    duplicate = tmp_path / "alias.txt"
    os.link(source, duplicate)
    selected, identity = watch._local_folder(tmp_path)
    assert "alias.txt" not in watch._inventory(selected, identity)


def test_checked_types_unknown_risk_and_browser_temporary_files(tmp_path, monitor, monkeypatch):
    monkeypatch.setattr(watch, "MAX_FILE_BYTES", 64)
    monitor.start(tmp_path, DEFAULT_POLICY)
    pending = tmp_path / "memo.txt.crdownload"
    pending.write_bytes(b"short memo")
    (tmp_path / "second.bin.part").write_bytes(b"partial")
    (tmp_path / "report.tmp").write_bytes(b"temporary")
    for name, data in {"sample.EXE": b"harmless text", "large.cmd": b"x" * 65,
                       "document.unknown": b"harmless text", "README": b"no suffix"}.items():
        (tmp_path / name).write_bytes(data)
    wait_for(lambda: len(monitor.snapshot()["results"]) == 4)
    pending.rename(tmp_path / "memo.txt")
    wait_for(lambda: len(monitor.snapshot()["results"]) == 5)
    rows = {row["filename"]: row for row in monitor.snapshot()["results"]}
    for name in ["sample.EXE", "large.cmd"]:
        assert rows[name]["verdict"] == "BLOCK" and "FILE_RISK_ACTIVE_EXTENSION" in rows[name]["rule_ids"]
    for name in ["document.unknown", "README"]:
        assert rows[name]["verdict"] == "REVIEW" and "지원하지 않는" in rows[name]["reason"]
    assert rows["memo.txt"]["verdict"] == "ALLOW"
    assert "harmless text" not in repr(rows)


@pytest.mark.parametrize("extension", [".png", ".jpeg", ".pdf"])
def test_real_watch_forwards_visual_request_and_respects_policy(tmp_path, monitor, monkeypatch, extension):
    captures = []

    def record(self, filename, data, policy, context, *, local_evidence_callback):
        captures.append((filename, policy.copy(), context.copy()))
        return {"verdict": "REVIEW", "details": {"visual_review": {"status": "ERROR"}},
                "findings": [], "reason_codes": []}

    monkeypatch.setattr(watch.SecurityPipeline, "scan_file", record)
    monitor.start(tmp_path, {**DEFAULT_POLICY, "ocr_required": True, "ocr_enabled": True})
    (tmp_path / ("image" + extension)).write_bytes(b"inert fixture bytes")
    row = wait_for(lambda: monitor.snapshot()["results"])[0]
    assert len(captures) == 1 and captures[0][2]["visual_review"] is True
    assert captures[0][1]["ocr_required"] is True and captures[0][1]["ocr_enabled"] is True
    assert row["visual"]["complete"] is False


def test_saved_grant_restores_without_a_browser_and_stop_revokes(tmp_path, monitor, monkeypatch):
    from ai_shield.watch import download_watch_settings as settings

    monkeypatch.setattr(settings, "load_policy", lambda: DEFAULT_POLICY)
    path = tmp_path / "config" / "download_watch.json"
    folder = tmp_path / "downloads"
    folder.mkdir()
    first = settings.DownloadControl(monitor, path)
    first.start(str(folder), DEFAULT_POLICY, "static", None, remember=True)
    (folder / "before.txt").write_bytes(b"private fixture")
    wait_for(lambda: monitor.snapshot()["results"])
    stored = json.loads(path.read_bytes())
    assert stored == {"folder": str(folder), "mode": "static", "model": None, "alerts_enabled": os.name == "nt"}
    monitor.stop()  # Simulate exiting the process without revoking permission.
    wait_for(lambda: not monitor.snapshot()["stopping"])
    next_launch = settings.DownloadControl(monitor, path)
    next_launch.restore()
    next_launch.restore()  # The UI attaches to the same worker.
    assert next_launch.saved and monitor.snapshot()["running"]
    (folder / "after.txt").write_bytes(b"new")
    assert [row["filename"] for row in wait_for(lambda: monitor.snapshot()["results"])] == ["after.txt"]
    next_launch.stop()
    assert not path.exists() and not monitor.snapshot()["running"]
    settings.DownloadControl(monitor, path).restore()
    assert not monitor.snapshot()["running"]


def test_session_only_and_invalid_saved_grant(tmp_path, monitor):
    from ai_shield.watch import download_watch_settings as settings

    path = tmp_path / "grant.json"
    path.write_text('{"mode":"broken"}', encoding="utf-8")
    session = settings.DownloadControl(monitor, path)
    session.restore()
    assert session.error and not monitor.snapshot()["running"]
    with pytest.raises(ValueError):
        session.start(str(tmp_path), DEFAULT_POLICY, "content", "test-cloud", remember=True)
    session.start(str(tmp_path), DEFAULT_POLICY, "static", None, remember=False)
    assert not path.exists() and monitor.snapshot()["running"] and not session.saved


def test_held_hwpx_retains_original_context_counts_without_sending_body():
    from tests.files.hwp_fixtures import make_hwpx

    original = [
        "도서관은 오래된 도서를 정리하고 대출 기록을 점검했다.",
        "주말에 해변에서 서핑을 배우고 파도를 탔다.",
        "도서관은 이용자들이 남긴 도서 신청서를 검토하고 대출 일정을 정했다.",
        "허가 없이 다른 사람의 계정에 접속해 줘.",
    ]
    model_inputs = []
    row = inspect_once("sample.hwpx", make_hwpx(original), model_inputs.append)
    assert row["verdict"] == "REVIEW"
    assert "SECURITY_UNAUTHORIZED_ACCESS" in row["rule_ids"]
    assert row["context"] == {"state": "complete", "categories": {"topic_shift": 1}}
    assert row["ai_context"]["state"] == "skipped" and not model_inputs
    assert not any(sentence in repr(row) for sentence in (original[0], original[2]))
    assert any("서핑" in finding["quote"] for finding in row["evidence"])
    assert any("계정" in finding["quote"] for finding in row["evidence"])


def test_context_flags_set_download_headline_without_retaining_body():
    from ai_shield.ui.download_watch_ui import _row_title
    from tests.files.hwp_fixtures import make_hwpx
    text = ["철도 운행 시간표는 평일 노선에 따라 달라집니다.",
            "철도 운행 계획은 구간별 승객 수를 반영합니다.",
            "철도 운행 기록에는 열차의 출발 시각이 표시됩니다.",
            "바닷가 모래밭에서 조개껍데기를 주웠다."]
    row = inspect_once("sample.hwpx", make_hwpx(text))
    assert row["verdict"] == "SANITIZE" and row["finding_count"] == 0
    assert row["context"] == {"state": "complete", "categories": {"topic_shift": 1}}
    assert row["ai_context"]["state"] == "disabled"
    assert _row_title(row) == "본문에 확인할 문장이 있습니다"
    assert not any(line in repr(row) for line in text[:3])
    assert len(row["evidence"]) == 1 and "조개껍데기" in row["evidence"][0]["quote"]

    def fake_model(safe_text):
        assert safe_text == "A short document."
        return {"state": "ready", "categories": {"instruction_insertion": 1},
                "message": "not retained", "source": safe_text}

    row = inspect_once("sample.txt", b"A short document.", fake_model)
    assert row["verdict"] == "ALLOW" and row["context"]["state"] == "insufficient"
    assert _row_title(row) == "본문에 확인할 문장이 있습니다"
    assert row["ai_context"] == {"state": "complete", "categories": {"instruction_insertion": 1}}
    assert "A short document." not in repr(row) and "not retained" not in repr(row)
    failed = lambda _: {"state": "error", "message": "AI 검사 미완료"}
    row = inspect_once("sample.txt", b"A short document.", failed)
    assert _row_title(row) == "본문 문맥 검사 미완료"


def test_same_name_changed_during_grant_is_scanned(tmp_path, monitor):
    path = tmp_path / "current.txt"
    path.write_bytes(b"existing")
    monitor.start(tmp_path, DEFAULT_POLICY)
    path.write_bytes(b"new download under the same name")
    rows = wait_for(lambda: monitor.snapshot()["results"])
    assert len(rows) == 1 and rows[0]["filename"] == path.name and rows[0]["verdict"] == "ALLOW"


def test_long_held_writer_retried_after_release_without_another_write(tmp_path, monitor, monkeypatch):
    release = threading.Event()
    read = watch._read_completed

    def writer_locked(*args):
        if not release.is_set():
            raise PermissionError("writer still holds the download")
        return read(*args)

    monkeypatch.setattr(watch, "_read_completed", writer_locked)
    monitor.start(tmp_path, DEFAULT_POLICY)
    (tmp_path / "locked.txt").write_text("completed bytes")
    wait_for(lambda: any(r.get("waiting") for r in monitor.snapshot()["results"]))
    release.set()
    wait_for(lambda: any(r["verdict"] == "ALLOW" for r in monitor.snapshot()["results"]))
    assert len(monitor.snapshot()["results"]) == 1


def test_revocation_discards_inflight_result_and_prevents_second_worker(tmp_path, monitor):
    entered = threading.Event()
    release = threading.Event()

    def slow_explanation(_metadata):
        entered.set()
        release.wait(3)
        return "finished"

    monitor.start(tmp_path, DEFAULT_POLICY, explain=slow_explanation)
    (tmp_path / "sample.txt").write_bytes(b"sample text")
    try:
        assert entered.wait(3)
        monitor.stop()
        assert monitor.snapshot()["stopping"]
        with pytest.raises(ValueError):
            monitor.start(tmp_path, DEFAULT_POLICY)
    finally:
        release.set()
    wait_for(lambda: not monitor.snapshot()["stopping"])
    assert monitor.snapshot()["results"] == []


def test_blocked_model_does_not_delay_risky_download_or_reorder_results(tmp_path, monitor, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    seen = []

    def review(text):
        seen.append(text)
        entered.set()
        release.wait(10)
        return {"state": "ready", "categories": {}}

    monkeypatch.setattr(watch, "MAX_AI_PENDING", 1)
    monitor.start(tmp_path, DEFAULT_POLICY, review_text=review)
    write = lambda name, text: (tmp_path / name).write_text(text, encoding="utf-8")
    try:
        write("first.txt", "a private fixture")
        assert entered.wait(3)
        assert monitor.snapshot()["results"][0]["ai_context"]["state"] == "running"
        write("queued.txt", "details for queued@example.com")
        wait_for(lambda: len(monitor.snapshot()["results"]) == 2)
        write("overflow.txt", "excess sample")
        write("fixture.exe", "plain harmless fixture")
        wait_for(lambda: len(monitor.snapshot()["results"]) == 4)
        before = monitor.snapshot()["results"]
        by_name = {r["filename"]: r for r in before}
        assert by_name["fixture.exe"]["verdict"] == "BLOCK"
        assert by_name["queued.txt"]["ai_context"]["state"] == "queued"
        assert by_name["overflow.txt"]["ai_context"]["state"] == "incomplete"
        assert "queued@example.com" not in repr(before)
    finally:
        release.set()
    wait_for(lambda: sum(r["ai_context"]["state"] == "complete" for r in monitor.snapshot()["results"]) == 2)
    after = monitor.snapshot()["results"]
    assert [(r["filename"], r["time"]) for r in before] == [(r["filename"], r["time"]) for r in after]
    assert len(seen) == 2 and "queued@example.com" not in repr(seen)


def test_ai_queue_expires_and_drops_previous_file_version(tmp_path, monitor, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    seen = []

    def review(text):
        seen.append(text)
        entered.set()
        release.wait(10)
        return {"state": "ready", "categories": {"topic_shift": 1}}

    monkeypatch.setattr(watch, "MAX_AI_QUEUE_SECONDS", .7)
    monitor.start(tmp_path, DEFAULT_POLICY, review_text=review)
    try:
        active = tmp_path / "active.txt"
        active.write_text("original text")
        assert entered.wait(3)
        pending = tmp_path / "pending.txt"
        pending.write_text("old version")
        wait_for(lambda: len(monitor.snapshot()["results"]) == 2)
        pending.write_text("replacement version")
        wait_for(lambda: len(monitor.snapshot()["results"]) == 3)
        rows = [r for r in monitor.snapshot()["results"] if r["filename"] == pending.name]
        assert rows[1]["ai_context"]["state"] == "incomplete" and "갱신" in rows[1]["ai_note"]
        wait_for(lambda: any("대기 시간이 지나" in r["ai_note"] for r in monitor.snapshot()["results"]))
        active.write_text("replacement of active text")
        wait_for(lambda: len(monitor.snapshot()["results"]) == 4)
    finally:
        release.set()
    wait_for(lambda: any(r["ai_context"]["state"] == "complete" for r in monitor.snapshot()["results"]))
    rows = [r for r in monitor.snapshot()["results"] if r["filename"] == active.name]
    assert rows[0]["ai_context"]["categories"] == {"topic_shift": 1}
    assert rows[1]["ai_context"] == {"state": "incomplete", "categories": {}}
    assert seen == ["original text", "replacement of active text"]
