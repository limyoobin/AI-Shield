import threading
import time
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from ai_shield.shared import DEFAULT_POLICY
from ai_shield.ui import download_watch_ui
from ai_shield.watch import download_watch


def wait_for(predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.02)
    pytest.fail("watcher did not reach the expected state")


@pytest.mark.parametrize("outcome", ["complete", "error", "stop"])
def test_active_filename_follows_static_scan_and_forgets_it(tmp_path, monkeypatch, outcome):
    monkeypatch.setattr(download_watch, "POLL_SECONDS", .025)
    entered, release = threading.Event(), threading.Event()
    original_scan = download_watch._scan_completed

    def held_scan(*args):
        entered.set()
        if not release.wait(5):
            raise TimeoutError
        if outcome == "error":
            raise ValueError("fixture")
        return original_scan(*args)

    monkeypatch.setattr(download_watch, "_scan_completed", held_scan)
    service = download_watch.DownloadWatcher()
    service.start(tmp_path, DEFAULT_POLICY)
    filename = "문서[초안].txt"
    try:
        assert service.snapshot()["active_filename"] is None
        (tmp_path / filename).write_text("Synthetic draft", encoding="utf-8")
        assert entered.wait(3)
        state = service.snapshot()
        assert state["active_filename"] == filename and state["results"] == []
        if outcome == "stop":
            service.stop()
            assert service.snapshot()["active_filename"] is None
            with pytest.raises(ValueError):
                service.start(tmp_path, DEFAULT_POLICY)
            release.set()
            wait_for(lambda: not service.snapshot()["stopping"])
            service.start(tmp_path, DEFAULT_POLICY)
            assert service.snapshot()["active_filename"] is None and not service.snapshot()["results"]
        else:
            release.set()
            wait_for(lambda: bool(service.snapshot()["results"]))
            state = service.snapshot()
            assert state["active_filename"] is None
            assert state["results"][0]["verdict"] == ("ERROR" if outcome == "error" else "ALLOW")
    finally:
        release.set()
        service.stop()
        wait_for(lambda: not service.snapshot()["stopping"])


def test_results_fragment_displays_literal_filename_only_during_scan(monkeypatch):
    state = {"running": True, "stopping": False, "error": "", "results": [], "active_filename": "[초안]보고서.pdf"}
    monkeypatch.setattr(download_watch_ui, "get_download_watcher", lambda: Mock(snapshot=lambda: state))
    app = AppTest.from_string("from ai_shield.ui.download_watch_ui import _results\n_results(True, False)").run()
    assert not app.exception
    assert [element.value for element in app.text] == ["[초안]보고서.pdf"]
    assert [element.value for element in app.caption] == ["검사 중"]
    state["active_filename"] = None
    app.run()
    assert not app.text and "다운로드가 끝나면" in app.caption[0].value
