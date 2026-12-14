import json
import os
from unittest.mock import Mock

import pytest

from ai_shield.shared import DEFAULT_POLICY
from ai_shield.watch import download_watch_settings as settings


def test_legacy_saved_grant_and_live_toggle_survive_restart(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    base = {"folder": str(tmp_path), "mode": "content", "model": "qwen3:1.7b"}
    path.write_text(json.dumps(base), encoding="utf-8")
    monkeypatch.setattr(settings, "load_policy", lambda: DEFAULT_POLICY)
    watcher = Mock()
    watcher.snapshot.return_value = {"running": True}
    control = settings.DownloadControl(watcher, path)
    control.restore()
    assert watcher.start.call_args.kwargs["alerts_enabled"] is (os.name == "nt")
    control.set_alerts_enabled(False)
    assert json.loads(path.read_text()) == {**base, "alerts_enabled": False}
    watcher.start.assert_called_once()
    watcher.set_alerts_enabled.assert_called_once_with(False)
    watcher.stop.assert_not_called()

    restored = Mock()
    settings.DownloadControl(restored, path).restore()
    assert restored.start.call_args.kwargs["alerts_enabled"] is False


def test_session_toggle_never_creates_a_saved_watch_grant(tmp_path):
    watcher = Mock()
    watcher.snapshot.return_value = {"running": True}
    control = settings.DownloadControl(watcher, tmp_path / "grant.json")
    control.start(str(tmp_path), DEFAULT_POLICY, "static", None, remember=False, alerts_enabled=False)
    control.set_alerts_enabled(True)
    watcher.set_alerts_enabled.assert_called_once_with(True)
    watcher.start.assert_called_once()
    assert not control.path.exists()


def test_failed_persistence_cannot_silently_change_toggle(tmp_path, monkeypatch):
    watcher = Mock()
    watcher.snapshot.return_value = {"running": True}
    control = settings.DownloadControl(watcher, tmp_path / "grant.json")
    control.start(str(tmp_path), DEFAULT_POLICY, "static", None, remember=True, alerts_enabled=False)
    monkeypatch.setattr(settings, "_write", Mock(side_effect=OSError))
    with pytest.raises(ValueError, match="저장하지 못했습니다"):
        control.set_alerts_enabled(True)
    watcher.set_alerts_enabled.assert_not_called()
    assert json.loads(control.path.read_bytes())["alerts_enabled"] is False


@pytest.mark.skipif(os.name != "nt", reason="Windows alert controls")
def test_only_clicking_the_test_button_sends_a_manual_alert(monkeypatch):
    from streamlit.testing.v1 import AppTest

    from ai_shield.ui import download_watch_ui as ui
    from ai_shield.watch import windows_alerts

    watcher = Mock()
    watcher.snapshot.return_value = {"running": True, "alerts_enabled": True}
    def update(enabled):
        watcher.snapshot.return_value["alerts_enabled"] = enabled
    control = Mock(watcher=watcher, set_alerts_enabled=Mock(side_effect=update))
    monkeypatch.setattr(ui, "download_control", control)
    send = Mock(return_value="accepted")
    monkeypatch.setattr(windows_alerts, "send_download_alert", send)
    app = AppTest.from_string(
        "from ai_shield.ui import download_watch_ui as ui\nui._alert_controls(ui.download_control.watcher.snapshot())"
    ).run()
    send.assert_not_called()
    assert not app.exception
    app.toggle(key="watch_live_alerts").set_value(False).run()
    control.set_alerts_enabled.assert_called_once_with(False)
    assert app.button(key="watch_test_alert").disabled
    app.toggle(key="watch_live_alerts").set_value(True).run()
    app.button(key="watch_test_alert").click().run()
    assert not app.exception
    send.assert_called_once_with("test")
    assert any("접수" in message.value for message in app.success)
