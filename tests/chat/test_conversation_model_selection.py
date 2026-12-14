from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from ai_shield.ui import conversation_ui


def _models(*names):
    return {"state": "ready", "reason_code": "AI_MODELS_READY", "models": [{"name": n} for n in names]}


def _open(monkeypatch, preferred, *results):
    control = SimpleNamespace(selected_model=preferred)
    discover = Mock(side_effect=results)
    monkeypatch.setattr(conversation_ui, "download_control", control)
    monkeypatch.setattr(conversation_ui, "list_local_models", discover)

    def render(model, *, on_new_chat):
        st.text(model or "규칙 기반 안내")
        return True

    monkeypatch.setattr(conversation_ui, "render_attached_report", render)
    app = AppTest.from_string("from ai_shield.ui.conversation_ui import render_conversation\nrender_conversation()")
    app.session_state["conversation_attached_report"] = {"key": "doc_file"}
    app.run()
    assert not app.exception
    return app, discover, control


def test_stale_preference_uses_installed_alternative_and_can_recheck(monkeypatch):
    app, discover, _ = _open(monkeypatch, "formerly-installed", _models("alpha", "qwen3:1.7b"),
                             _models("formerly-installed", "qwen3:1.7b"))
    assert app.text[0].value == "qwen3:1.7b"
    assert any("설치 목록" in c.value and "qwen3:1.7b" in c.value for c in app.caption)
    app.run()
    discover.assert_called_once_with(enabled=True)
    app.button(key="conversation_retry_model").click().run()
    assert app.text[0].value == "formerly-installed" and discover.call_count == 2
    assert not app.button and not app.caption


def test_changing_preference_invalidates_catalogue_once(monkeypatch):
    app, discover, control = _open(monkeypatch, "first", _models("first"), _models("second", "first"))
    assert app.text[0].value == "first"
    control.selected_model = "second"
    app.run()
    assert app.text[0].value == "second"
    app.run()
    assert discover.call_count == 2


@pytest.mark.parametrize(("reason", "notice"), [
    ("AI_UNAVAILABLE", "로컬 Ollama에 연결할 수 없습니다. Ollama 실행 상태를 확인하세요."),
    ("AI_TIMEOUT", "로컬 AI 응답 시간이 초과되었습니다. 기본 검사 결과를 사용하거나 다시 시도하세요."),
    ("AI_NO_LOCAL_MODELS", "사용할 수 있는 로컬 GGUF 모델이 없습니다. 모델을 자동으로 내려받지 않습니다."),
])
def test_distinguishes_transport_and_empty_inventory_and_recovers(monkeypatch, reason, notice):
    unavailable = {"state": "unavailable", "reason_code": reason, "models": [], "message": notice}
    app, discover, _ = _open(monkeypatch, "old", unavailable, _models("other-local"))
    assert app.text[0].value == "규칙 기반 안내" and app.caption[0].value == notice
    app.run()
    assert discover.call_count == 1
    app.button(key="conversation_retry_model").click().run()
    assert not app.exception and app.text[0].value == "other-local"


def test_model_disappearing_during_chat_triggers_one_rediscovery(monkeypatch):
    app, discover, _ = _open(monkeypatch, "first", _models("first"), _models("second"), _models("first"))
    failure = {"reason_code": "AI_MODEL_NOT_LOCAL", "_seal": "sample-turn-seal"}
    app.session_state["conversation_attached_report_turns"] = [failure]
    app.run()
    assert app.text[0].value == "second" and discover.call_count == 2
    app.run()
    assert discover.call_count == 2
    app.button(key="conversation_retry_model").click().run()
    assert app.text[0].value == "first"
    assert app.session_state["conversation_attached_report_turns"] == [failure]
    app.session_state["conversation_attached_report_turns"] = [failure, {"reason_code": "AI_REPORT_ANSWER"}]
    app.run()
    assert not app.caption and not app.button and discover.call_count == 3
