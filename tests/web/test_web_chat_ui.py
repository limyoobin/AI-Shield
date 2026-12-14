import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from ai_shield.ui import web_chat_ui
from ai_shield.web import gemini_advisor, web_advisor


def _open(monkeypatch, *, warning=None, model="local-demo"):
    monkeypatch.setattr(web_chat_ui, "download_control", SimpleNamespace(selected_model=model))
    app = AppTest.from_string(
        "import streamlit as st\nfrom ai_shield.ui.web_chat_ui import render_web_chat\n"
        "with st.columns([3, 1])[0]:\n    render_web_chat()\n", default_timeout=10)
    if warning is not None:
        app.query_params["warning"] = warning
    app.run()
    assert not app.exception
    return app


def _send(app, question):
    app.text_area(key="web_chat_draft").set_value(question)
    app.button(key="web_chat_send").click().run()
    assert not app.exception


@pytest.mark.parametrize(("kind", "phrase"), [
    ("http", "HTTP"), ("brand", "사칭"), ("authority", "사용자 정보"),
    ("private.fixture.invalid/path", None),
])
def test_warning_prefills_fixed_question_once_without_sending(monkeypatch, kind, phrase):
    advisor = Mock(wraps=web_advisor.answer_web_question)
    monkeypatch.setattr(web_advisor, "answer_web_question", advisor)
    app = _open(monkeypatch, warning=kind, model=None)
    draft = app.text_area(key="web_chat_draft").value
    if phrase:
        assert phrase in draft
    else:
        assert draft == ""
    advisor.assert_not_called()
    _send(app, "이 경고가 무엇인가요?")
    assert advisor.call_count == 1
    assert app.text_area(key="web_chat_draft").value == ""
    app.button(key="web_chat_clear").click().run()
    app.run()
    assert not app.chat_message
    assert app.text_area(key="web_chat_draft").value == ""
    assert advisor.call_count == 1


def test_sanitized_history_only_and_followup(monkeypatch):
    real = web_advisor.answer_web_question
    calls = []

    def offline(question, history, model, enabled):
        calls.append((history, model, enabled))
        return {**real(question, history), "untrusted_debug": question}

    monkeypatch.setattr(web_advisor, "answer_web_question", offline)
    app = _open(monkeypatch)
    private = "fixture.invalid/account?token=abc"
    _send(app, "이 주소가 의심돼요 https://" + private)
    assert private not in str(app.session_state["web_chat_history"])
    assert all(private not in element.value for element in app.text)
    assert not app.text_area(key="web_chat_draft").value
    assert app.caption[-1].value == "기본 보안 안내"
    assert calls[0] == ([], "local-demo", True)
    for i in range(1, 8):
        _send(app, f"{i}번째 후속 질문입니다.")
    assert all("untrusted_debug" not in turn for turn in app.session_state["web_chat_history"])
    assert calls[1][0][0]["address_checks"]
    assert private not in repr(calls)
    assert max(len(call[0]) for call in calls) == 6
    assert [t["question"] for t in app.session_state["web_chat_history"]] == [
        f"{i}번째 후속 질문입니다." for i in range(2, 8)]
    assert len(app.chat_message) == 12


def test_model_discovery_and_answer_source(monkeypatch):
    discover = Mock(return_value={"models": [{"name": "local-a"}, {"name": "local-b"}], "message": "발견"})
    advisor = Mock(return_value={"engine": "local-llm", "state": "ready", "question": "경고",
                                 "answer": "예시 답변", "address_checks": [], "notice": ""})
    monkeypatch.setattr(web_chat_ui, "list_local_models", discover)
    monkeypatch.setattr(web_advisor, "answer_web_question", advisor)
    app = _open(monkeypatch, model=None)
    discover.assert_not_called()
    app.button(key="web_chat_discover").click().run()
    discover.assert_called_once_with(enabled=True)
    app.selectbox(key="web_chat_model").select("local-b").run()
    _send(app, "경고")
    advisor.assert_called_once_with("경고", history=[], model="local-b", enabled=True)
    assert any(x.value == "로컬 AI 답변" for x in app.caption)


def test_error_never_echoes_raw_input(monkeypatch):
    def fail(question, **kwargs):
        raise RuntimeError(question)

    monkeypatch.setattr(web_advisor, "answer_web_question", fail)
    app = _open(monkeypatch)
    _send(app, "private.fixture.invalid")
    assert not app.chat_message
    assert app.text_area(key="web_chat_draft").value == ""
    assert all("private" not in x.value for x in app.warning)


def _preview(app, question, provider="gemini"):
    app.text_area(key=f"web_chat_{provider}_draft").set_value(question)
    app.button(key="web_chat_preview").click().run()
    assert not app.exception
    return app.session_state["web_chat_cloud_preview"]


def test_cloud_preview_send_followup_and_session_key_reset(monkeypatch):
    reply = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "공식 앱에서 확인해 주세요."}]}}]}
    post = Mock(return_value=(200, reply))
    monkeypatch.setattr(gemini_advisor, "_post", post)
    app = _open(monkeypatch, model=None)
    _send(app, "이 문장은 로컬에만 남습니다")
    app.radio(key="web_chat_engine").set_value("Google Gemini").run()
    assert not app.chat_message
    assert app.checkbox(key="web_chat_free_tier_confirmed").disabled
    preview = _preview(app, "http://example.invalid/private?token=secret 이 문자가 위험한가요?")
    assert preview["history"] == [] and preview["address_checks"] and "private" not in str(preview)
    assert app.button(key="web_chat_cloud_send").disabled
    assert not app.text_area
    assert {v.value for v in app.text} >= {preview["question"], preview["system_instruction"], *preview["address_checks"]}
    app.text_input(key="web_chat_gemini_key").set_value("AIzaExampleFixtureOnlyA").run()
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    assert not app.button(key="web_chat_cloud_send").disabled
    app.text_input(key="web_chat_gemini_key").set_value("AIzaExampleFixtureOnlyB").run()
    assert not app.checkbox(key="web_chat_free_tier_confirmed").value
    assert app.button(key="web_chat_cloud_send").disabled
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    post.assert_not_called()
    app.button(key="web_chat_cloud_send").click().run()
    assert not app.exception and post.call_count == 1
    _, _, headers, sent = post.call_args.args
    assert headers["x-goog-api-key"] == "AIzaExampleFixtureOnlyB"
    assert json.loads(sent["contents"][0]["parts"][0]["text"]) == {
        k: preview[k] for k in ("question", "address_checks", "history")}
    assert sent["systemInstruction"]["parts"][0]["text"] == preview["system_instruction"]
    assert any(x.value == "Gemini 답변" for x in app.caption)
    followup = _preview(app, "그 다음은요?")
    assert followup["history"] == [{"question": preview["question"], "answer": "공식 앱에서 확인해 주세요."}]
    app.button(key="web_chat_cancel_preview").click().run()
    assert app.text_area(key="web_chat_gemini_draft").value == ""
    app.radio(key="web_chat_engine").set_value("이 PC에서 답변").run()
    assert any(x.value == "이 문장은 로컬에만 남습니다" for x in app.text)
    app.radio(key="web_chat_engine").set_value("Google Gemini").run()
    assert not app.text_input(key="web_chat_gemini_key").value
    assert not app.checkbox(key="web_chat_free_tier_confirmed").value
    assert post.call_count == 1
    app.button(key="web_chat_gemini_clear").click().run()
    assert not app.chat_message


def test_cloud_quota_failure_remains_manual_and_offline(monkeypatch):
    post = Mock(return_value=(429, ""))
    monkeypatch.setattr(gemini_advisor, "_post", post)
    app = _open(monkeypatch)
    app.radio(key="web_chat_engine").set_value("Google Gemini").run()
    app.text_input(key="web_chat_gemini_key").set_value("AIzaExampleFixtureOnly").run()
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    _preview(app, "HTTP 경고를 설명해 주세요.")
    app.button(key="web_chat_cloud_send").click().run()
    app.run()
    assert post.call_count == 1 and not app.exception
    assert any(x.value == "기본 보안 안내" for x in app.caption)
    assert any("한도" in x.value for x in app.caption)
    assert _preview(app, "은행 로그인 화면을 어떻게 확인하나요?")["history"] == []
    assert post.call_count == 1


def test_cloud_providers_isolated_and_cloudflare_credentials(monkeypatch):
    reply = {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "공식 앱에서 확인해 주세요."}}]}
    post = Mock(return_value=(200, reply))
    monkeypatch.setattr(gemini_advisor, "_post", post)
    app = _open(monkeypatch, model=None)
    modes = app.radio(key="web_chat_engine")
    assert modes.options == ["이 PC에서 답변", "Cloudflare", "Groq", "Google Gemini"]
    assert modes.value == "이 PC에서 답변"
    modes.set_value("Groq").run()
    app.text_input(key="web_chat_groq_key").set_value("gsk_ExampleFixtureOnly").run()
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    _preview(app, "Groq에만 보낼 질문", "groq")
    app.button(key="web_chat_cloud_send").click().run()
    assert post.call_count == 1 and not app.exception
    assert any(x.value == "Groq 답변" for x in app.caption)
    _preview(app, "미리보기 취소 확인", "groq")
    app.radio(key="web_chat_engine").set_value("Cloudflare").run()
    assert not app.chat_message and "web_chat_cloud_preview" not in app.session_state
    assert not app.text_input(key="web_chat_cloudflare_key").value
    token = "cfut_" + "X" * 48
    account = "abcd" * 8
    app.text_input(key="web_chat_cloudflare_key").set_value(token).run()
    app.text_input(key="web_chat_cloudflare_account").set_value("invalid-account").run()
    assert app.checkbox(key="web_chat_free_tier_confirmed").disabled
    app.text_input(key="web_chat_cloudflare_account").set_value(account).run()
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    preview = _preview(app, f"은행 링크를 클릭했어요. {account} {token}", "cloudflare")
    assert account not in str(preview) and token not in str(preview)
    assert preview["history"] == [] and preview["provider"] == "cloudflare"
    assert not app.button(key="web_chat_cloud_send").disabled
    app.text_input(key="web_chat_cloudflare_account").set_value("b" * 32).run()
    assert not app.checkbox(key="web_chat_free_tier_confirmed").value
    assert app.button(key="web_chat_cloud_send").disabled
    app.checkbox(key="web_chat_free_tier_confirmed").check().run()
    assert post.call_count == 1
    app.button(key="web_chat_cloud_send").click().run()
    assert post.call_count == 2
    assert any(x.value == "Cloudflare 답변" for x in app.caption)
    app.radio(key="web_chat_engine").set_value("Groq").run()
    assert not app.text_input(key="web_chat_groq_key").value
    assert "web_chat_cloudflare_account" not in app.session_state
    assert [x.value for x in app.text if "보낼 질문" in x.value] == ["Groq에만 보낼 질문"]
