from types import SimpleNamespace

from streamlit.testing.v1 import AppTest

from ai_shield.ui import download_watch_ui
from ai_shield.watch import download_advisor
from ai_shield.watch.download_watch import _row


def test_answers_belong_to_the_selected_result_and_question(monkeypatch):
    row = _row("연구 검토.png", "REVIEW", "확인 필요")
    row["evidence"] = [{"label": "인증정보 제출 요구", "kind": "credentials", "quote": "인증번호를 입력하세요."}]
    state = {"results": [row]}
    monkeypatch.setattr(download_watch_ui, "download_control", SimpleNamespace(selected_model="local-test"))
    monkeypatch.setattr(download_watch_ui, "get_download_watcher", lambda: SimpleNamespace(snapshot=lambda: state))
    calls = []

    def answer(target, intent, model, *, enabled):
        calls.append((target["review_id"], intent, model, enabled))
        return {"engine": "local-llm", "message": "공식 앱에서 확인하세요.", "notice": "", "state": "ready"}

    monkeypatch.setattr(download_advisor, "advise_download", answer)
    app = AppTest.from_string(
        "from ai_shield.ui import download_watch_ui as ui\n"
        "state = ui.get_download_watcher().snapshot()\n"
        f"ui._advisor(state, {row['review_id']!r})"
    ).run()
    assert not app.exception and not calls
    app.button(key="watch_advisor_ask").click().run()
    assert not app.exception and calls == [(row["review_id"], "why", "local-test", True)]
    assert any(item.value == "공식 앱에서 확인하세요." for item in app.text)
    app.radio(key="watch_advisor_intent").set_value("coverage").run()
    assert not calls[1:] and all(item.value != "공식 앱에서 확인하세요." for item in app.text)
    state["results"] = [_row(row["filename"], "ALLOW", "다른 검사")]
    app.run()
    assert not app.exception and not app.button(key="watch_advisor_back").disabled
    assert len(app.info) == 1 and "watch_advisor_answer" not in app.session_state
